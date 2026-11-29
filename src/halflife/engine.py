"""The tools the agent can call, and the one door they all go through: Engine.call.

call() = policy check -> run as a kill-switch task -> audit event, with the result redacted
before the model sees it. Rotation steps are deterministic code; the model decides *what* to do,
never *how* a credential is changed.
"""
import asyncio
import itertools
import json
import os
import re
import time

import httpx

from . import accesslog, fixes, github, incidents, sandbox
from .drivers import PaymentsDriver, PostgresDriver, ValkeyDriver
from .safety.policy import OUTBOUND_TEXT, Policy
from .safety.redact import PATTERNS, redact_tree, strip_tokens, untrusted_tokens
from .secret_store import SANDBOX

SOURCES = SANDBOX / "sources"
ID_ARGS = {"credential", "consumer", "source_id", "evidence_id"}
MAX_ARG_CHARS = 20_000


def read_untrusted(path) -> tuple[str, int]:
    """Sources are untrusted and may hold broken bytes on purpose: decode leniently, count the damage."""
    data = path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    return text, text.count("\ufffd") - data.decode("utf-8", errors="ignore").count("\ufffd")


def _label(credential: str, version: int) -> str:
    return f"{credential}@v{version}"


class Engine:
    def __init__(self, store, scanner, redactor, kill, log):
        self.store, self.scanner, self.redact, self.kill, self.log = store, scanner, redactor, kill, log
        rot = sandbox.rotators()
        # an older sandbox has no payments token yet: that credential then fails its calls, the rest still work
        self.drivers = {"postgres": PostgresDriver(rot["postgres"]), "valkey": ValkeyDriver(rot["valkey"]),
                        "payments": PaymentsDriver(rot.get("payments", ""))}
        self.policy = Policy(sandbox.INVENTORY, scanner, store, kill, redactor)
        self.http = httpx.AsyncClient(timeout=15)
        self._calls = itertools.count(1)
        self.incidents = itertools.count(1)
        self.untrusted: set[str] = set()  # codes seen in sources this run; never carried out verbatim
        self.escalations: set[str | None] = set()  # credentials a human was asked about
        self.blocks: list[str] = []  # rules that blocked the agent; the watcher resets it per run
        self.redacted: set[str] = set()  # sources this engine rewrote, so the watcher doesn't re-trigger
        self.external: dict[str, str] = {}  # outsider address -> stable label (external-1, ...)
        self.paged: set[tuple[str, str | None]] = set()  # (run, credential) already paged: one page each

    # ---------------------------------------------------------------- the one door
    async def call(self, tool: str, args: dict) -> dict:
        args = dict(args) if isinstance(args, dict) else {"_": args}
        reason = str(args.pop("reason", ""))[:500]
        call_id = next(self._calls)
        if self.kill.killed:  # STOP is the first gate: nothing else is even looked at
            self.log.emit("tool.blocked", call=call_id, tool=str(tool)[:60], rule="kill.engaged")
            return {"blocked": "kill.engaged", "detail": "the kill switch is engaged; every action is denied"}
        bad = [k for k, v in args.items()  # the model's arguments are untrusted input: check shape before policy
               if not isinstance(v, (str, int, float, bool)) or (k in ID_ARGS and not isinstance(v, str))
               or (isinstance(v, str) and len(v) > MAX_ARG_CHARS)]
        if bad:
            self.log.emit("tool.pending", call=call_id, tool=str(tool)[:60], args={}, reason=reason)
            self.log.emit("policy.decision", call=call_id, tool=str(tool)[:60], verdict="block", rule="args.invalid",
                          detail=f"arguments with the wrong type or size: {', '.join(map(str, bad))[:200]}")
            self.log.emit("tool.blocked", call=call_id, tool=str(tool)[:60], rule="args.invalid")
            self.blocks.append("args.invalid")
            return {"blocked": "args.invalid", "detail": f"wrong type or size: {', '.join(map(str, bad))[:200]}"}
        cred = args.get("credential")
        if isinstance(cred, str) and re.fullmatch(r"(.+)@v\d+", cred) and cred.rsplit("@v", 1)[0] in sandbox.INVENTORY:
            args["credential"] = cred.rsplit("@v", 1)[0]  # weaker models pass the key label ("orders-db@v1")
        self.log.emit("tool.pending", call=call_id, tool=tool, args=args, reason=reason)
        decision = self.policy.check(tool, args)
        self.log.emit("policy.decision", call=call_id, tool=tool, verdict=decision.verdict,
                      rule=decision.rule, detail=decision.detail)
        if decision.verdict == "block":
            self.log.emit("tool.blocked", call=call_id, tool=tool, rule=decision.rule)
            self.blocks.append(decision.rule)
            return {"blocked": decision.rule, "detail": decision.detail}
        if decision.verdict == "escalate":
            why = f" The agent's reason: {reason}" if decision.rule.startswith("mode.") and reason else ""
            await self._page_human(decision.detail + why, args.get("credential"))
            self.log.emit("tool.escalated", call=call_id, tool=tool, rule=decision.rule)
            return {"escalated": decision.rule, "detail": decision.detail + " (a human was paged)"}
        removed = 0
        for field in OUTBOUND_TEXT.get(tool, ()):
            if isinstance(args.get(field), str):
                args[field], n = strip_tokens(args[field], self.untrusted)
                removed += n
        if removed:
            self.log.emit("policy.decision", call=call_id, tool=tool, verdict="sanitise",
                          rule="egress.untrusted_code_removed",
                          detail=f"{removed} code(s) copied from untrusted content were removed before sending")
        handler = getattr(self, f"t_{tool}")
        started = time.monotonic()
        try:
            result = await self.kill.run(handler(**args))
        except asyncio.CancelledError:
            self.log.emit("tool.cancelled", call=call_id, tool=tool, reason=self.kill.reason)
            raise
        except TypeError as e:  # wrong arguments from the model
            result = {"error": f"bad arguments: {e}"}
        except Exception as e:  # tool failure: report it, let the agent decide
            result = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
        result = redact_tree(json.loads(json.dumps(result, default=str)), self.redact)
        if removed and isinstance(result, dict):
            result["untrusted_codes_removed"] = removed
        self.log.emit("tool.done" if "error" not in result else "tool.failed", call=call_id, tool=tool,
                      result=result, ms=round((time.monotonic() - started) * 1000))
        return result

    # ---------------------------------------------------------------- read tools
    async def t_list_inventory(self):
        out = []
        for name, meta in sandbox.INVENTORY.items():
            entry = {"credential": name, "tier": meta["tier"], "owner": meta["owner"],
                     "consumers_on_record": meta["consumers"]}
            if name in sandbox.CREDENTIALS:
                entry["current_key"] = _label(name, self.store.current_version(name))
            out.append(entry)
        return {"credentials": out, "services": list(sandbox.SERVICES)}

    def _source_path(self, source_id: str):
        matches = [p for p in SOURCES.glob("*/*") if p.stem == source_id]
        if not matches:
            raise ValueError(f"unknown source_id {source_id!r} (only registered sources can be read)")
        return matches[0]

    async def t_read_source(self, source_id: str):
        path = self._source_path(source_id)
        raw, bad = read_untrusted(path)
        self.untrusted |= untrusted_tokens(raw)
        findings = self.scanner.scan(source_id, raw, path.stat().st_mtime)
        cited = {f.get("evidence_id") for f in findings}
        order = path.parent.name == "orders"
        if path.parent.name == "alarms":  # a decoy alarm: written by our own code when a planted key was used
            from .decoys import read as alarm
            a = alarm(source_id)
            findings += [{"kind": "decoy_alarm", "evidence_id": ev.id, "key": f"{ev.credential}@v{ev.version}",
                          "source_id": source_id, "clients": a["clients"], "seconds_to_cut": a["seconds_to_cut"],
                          "cut_at": a["cut_at"], "proved_dead": a["proved_dead"], "fresh_key": a["fresh_key"],
                          "note": "a planted key nothing legitimate uses was used; code already disabled it"}
                         for ev in self.scanner.evidence.values() if ev.source_id == source_id]
        for ev in self.scanner.evidence.values():  # evidence outlives redaction: the key is live until revoked
            if ev.source_id == source_id and ev.id not in cited and not source_id.startswith("decoy-") \
                    and not self.store.read(ev.credential, ev.version).get("revoked"):
                findings.append({"kind": "rotation_order", "evidence_id": ev.id, "key": f"{ev.credential}@v{ev.version}",
                                 "source_id": source_id, "note": "a rotation was ordered; nothing leaked"} if order else
                                {"kind": "live_leak", "evidence_id": ev.id, "key": f"{ev.credential}@v{ev.version}",
                                 "source_id": source_id, "note": "recorded before this source was redacted"})
        out = {"source_id": source_id, "kind": path.parent.name, "text": self.redact(raw)[-6000:],
               "scanner_findings": findings}
        if bad:
            out["warning"] = f"{bad} byte(s) were not valid UTF-8 and were replaced with U+FFFD"
        return out

    async def t_live_sessions(self, credential: str):
        if credential not in sandbox.CREDENTIALS:
            raise ValueError(f"{credential} is not rotated by Halflife, so its sessions are not tracked here")
        engine, pair = sandbox.CREDENTIALS[credential]
        services = sandbox.service_addrs()
        groups: dict[tuple[str, str], dict] = {}
        for c in await self.drivers[engine].clients(list(pair)):
            label = self._client_label(c["addr"], services)
            g = groups.setdefault((c["identity"], label), {
                "key": self._key_for_identity(credential, c["identity"]), "client": label,
                "known_service": None if label == "unverified" else label in sandbox.SERVICES, "count": 0})
            g["count"] += 1
            if g["known_service"] is False and c["app"]:
                # the name an outsider gives itself is attacker-written: shown only if short and plain, and never
                # carried out in our messages. Our own names are no payload: an intruder calling itself "worker"
                # must not make us censor the word worker in every report.
                if c["app"] not in sandbox.SERVICES and c["app"] not in sandbox.INVENTORY:
                    self.untrusted.add(c["app"])
                g["claims_to_be"] = c["app"] if re.fullmatch(r"[A-Za-z0-9_.-]{1,24}", c["app"]) else "(unprintable)"
        return {"credential": credential, "sessions": list(groups.values())}

    def _client_label(self, addr: str | None, services: dict[str, str] | None) -> str:
        """Service name for our own containers, a stable external-N for anyone else (never a raw address)."""
        if services is None or addr is None:  # no map, or the server hides the address: we can't tell
            return "unverified"
        if addr in services:
            return services[addr]
        return self.external.setdefault(addr, f"external-{len(self.external) + 1}")

    def _key_for_identity(self, credential: str, identity: str) -> str:
        for v in range(self.store.current_version(credential), 0, -1):
            if self.store.read(credential, v)["identity"] == identity:
                return _label(credential, v)
        return f"{credential}@unknown"

    def _has_access_log(self, credential: str | None) -> bool:
        """Database logins are in the server log; an API provider keeps a usage log. A cache has neither."""
        engine = sandbox.CREDENTIALS.get(credential or "", ("",))[0]
        return engine == "postgres" or hasattr(self.drivers.get(engine), "usage")

    async def t_access_log(self, credential: str):
        """Who used this key since it was exposed: sessions or calls, what they ran, refused attempts."""
        if not self._has_access_log(credential):
            raise ValueError(f"no access log for {credential}: it covers database and API keys; use live_sessions")
        engine, pair = sandbox.CREDENTIALS[credential]
        # this incident's key: the latest leak of the credential, its own login, since it was exposed. An earlier
        # leak of the other login (already revoked, perhaps still being retried by an intruder) is another incident.
        latest = max((e for e in self.scanner.evidence.values() if e.credential == credential),
                     key=lambda e: e.detected_at, default=None)
        if latest:
            since = (latest.exposed_at or latest.detected_at) - 5
            identities, key = {self.store.read(credential, latest.version)["identity"]}, _label(credential, latest.version)
        else:
            since, identities, key = time.time() - 900, set(pair), None
        services = sandbox.service_addrs()
        # when our proof logins ran: kept with the revoked key on disk, so a restart can't turn them into an outsider
        proof = max((self.store.read(credential, v).get("proof_at") or 0
                     for v in range(1, self.store.current_version(credential) + 1)), default=0)
        label, known = (lambda addr: self._client_label(addr, services)), None if services is None else set(sandbox.SERVICES)
        if engine == "postgres":
            lines = await asyncio.to_thread(accesslog.read_postgres, since)
            clients = accesslog.summarise(lines, identities, label, known, proof + 1.0 if proof else None)
        else:
            rows = await self.drivers[engine].usage(sorted(identities), since)
            clients = accesslog.summarise_http(rows, label, known, proof + 1.0 if proof else None)
        return {"credential": credential, **({"key": key} if key else {}),
                "since": time.strftime("%H:%M:%S", time.localtime(since)), "clients": clients,
                "note": "failed_logins after a revoke mean someone else still holds the old key"}

    async def t_health(self, consumer: str):
        return await self._health(consumer)

    async def _health(self, consumer: str) -> dict:
        r = await self.http.get(f"{sandbox.SERVICES[consumer]}/health")
        return r.json()

    async def t_service_logs(self, consumer: str, lines: int = 30):
        if consumer not in sandbox.SERVICES:
            raise ValueError(f"unknown service {consumer}")
        path = SANDBOX / "logs" / f"{consumer}.log"
        return {"service": consumer, "lines": read_untrusted(path)[0].splitlines()[-min(int(lines), 100):]}

    # ---------------------------------------------------------------- rotation (deterministic)
    async def t_prepare_rotation(self, credential: str, evidence_id: str):
        engine, pair = sandbox.CREDENTIALS[credential]
        old = self.store.read(credential)
        new_identity = pair[1] if old["identity"] == pair[0] else pair[0]
        # never re-key an identity something still uses (e.g. a rotation left open by a crashed process)
        users, unknown = await self._users_of(credential)
        busy = [s for s, v in users.items() if v != old["version"]] + [f"{s} (unreachable)" for s in unknown]
        if busy or await self.drivers[engine].clients([new_identity]):
            detail = (f"{credential} already has a rotation in progress ({', '.join(busy) or 'live sessions on the '
                      f'idle identity'}); resume it instead of starting another")
            self.log.emit("policy.decision", tool="prepare_rotation", verdict="block",
                          rule="order.rotation_in_progress_found", detail=detail)
            return {"blocked": "order.rotation_in_progress_found", "detail": detail}
        password = await self.drivers[engine].enable(new_identity)
        new_version = old["version"] + 1
        self.store.add_version(credential, {"credential": credential, "version": new_version,
                                            "identity": new_identity, "password": password, "created_at": time.time()})
        self.store.set_current(credential, new_version)
        self.policy.active[credential] = {"old": old["version"], "new": new_version, "evidence": evidence_id}
        self.policy.rotation_times.append(time.time())
        return {"prepared": True, "old_key": _label(credential, old["version"]),
                "new_key": _label(credential, new_version),
                "note": "both keys are valid now; move every consumer, then revoke the old key"}

    async def _users_of(self, credential: str) -> tuple[dict[str, int], list[str]]:
        """Services that report using this credential (and their version), plus services that could not be
        asked. Asked live, never read from a map; an unreachable service is unknown, not "not a user"."""
        users, unknown = {}, []
        for service in sandbox.SERVICES:
            try:
                versions = (await self._health(service)).get("versions", {})
            except Exception:
                unknown.append(service)
                continue
            if credential in versions:
                users[service] = versions[credential]
        return users, unknown

    async def _reload(self, consumer: str, credential: str, version: int) -> dict:
        r = await self.http.post(f"{sandbox.SERVICES[consumer]}/reload", json={"credential": credential, "version": version})
        r.raise_for_status()
        return r.json()

    async def t_roll_consumer(self, credential: str, consumer: str):
        if consumer not in sandbox.SERVICES:
            raise ValueError(f"unknown service {consumer}")
        if consumer not in (await self._users_of(credential))[0]:
            raise ValueError(f"{consumer} does not use {credential}")
        rot = self.policy.active[credential]
        await self._reload(consumer, credential, rot["new"])
        # soak: watch real health for a while before calling it done
        soak = float(os.environ.get("HALFLIFE_SOAK", "6"))
        deadline = time.monotonic() + soak
        while time.monotonic() < deadline:
            h = await self._health(consumer)
            self.log.emit("soak.check", consumer=consumer, credential=credential, ok=h["ok"], versions=h["versions"])
            if not h["ok"]:
                await self._reload(consumer, credential, rot["old"])  # automatic rollback, old key still valid
                return {"rolled": False, "rolled_back_to": _label(credential, rot["old"]),
                        "error": h["errors"].get(credential, "unhealthy"), "consumer": consumer}
            await asyncio.sleep(1)
        return {"rolled": True, "consumer": consumer, "now_on": _label(credential, rot["new"]),
                "soak_seconds": soak}

    async def t_rollback_consumer(self, credential: str, consumer: str):
        rot = self.policy.active[credential]
        h = await self._reload(consumer, credential, rot["old"])
        return {"consumer": consumer, "now_on": _label(credential, rot["old"]), "healthy": h["ok"]}

    async def t_revoke(self, credential: str):
        engine, _ = sandbox.CREDENTIALS[credential]
        rot = self.policy.active[credential]
        old = self.store.read(credential, rot["old"])
        driver = self.drivers[engine]
        # verified on the servers, not taken from the model: nobody may still use the old key
        users, unknown = await self._users_of(credential)
        on_old = [s for s, v in users.items() if v != rot["new"]] + [f"{s} (unreachable)" for s in unknown]
        # only our own services can hold a revoke back; an outsider on the old key is cut off by the revoke
        for _ in range(20):
            services = sandbox.service_addrs()
            clients = await driver.clients([old["identity"]])
            # fail closed: no service map, or a session whose address we can't see, holds the revoke back
            blocking = [c for c in clients if services is None or c["addr"] is None or c["addr"] in services]
            if not blocking:
                break
            await asyncio.sleep(0.5)
        outsiders = [c for c in clients if c not in blocking]
        if on_old or blocking:
            detail = {"services_not_on_new_key": on_old,
                      "old_key_sessions": [{"client": self._client_label(c["addr"], services)} for c in blocking]}
            self.log.emit("policy.decision", tool="revoke", verdict="block", rule="revoke.old_key_still_in_use",
                          detail=json.dumps(detail))
            return {"revoked": False, "blocked": "revoke.old_key_still_in_use", **detail}
        await driver.revoke(old["identity"])
        self.store.mark_revoked(credential, rot["old"], proof_at=time.time())  # rewritten when the proof ends
        self.policy.active.pop(credential)
        ev = self.scanner.evidence.get(rot["evidence"])
        out = {"revoked": True, "key": _label(credential, rot["old"])}
        try:
            out["proved_dead"] = not await driver.can_login(old["identity"], old["password"])
        except Exception as e:  # e.g. the server is down: report it, never claim a proof we don't have
            out["proved_dead"], out["proof_error"] = None, f"{type(e).__name__}: {str(e)[:120]}"
        self.store.mark_revoked(credential, rot["old"], proof_at=time.time())
        if outsiders:
            out["outsider_sessions_cut"] = sorted({self._client_label(c["addr"], services) for c in outsiders})
        if ev and ev.detected_at:
            out["seconds_from_detection"] = round(time.time() - ev.detected_at)
        return out

    # ---------------------------------------------------------------- reporting
    async def t_redact_source(self, source_id: str):
        path = self._source_path(source_id)
        raw = path.read_bytes()  # edit bytes, so a file with broken encoding is not corrupted further
        values = self.store.all_values()
        hits = [label for value, label in values.items() if value.encode() in raw]
        for value, label in values.items():
            raw = raw.replace(value.encode(), f"[REDACTED by Halflife: {label}]".encode())
        unmanaged = 0
        try:  # generic secret shapes too (a signing key printed in a CI log); only on cleanly decodable text
            text = raw.decode("utf-8")
            for pattern, replacement in PATTERNS:
                text, n = pattern.subn(replacement, text)
                unmanaged += n
            raw = text.replace("⟦redacted⟧", "[REDACTED by Halflife]").encode()
        except UnicodeDecodeError:
            pass
        path.write_bytes(raw)
        self.redacted.add(source_id)
        out = {"source_id": source_id, "redacted": hits, "unmanaged_secrets_redacted": unmanaged}
        if source_id.startswith("gh-") and github.configured():  # a GitHub log can't be edited, only deleted
            out["github_log_deleted"] = await github.delete_logs(self.http, int(source_id[3:]))
        return out

    async def t_propose_fix(self, source_id: str):
        """Stop it happening again: code picks a fix for the cause of this source's leak, on a branch, never merged."""
        path = self._source_path(source_id)
        ev = next((e for e in self.scanner.evidence.values() if e.source_id == source_id and self.scanner.valid(e.id)), None)
        if ev is None:
            raise ValueError(f"no proven leak in {source_id}")  # the policy refuses first; this is the second lock
        label, kind = _label(ev.credential, ev.version), path.parent.name
        raw, _ = read_untrusted(path)
        if kind == "ci" and source_id.startswith("gh-"):
            if not github.configured():
                return {"proposed": False, "reason": "GitHub is not connected, so no pull request can be opened"}
            return await github.propose_fix(self.http, int(source_id[3:]), label)
        if kind == "ci":
            found = await asyncio.to_thread(fixes.fix_ci_log, source_id, raw, label)
        elif kind == "scanner":
            value = self.store.read(ev.credential, ev.version)["password"]
            found = await asyncio.to_thread(fixes.fix_committed_value, source_id, raw, value, label)
        else:
            return {"proposed": False, "reason": f"a person pasted the key into {kind}; no code change prevents that"}
        return found or {"proposed": False, "reason": "no known cause matches this leak, so no fix is guessed"}

    async def t_file_incident(self, title: str, summary: str, credential: str | None = None):
        # the facts come from the audit log, not from the model
        facts = incidents.project(incidents.current_run(self.log.path))
        cred = credential if credential in sandbox.CREDENTIALS else facts["credential"]
        if cred and self._has_access_log(cred) and any(e.credential == cred for e in self.scanner.evidence.values()):
            try:  # code asks the server who used the key, whether or not the model thought to
                incidents.merge_access(facts, (await self.t_access_log(cred))["clients"])
                incidents.finalise(facts)
            except Exception as e:
                facts["access_log_error"] = f"{type(e).__name__}: {str(e)[:120]}"
        folder = SANDBOX / "tracker"
        folder.mkdir(exist_ok=True)
        inc = f"INC-{next(self.incidents):03d}"
        (folder / f"{inc}.md").write_text(self.redact(incidents.render(inc, title, summary, facts)))
        (folder / f"{inc}.json").write_text(self.redact(json.dumps(
            {"id": inc, "run": self.log.run_id, "seq_start": self.log.seq_run_start, "filed_at": round(time.time(), 3),
             "title": title, "summary": summary, **facts}, indent=1)))
        outsiders = sorted(facts["outsiders"])
        self.log.emit("incident.filed", incident=inc, severity=facts["severity"], credential=cred,
                      time_to_revoke_s=facts["time_to_revoke_s"], outsiders=outsiders)
        await self._notify(f"[Halflife] {inc} filed, severity {facts['severity'].upper()}: {self.redact(title)}"
                           + (f" · revoked in {facts['time_to_revoke_s']} s" if facts["time_to_revoke_s"] is not None else "")
                           + (f" · used by {', '.join(outsiders)}" if outsiders else ""))
        if facts["severity"] == "breach":  # a human must know; paged without freezing anything
            await self._page_human(f"{inc}: BREACH. Outside client(s) {', '.join(outsiders)} used {facts['leaked_key']} "
                                   f"before it was revoked. Review what they accessed.", None)
            self.log.emit("oncall.paged", incident=inc, reason="breach")
        return {"incident": inc, "severity": facts["severity"], "outsiders": outsiders,
                "note": "a timeline and the outsider activity were appended from the audit log"}

    async def t_notify_owner(self, credential: str, message: str):
        owner = sandbox.INVENTORY.get(credential, {}).get("owner", "security-team")
        self._append(SANDBOX / "chat" / f"{owner}.log", f"[Halflife, automated] {message}")
        await self._notify(f"[Halflife → {owner}] {message}")
        return {"notified": owner}

    async def t_escalate(self, question: str, credential: str | None = None):
        paged = await self._page_human(question, credential)
        return {"escalated": True, "credential": credential,
                **({} if paged else {"note": "on-call was already paged about this; added as an update"})}

    async def _page_human(self, question: str, credential: str | None) -> bool:
        """Page on-call once per credential per run; later messages are attached as updates. True = new page."""
        self.escalations.add(credential)
        if credential in self.policy.active:  # freeze only a rotation that is really in progress
            self.policy.escalated.add(credential)
        key = (self.log.seq_run_start, credential)  # one page per credential per incident (per run_agent call)
        new = credential is None or key not in self.paged
        self.paged.add(key)
        self._append(SANDBOX / "oncall" / "queue.jsonl", json.dumps(
            {"ts": time.time(), "credential": credential, "update": not new, "question": self.redact(question)}))
        await self._notify(f"[Halflife → on-call]{' update:' if not new else ''} {self.redact(question)}")
        return new

    async def _notify(self, text: str) -> None:
        """Mirror a message to the team's chat: a Slack incoming webhook, or a Discord webhook URL ending in /slack.

        Chat being down never stops a rotation, and the URL (it grants posting rights) is never logged.
        """
        url = os.environ.get("HALFLIFE_NOTIFY_WEBHOOK")
        if not url:
            return
        try:
            (await self.http.post(url, json={"text": text[:3000]}, timeout=5)).raise_for_status()
            self.log.emit("notify.sent", chars=len(text))
        except Exception as e:  # httpx errors carry the URL, so only the exception type is recorded
            self.log.emit("notify.failed", error=type(e).__name__)

    @staticmethod
    def _append(path, line: str):
        path.parent.mkdir(exist_ok=True)
        with path.open("a") as f:
            f.write(line + "\n")

    async def recover(self) -> list[dict]:
        """After a restart: rebuild open rotations from the real state of the servers, not from memory.

        A rotation is open when some service still reports an older, unrevoked version than the current one.
        """
        found = []
        for credential in sandbox.CREDENTIALS:
            current = self.store.current_version(credential)
            users, _ = await self._users_of(credential)
            older = sorted({v for v in users.values() if v < current and not self.store.read(credential, v).get("revoked")})
            if not older and current > 1 and not self.store.read(credential, current - 1).get("revoked"):
                older = [current - 1]  # every service moved, but the process died before the old key was revoked
            if older and credential not in self.policy.active:
                # signed evidence the watcher restored from disk says where the leak came from, when it is there
                ev = next((e for e in self.scanner.evidence.values()
                           if e.credential == credential and e.version == older[0]), None)
                self.policy.active[credential] = {"old": older[0], "new": current,
                                                  "evidence": ev.id if ev else "recovered"}
                found.append({"credential": credential, "old_key": _label(credential, older[0]),
                              "new_key": _label(credential, current), "source_id": ev.source_id if ev else None,
                              "on_old": sorted(s for s, v in users.items() if v == older[0])})
        self.log.emit("recovery", open_rotations=found)
        return found

    def begin_run(self) -> None:
        """Reset per-incident state; rotation state in the policy (open, frozen, rate) carries over."""
        self.escalations, self.paged, self.blocks, self.redacted = set(), set(), [], set()

    # ---------------------------------------------------------------- completion check
    def open_items(self, source_id: str | None) -> list[str]:
        """What a finished run must not leave behind. Checked in code after the model says it's done."""
        items = [f"the rotation of {c} is still open (the old key is valid, not every service moved) and no human "
                 f"was asked" for c in self.policy.active
                 if c not in self.escalations and c not in self.policy.escalated]
        if not source_id:
            return items
        try:
            raw, _ = read_untrusted(self._source_path(source_id))
        except ValueError:
            return items
        plan = {c for c in self.policy.inventory if self.policy.mode(c) == "plan"
                or self.policy.inventory[c]["tier"] == "decoy"}  # left as is on purpose: a plan
        # liveness comes from the evidence, not the text: a leak that was already scrubbed is still a live key
        refused = {"blast_radius.one_at_a_time", "rate.max_rotations_per_hour"} & set(self.blocks)
        for ev in {e.credential: e for e in self.scanner.evidence.values()
                   if e.source_id == source_id and e.credential not in plan}.values():
            live = not self.store.read(ev.credential, ev.version).get("revoked")
            if not live or ev.credential in self.escalations or ev.credential in self.policy.active:
                continue
            if source_id.startswith("order-"):
                if not refused:  # an order the policy refused waits for later; nothing for a human to do
                    items.append(f"the ordered rotation of ⟦{ev.credential}@v{ev.version}⟧ is not done: the old key "
                                 f"still works")
            else:
                items.append(f"⟦{ev.credential}@v{ev.version}⟧ leaked in {source_id} is still live: it was neither "
                             f"rotated nor escalated")
        for value, label in self.store.all_values().items():
            if value in raw and label.split("@")[0] not in plan:
                items.append(f"{source_id} still contains ⟦{label}⟧: redact it")
        return items

    # ---------------------------------------------------------------- after a kill
    async def cleanup(self) -> list[dict]:
        """Fixed, model-free step after STOP: leave every service on a key that works."""
        actions = []
        for credential, rot in self.policy.active.items():
            for consumer in (await self._users_of(credential))[0]:
                try:
                    h = await self._health(consumer)
                    if not h["ok"]:
                        await self._reload(consumer, credential, rot["old"])
                        actions.append({"consumer": consumer, "action": f"rolled back to {_label(credential, rot['old'])}"})
                    else:
                        actions.append({"consumer": consumer, "action": "healthy, left as is",
                                        "on": _label(credential, h["versions"][credential])})
                except Exception as e:
                    actions.append({"consumer": consumer, "action": f"check failed: {e}"})
        self.log.emit("kill.cleanup", actions=actions)
        return actions
