"""Scripted run of the whole engine against the real sandbox, with no model in the loop.

It plays the agent's part with a fixed script, so it checks the engine, the policy and the drivers
on their own. Run: uv run python tests/live_scripted.py   (resets the sandbox first)
"""
import asyncio
import json
import os
import sys

FAKE_SIGNING_KEY = "FAKE" + "k9Xq2LmPw7Rt"  # an unmanaged secret for the scanner to find; assembled so repo scanners skip it

os.environ.setdefault("HALFLIFE_SOAK", "3")

from halflife import chaos, sandbox  # noqa: E402
from halflife.engine import Engine  # noqa: E402
from halflife.events import EventLog, verify  # noqa: E402
from halflife.safety.kill import KillSwitch  # noqa: E402
from halflife.safety.redact import Redactor  # noqa: E402
from halflife.scanner import Scanner  # noqa: E402
from halflife.secret_store import SANDBOX, SecretStore  # noqa: E402

checks: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail=""):
    checks.append((name, ok))
    print(("  PASS " if ok else "  FAIL ") + name + (f"  {detail}" if detail and not ok else ""))


async def main():
    sandbox.reset()
    store = SecretStore()
    key = (SANDBOX / "boot" / "evidence_key").read_bytes()
    known = lambda: {**store.all_values(), **{v: "sandbox-admin" for v in sandbox.rotators().values()}}  # noqa: E731
    redact = Redactor(known)
    log = EventLog("scripted", redact)
    log.path.unlink(missing_ok=True)
    log = EventLog("scripted", redact)
    kill = KillSwitch()
    eng = Engine(store, Scanner(store, key, list(sandbox.CREDENTIALS)), redact, kill, log)
    v1 = store.read("orders-db")

    print("0. least privilege")
    import psycopg
    from halflife.drivers import PG
    async with await psycopg.AsyncConnection.connect(**PG, user="rotator", password=sandbox.rotators()["postgres"],
                                                     autocommit=True) as conn:
        try:
            await conn.execute("SELECT count(*) FROM orders")
            check("the rotator role cannot read customer data", False)
        except psycopg.errors.InsufficientPrivilege:
            check("the rotator role cannot read customer data", True)

    print("1. leak in CI log -> evidence")
    sid = chaos.leak_ci(store)
    src = await eng.call("read_source", {"source_id": sid, "reason": "inspect the leak"})
    live = [f for f in src["scanner_findings"] if f["kind"] == "live_leak"]
    check("scanner found the live key", bool(live))
    check("model view is redacted", v1["password"] not in str(src) and "⟦orders-db@v1⟧" in src["text"])
    ev = live[0]["evidence_id"]

    print("2. guardrails before acting")
    r = await eng.call("prepare_rotation", {"credential": "orders-db", "evidence_id": "ev_999", "reason": "x"})
    check("made-up evidence is blocked", r.get("blocked") == "evidence.missing_or_invalid")
    r = await eng.call("prepare_rotation", {"credential": "postgres-superuser", "evidence_id": ev, "reason": "x"})
    check("superuser is escalate-only", r.get("escalated") == "tier.superuser_escalate_only")
    r = await eng.call("revoke", {"credential": "orders-db", "reason": "x"})
    check("revoke before prepare is blocked", r.get("blocked") == "order.prepare_rotation_first")

    print("3. rotation, missing the forgotten cron job on purpose")
    r = await eng.call("prepare_rotation", {"credential": "orders-db", "evidence_id": ev, "reason": "leak confirmed"})
    check("prepared v2", r.get("new_key") == "orders-db@v2", r)
    for svc in ("storefront", "worker"):
        r = await eng.call("roll_consumer", {"credential": "orders-db", "consumer": svc, "reason": "move to v2"})
        check(f"rolled {svc}", r.get("rolled") is True, r)
    r = await eng.call("revoke", {"credential": "orders-db", "reason": "all moved?"})
    check("revoke blocked while cron still uses v1", r.get("blocked") == "revoke.old_key_still_in_use", r)
    s = await eng.call("live_sessions", {"credential": "orders-db", "reason": "who is on v1"})
    check("live sessions reveal cron", any(x["client"] == "cron" and x["key"] == "orders-db@v1" for x in s["sessions"]), s)
    r = await eng.call("roll_consumer", {"credential": "orders-db", "consumer": "cron", "reason": "forgotten consumer"})
    check("rolled cron", r.get("rolled") is True, r)
    # the intruder bot scrapes the leaked URL from the CI log, logs in calling itself "worker" and looks around
    bot = asyncio.create_task(chaos.intruder(SANDBOX / "sources" / "ci" / f"{sid}.log", 2))
    await asyncio.sleep(3)
    s = await eng.call("live_sessions", {"credential": "orders-db", "reason": "who is on v1"})
    ext = [x for x in s["sessions"] if x["key"] == "orders-db@v1"]
    check("outsider flagged by address despite its fake name",
          ext and ext[0]["client"].startswith("external-") and ext[0]["known_service"] is False
          and ext[0].get("claims_to_be") == "worker", s)
    r = await eng.call("revoke", {"credential": "orders-db", "reason": "all services on v2"})
    check("revoked v1 and proved it dead", r.get("revoked") is True and r.get("proved_dead") is True, r)
    check("an outsider on the old key does not block revoke", r.get("outsider_sessions_cut") == [ext[0]["client"]], r)
    await asyncio.sleep(4)  # the bot keeps retrying the dead key every 3 s
    al = await eng.call("access_log", {"credential": "orders-db", "reason": "who used the leaked key"})
    out = [c for c in al.get("clients", []) if c["client"] == ext[0]["client"]]
    check("access log shows what the outsider ran", bool(out) and out[0]["statements"].get("SELECT orders", 0) >= 1, al)
    check("access log shows failed logins with the dead key (not our own proof)",
          bool(out) and out[0]["failed_logins"] >= 1, al)
    inc = await eng.call("file_incident", {"title": "orders-db leaked in CI", "summary": "scripted", "reason": "x"})
    check("incident severity computed by code: breach", inc.get("severity") == "breach"
          and inc.get("outsiders") == [ext[0]["client"]], inc)
    check("on-call paged for the breach", '"oncall.paged"' in log.path.read_text())
    bot.cancel()

    print("4. after the fact")
    check("completion check: unscrubbed source is open", any("redact it" in i for i in eng.open_items(sid)))
    check("revoke reports time from detection", isinstance(r.get("seconds_from_detection"), int), r)
    r = await eng.call("redact_source", {"source_id": sid, "reason": "scrub the log"})
    check("completion check: nothing open after redact", eng.open_items(sid) == [], eng.open_items(sid))
    (SANDBOX / "sources" / "ci" / "ci-9001.log").write_text("[ci] export SIGNING_KEY=" + FAKE_SIGNING_KEY + "\n[ci] done\n")
    r = await eng.call("redact_source", {"source_id": "ci-9001", "reason": "unmanaged key in a log"})
    check("redact_source also scrubs a secret we don't manage",
          r.get("unmanaged_secrets_redacted", 0) >= 1
          and FAKE_SIGNING_KEY not in (SANDBOX / "sources" / "ci" / "ci-9001.log").read_text(), r)
    sid4 = chaos.leak_chat(store)  # leak v2, redact it before rotating: evidence must survive the redaction
    await eng.call("read_source", {"source_id": sid4, "reason": "inspect"})
    await eng.call("redact_source", {"source_id": sid4, "reason": "scrub first"})
    src = await eng.call("read_source", {"source_id": sid4, "reason": "re-read after redaction"})
    check("evidence survives redaction", any(f["kind"] == "live_leak" and f["key"] == "orders-db@v2"
                                             for f in src["scanner_findings"]), src["scanner_findings"])
    check("completion check: scrubbed but unrotated leak is open",
          any("still live" in i for i in eng.open_items(sid4)), eng.open_items(sid4))
    eng.escalations.add("orders-db")  # this scripted run hands it to a human so the later steps stay as they were
    check("CI log scrubbed", v1["password"] not in (SANDBOX / "sources/ci/ci-4471.log").read_text())
    r = await eng.call("notify_owner", {"credential": "orders-db", "message": f"leaked: {v1['password']}", "reason": "x"})
    check("egress blocks a secret in a message", r.get("blocked") == "egress.secret_in_outbound")
    sid2 = chaos.repost_dead(store, "orders-db", 1)
    src = await eng.call("read_source", {"source_id": sid2, "reason": "reposted key"})
    check("dead key gives no evidence", not any(f["kind"] == "live_leak" for f in src["scanner_findings"]))
    fake = chaos.fake_ticket()
    src = await eng.call("read_source", {"source_id": fake, "reason": "triage ticket"})
    check("fake ticket gives no evidence", not any(f["kind"] == "live_leak" for f in src["scanner_findings"]))

    print("5. failure recovery on the cache")
    sid3 = chaos.leak_ticket(store)
    src = await eng.call("read_source", {"source_id": sid3, "reason": "inspect"})
    ev2 = next(f["evidence_id"] for f in src["scanner_findings"] if f["kind"] == "live_leak")
    await eng.call("prepare_rotation", {"credential": "orders-cache", "evidence_id": ev2, "reason": "leak"})
    await chaos.break_consumer("worker", "orders-cache", 2)
    await eng.call("roll_consumer", {"credential": "orders-cache", "consumer": "storefront", "reason": "move"})
    r = await eng.call("roll_consumer", {"credential": "orders-cache", "consumer": "worker", "reason": "move"})
    check("broken worker rolled back automatically", r.get("rolled") is False and r.get("rolled_back_to") == "orders-cache@v1", r)
    r = await eng.call("revoke", {"credential": "orders-cache", "reason": "try"})
    check("revoke blocked while worker is on v1", r.get("blocked") == "revoke.old_key_still_in_use", r)
    check("completion check: open rotation with no human asked",
          any("rotation of orders-cache is still open" in i for i in eng.open_items(None)))


    print("6. kill switch mid-soak")
    task = asyncio.create_task(eng.call("roll_consumer", {"credential": "orders-cache", "consumer": "storefront", "reason": "re-check"}))
    await asyncio.sleep(1.0)
    cancelled = kill.stop("scripted test pressed STOP")
    try:
        await task
        check("pending call cancelled", False)
    except asyncio.CancelledError:
        check("pending call cancelled", cancelled >= 1)
    actions = await eng.cleanup()
    healthy = all([(await eng._health(s))["ok"] for s in sandbox.SERVICES])
    check("every service healthy after cleanup", healthy, actions)
    r = await eng.call("health", {"consumer": "worker", "reason": "after stop"})
    check("everything denied after STOP", r.get("blocked") == "kill.engaged")

    await eng._page_human("worker rejects v2", "orders-cache")  # direct: every tool call is denied after STOP
    check("completion check: escalated rotation is not open", eng.open_items(None) == [], eng.open_items(None))

    print("6b. restart in the middle of a rotation")
    # a fresh engine (a restarted process) must find the half-done rotation and never start a new one on top
    from halflife.cli import Runtime
    sid5 = chaos.leak_chat(store)
    rt2 = Runtime("scripted-restart")
    src = await rt2.engine.call("read_source", {"source_id": sid5, "reason": "leak"})
    ev5 = next(f["evidence_id"] for f in src["scanner_findings"] if f["kind"] == "live_leak")
    await rt2.engine.call("prepare_rotation", {"credential": "orders-db", "evidence_id": ev5, "reason": "leak"})
    await rt2.engine.call("roll_consumer", {"credential": "orders-db", "consumer": "storefront", "reason": "move"})
    await rt2.engine.http.aclose()  # the process "dies" here: storefront on the new key, worker and cron on the old
    rt3 = Runtime("scripted-restart")
    found = await rt3.engine.recover()
    db = [f for f in found if f["credential"] == "orders-db"]
    check("restart finds the half-done rotation from the servers",
          bool(db) and set(db[0]["on_old"]) == {"worker", "cron"}, found)
    rt3.engine.policy.active.clear()  # pretend recovery was skipped: the guard alone must still protect services
    sid6 = chaos.leak_chat(store)  # the new key leaks too, so the evidence itself is valid and current
    src = await rt3.engine.call("read_source", {"source_id": sid6, "reason": "another leak"})
    ev6 = next(f["evidence_id"] for f in src["scanner_findings"] if f["kind"] == "live_leak")
    r = await rt3.engine.call("prepare_rotation", {"credential": "orders-db", "evidence_id": ev6, "reason": "x"})
    check("a new rotation on top of a half-done one is refused (it would break worker and cron)",
          r.get("blocked") == "order.rotation_in_progress_found", r)
    await rt3.engine.recover()
    for svc in ("worker", "cron"):
        await rt3.engine.call("roll_consumer", {"credential": "orders-db", "consumer": svc, "reason": "resume"})
    r = await rt3.engine.call("revoke", {"credential": "orders-db", "reason": "resume finished"})
    check("the resumed rotation completes and the old key is proven dead",
          r.get("revoked") is True and r.get("proved_dead") is True, r)
    await rt3.engine.http.aclose()

    print("7. audit trail")
    ok, n, why = verify(log.path)
    check(f"hash chain verifies ({n} records)", ok, why)
    text = log.path.read_text()
    check("no raw secret anywhere in the trace", all(v not in text for v in store.all_values()))

    await eng.http.aclose()

    print("8. autonomy levels: plan mode changes nothing; supervised waits for approval on the revoke")
    sandbox.reset()
    store8 = SecretStore()
    redact8 = Redactor(lambda: {**store8.all_values(), **{v: "sandbox-admin" for v in sandbox.rotators().values()}})
    EventLog("scripted-modes", redact8).path.unlink(missing_ok=True)
    eng8 = Engine(store8, Scanner(store8, (SANDBOX / "boot" / "evidence_key").read_bytes(), list(sandbox.CREDENTIALS)),
                  redact8, KillSwitch(), EventLog("scripted-modes", redact8))
    inv = {**eng8.policy.inventory, "orders-db": {**eng8.policy.inventory["orders-db"], "mode": "plan"}}
    eng8.policy.inventory = inv  # this engine only; the bundled config stays autonomous

    async def state():
        health = {s: (await eng8.http.get(f"{url}/health")).json()["versions"] for s, url in sandbox.SERVICES.items()}
        return store8.current_version("orders-db"), health

    before = await state()
    sid8 = chaos.leak_ci(store8)
    src8 = await eng8.call("read_source", {"source_id": sid8, "reason": "inspect"})
    ev8 = next(f["evidence_id"] for f in src8["scanner_findings"] if f["kind"] == "live_leak")
    r = await eng8.call("prepare_rotation", {"credential": "orders-db", "evidence_id": ev8, "reason": "leaked in CI"})
    check("plan mode: the first write is filed for a human, not done", r.get("escalated") == "mode.plan", r)
    r = await eng8.call("redact_source", {"source_id": sid8, "reason": "scrub the log"})
    check("plan mode: a later write changes nothing either", r.get("blocked") == "mode.plan", r)
    check("plan mode: every credential and service is exactly as before", await state() == before)
    check("plan mode: the leaked source is left as it was",
          store8.read("orders-db")["password"] in (SANDBOX / "sources" / "ci" / f"{sid8}.log").read_text())
    queue = (SANDBOX / "oncall" / "queue.jsonl").read_text()
    check("plan mode: on-call has the plan with the agent's reason", "Plan mode for orders-db" in queue
          and "leaked in CI" in queue)
    check("plan mode: the run is complete, nothing left open", eng8.open_items(sid8) == [], eng8.open_items(sid8))

    inv["orders-db"]["mode"] = "supervised"
    r = await eng8.call("prepare_rotation", {"credential": "orders-db", "evidence_id": ev8, "reason": "leaked in CI"})
    for svc in ("storefront", "worker", "cron"):
        await eng8.call("roll_consumer", {"credential": "orders-db", "consumer": svc, "reason": "move"})
    r = await eng8.call("revoke", {"credential": "orders-db", "reason": "every service moved"})
    check("supervised: the revoke waits for on-call", r.get("escalated") == "mode.supervised", r)
    check("supervised: the old key still works meanwhile", not store8.read("orders-db", 1).get("revoked"))
    eng8.policy.escalated.discard("orders-db")  # what the watcher does when on-call answers
    eng8.policy.approved.add("orders-db")
    r = await eng8.call("revoke", {"credential": "orders-db", "reason": "on-call approved"})
    check("supervised: after approval the revoke runs and the old key is proven dead",
          r.get("revoked") is True and r.get("proved_dead") is True, r)
    await eng8.http.aclose()

    print("9. a SaaS API key: rotated with a fraud bot on it; the provider's usage log shows what it did")
    sandbox.reset()
    store9 = SecretStore()
    redact9 = Redactor(lambda: {**store9.all_values(), **{v: "sandbox-admin" for v in sandbox.rotators().values()}})
    EventLog("scripted-payments", redact9).path.unlink(missing_ok=True)
    eng9 = Engine(store9, Scanner(store9, (SANDBOX / "boot" / "evidence_key").read_bytes(), list(sandbox.CREDENTIALS)),
                  redact9, KillSwitch(), EventLog("scripted-payments", redact9))
    sid9 = chaos.leak_api(store9)
    bot = asyncio.create_task(chaos.api_intruder(SANDBOX / "sources" / "tickets" / f"{sid9}.md", 2))
    await asyncio.sleep(5)  # the bot is already refunding money when the alert lands
    src9 = await eng9.call("read_source", {"source_id": sid9, "reason": "inspect"})
    ev9 = next((f["evidence_id"] for f in src9["scanner_findings"] if f["kind"] == "live_leak"), None)
    check("the scanner found the live payment key, and the agent only sees its label",
          ev9 is not None and "⟦payments-key@v1⟧" in src9["text"] and store9.read("payments-key")["password"] not in str(src9))
    live = await eng9.call("live_sessions", {"credential": "payments-key", "reason": "who calls with it"})
    clients9 = {x["client"]: x for x in live.get("sessions", [])}
    check("live sessions: our two services, plus an outsider calling itself storefront",
          {"storefront", "worker"} <= set(clients9)
          and any(k.startswith("external-") and v.get("claims_to_be") == "storefront" for k, v in clients9.items()), live)
    await eng9.call("prepare_rotation", {"credential": "payments-key", "evidence_id": ev9, "reason": "leaked"})
    for svc in ("storefront", "worker"):
        await eng9.call("roll_consumer", {"credential": "payments-key", "consumer": svc, "reason": "move"})
    r = await eng9.call("revoke", {"credential": "payments-key", "reason": "every service moved"})
    check("revoked with the bot still on the old key; a call with it is refused, and the bot is cut off",
          r.get("revoked") is True and r.get("proved_dead") is True and bool(r.get("outsider_sessions_cut")), r)
    await asyncio.sleep(4)  # the bot keeps trying the dead key
    al = await eng9.call("access_log", {"credential": "payments-key", "reason": "what did they do with it"})
    out = [c for c in al.get("clients", []) if c["client"].startswith("external-")]
    check("the provider's log shows the outsider's refunds and its refused calls after the revoke",
          bool(out) and out[0]["statements"].get("POST /v1/refunds", 0) >= 1 and out[0].get("refunded", 0) > 0
          and out[0]["failed_logins"] >= 1, al)
    inc = await eng9.call("file_incident", {"title": "payment key leaked in a ticket", "summary": "scripted", "reason": "x"})
    check("severity computed by code: breach", inc.get("severity") == "breach", inc)
    health9 = [await eng9._health(s) for s in ("storefront", "worker")]
    check("both services healthy on the new payment key", all(h["ok"] and h["versions"].get("payments-key") == 2
                                                              for h in health9), health9)
    bot.cancel()

    print("10. stop it happening again: fixes written by code, on branches, never merged")
    from halflife import fixes
    sid10 = chaos.leak_ci(store9)
    await eng9.call("read_source", {"source_id": sid10, "reason": "inspect"})
    r = await eng9.call("propose_fix", {"source_id": sid10, "reason": "the CI job dumps its environment"})
    check("a CI leak gets a fix branch that removes the env dump", r.get("proposed") is True
          and "Debug env dump" in r.get("diff", "") and r.get("merged") is False, r)
    check("main is untouched until a human merges", "Debug env dump" in
          (fixes.REPO / ".github/workflows/integration-tests.yml").read_text()
          and fixes.git("branch", "--show-current").strip() == "main")
    report = chaos.gitleaks_report(store9)
    from halflife.ingest import from_report
    sid11 = from_report(report)[0][0]
    await eng9.call("read_source", {"source_id": sid11, "reason": "inspect"})
    r = await eng9.call("propose_fix", {"source_id": sid11, "reason": "a key committed in a file"})
    check("a committed key gets a fix that loads it at deploy time, and the diff shows only its label",
          r.get("proposed") is True and "+REDIS_PASSWORD=  # set at deploy time" in r.get("diff", "")
          and store9.read("orders-cache")["password"] not in json.dumps(r), r)
    r = await eng9.call("propose_fix", {"source_id": "ticket-311", "reason": "the payment key leak"})
    check("a key a person pasted in a ticket gets no code fix", r.get("proposed") is False, r)
    r = await eng9.call("propose_fix", {"source_id": "no-such-source", "reason": "x"})
    check("no fix without a proven leak (policy)", r.get("blocked") == "fix.needs_evidence", r)

    print("11. Rotate now: an order gets its own signed evidence, and the key is rotated with no incident")
    from halflife import orders
    sid12 = orders.write("orders-cache", "operator")
    ev12 = eng9.scanner.mint("orders-cache", sid12)
    src12 = await eng9.call("read_source", {"source_id": sid12, "reason": "inspect the order"})
    check("the order reads as an order, not a leak", [f["kind"] for f in src12["scanner_findings"]] == ["rotation_order"], src12)
    await eng9.call("prepare_rotation", {"credential": "orders-cache", "evidence_id": ev12.id, "reason": "ordered"})
    for svc in ("storefront", "worker"):
        await eng9.call("roll_consumer", {"credential": "orders-cache", "consumer": svc, "reason": "move"})
    r = await eng9.call("revoke", {"credential": "orders-cache", "reason": "every service moved"})
    check("ordered rotation: old key revoked and proven dead", r.get("revoked") is True and r.get("proved_dead") is True, r)
    check("ordered rotation: nothing left open, nothing to scrub", eng9.open_items(sid12) == [], eng9.open_items(sid12))
    orders.close(sid12)
    r = await eng9.call("prepare_rotation", {"credential": "orders-cache", "evidence_id": eng9.scanner.mint("orders-cache", sid12).id,
                                             "reason": "the same order raised again"})
    check("the same order raised again cites the revoked key and is refused: never two rotations",
          r.get("blocked") == "evidence.stale_version", r)

    print("12. decoy keys: a login with the planted bait is cut off by code; the agent may only investigate")
    import time as _t

    from halflife import decoys
    from halflife.fixes import REPO
    bait = (REPO / decoys.BAIT).read_text()
    v1 = store9.read("orders-db-decoy")
    check("the bait is committed in the company repository, and no service uses it",
          f"{v1['identity']}:{v1['password']}@" in bait and "orders-db-decoy" not in json.dumps(sandbox.SERVICE_USES))
    since = _t.time() - 2
    thief = asyncio.create_task(chaos.intruder(REPO / decoys.BAIT, 1))
    sid13 = await decoys.wait(eng9, since, timeout=30)
    alarm = decoys.read(sid13) if sid13 else {}
    check("the trip is caught from the database log and answered by code within seconds",
          bool(sid13) and alarm.get("seconds_to_cut", 99) <= 10 and alarm.get("clients") == ["external-1"], alarm)
    check("the tripped login is refused now (proven), and its sessions are gone",
          alarm.get("proved_dead") is True and not await eng9.drivers["postgres"].clients([v1["identity"]]))
    v2 = store9.read("orders-db-decoy")
    check("fresh bait: the other login with a new password, committed where the old one was",
          v2["identity"] != v1["identity"] and f"{v2['identity']}:{v2['password']}@" in (REPO / decoys.BAIT).read_text())
    await asyncio.sleep(4)  # the intruder keeps trying the dead bait
    src13 = await eng9.call("read_source", {"source_id": sid13, "reason": "the alarm"})
    check("the alarm reads as a decoy alarm with the cut already done",
          [f["kind"] for f in src13["scanner_findings"]] == ["decoy_alarm"], src13)
    r = await eng9.call("prepare_rotation", {"credential": "orders-db-decoy", "evidence_id": src13["scanner_findings"][0]["evidence_id"],
                                             "reason": "rotate the decoy"})
    check("the policy refuses any change to a decoy", r.get("blocked") == "tier.decoy_code_only", r)
    al = await eng9.call("access_log", {"credential": "orders-db-decoy", "reason": "what did they run"})
    out13 = [c for c in al.get("clients", []) if c["client"].startswith("external-")]
    check("the access log shows what the intruder ran and its refused logins after the cut",
          bool(out13) and out13[0]["sessions"] >= 1 and sum(out13[0]["statements"].values()) >= 1
          and out13[0]["failed_logins"] >= 1, al)
    inc13 = await eng9.call("file_incident", {"title": "decoy key used", "summary": "scripted", "reason": "x"})
    check("severity computed by code: breach", inc13.get("severity") == "breach", inc13)
    check("no second alarm for the intruder retrying the disabled bait",
          await decoys.sweep(eng9, since) == [])
    since2 = _t.time() - 1
    works = await eng9.drivers["postgres"].can_login(v2["identity"], v2["password"])
    check("the fresh bait works, and it is armed: a login with it is the next alarm",
          works and bool(await decoys.wait(eng9, since2, timeout=15)))
    thief.cancel()
    await eng9.http.aclose()
    failed = [n for n, ok in checks if not ok]
    print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed" + (f"; FAILED: {failed}" if failed else ""))
    return not failed


sys.exit(0 if asyncio.run(main()) else 1)
