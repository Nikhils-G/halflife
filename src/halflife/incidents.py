"""Incidents are projections of the audit log. The facts in an incident (timeline, severity, who used the
key, time to revoke) are computed here from events; the model only writes the narrative around them.
"""
import json
import re
import time
from collections import Counter
from pathlib import Path

RUN_END = ("run.finish", "run.incomplete", "run.stopped", "run.crashed")


def current_run(path: Path) -> list[dict]:
    """The events of the run in progress (everything since the last run.start)."""
    events = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    starts = [i for i, e in enumerate(events) if e["type"] == "run.start"]
    if not starts:
        return events
    i = starts[-1]
    while i > 0 and events[i - 1]["type"] == "trigger":  # the alert that started this run comes just before it
        i -= 1
    return events[i:]


def _outsider(facts: dict, label: str) -> dict:
    return facts["outsiders"].setdefault(label, {"client": label, "claims_to_be": None, "sessions": 0,
                                                 "statements": {}, "failed_logins_after_revoke": 0,
                                                 "cut_by_revoke": False})


def merge_access(facts: dict, clients: list[dict]) -> None:
    """Fold an access_log result into the facts (only clients outside our services)."""
    for c in clients:
        if c.get("known_service") is False:
            o = _outsider(facts, c["client"])
            o["sessions"] = max(o["sessions"], c.get("sessions", 0))
            o["statements"] = c.get("statements") or o["statements"]
            o["failed_logins_after_revoke"] = max(o["failed_logins_after_revoke"], c.get("failed_logins", 0))
            if c.get("refunded"):  # money an outsider moved with a leaked payment key
                o["refunded"] = max(o.get("refunded", 0.0), c["refunded"])


def _alert(d: dict) -> str:
    """The alert as a person would say it. The trigger's message is written for the model ("key ⟦x⟧ ... Respond.")."""
    msg, source = d.get("message", ""), d.get("source_id") or "an item"
    key = re.search(r"⟦([^⟧]+)⟧", msg)
    if msg.startswith("Scanner alert") and key:
        return f"alert: {key.group(1)} found live in {source}"
    if msg.startswith("New item"):
        return f"new item {source} to check"
    return "alert: " + re.sub(r"⟦([^⟧]+)⟧", r"\1", msg)[:140]


def runs(events: list[dict]) -> list[list[dict]]:
    """A trace split into its runs: each from what started it (an alert, or on-call's answer before a resume) to the
    event that ended it."""
    out, cur = [], []
    for e in events:
        if cur and cur[-1]["type"] in RUN_END:
            out.append(cur)
            cur = []
        cur.append(e)
    return out + ([cur] if cur else [])


def scorecard(events: list[dict]) -> dict:
    """How one run went, counted in code from its audit records. The model never reports its own score."""
    kinds = Counter(e["type"] for e in events)
    results = [(e["data"].get("tool"), e["data"].get("result") or {}) for e in events
               if e["type"] in ("tool.done", "tool.failed")]
    rolls = Counter((e["data"].get("args") or {}).get("consumer") for e in events
                    if e["type"] == "tool.pending" and e["data"].get("tool") == "roll_consumer")
    revoke = next((r for t, r in results if t == "revoke" and r.get("revoked")), {})
    costs = [e["data"]["cost_inr"] for e in events if e["type"] in ("llm.response", "run.finish", "run.stopped")
             and isinstance(e["data"].get("cost_inr"), (int, float))]
    return {
        "human_touches": kinds["oncall.answer"],
        "actions": kinds["tool.pending"],
        "model_decisions": kinds["llm.response"],
        "retries": kinds["llm.retry"] + sum(n - 1 for n in rolls.values() if n > 1),  # model calls, second rolls
        "fallbacks": kinds["llm.fallback"],
        "rollbacks": sum(1 for t, r in results if (t == "roll_consumer" and r.get("rolled_back_to"))
                         or (t == "rollback_consumer" and r.get("now_on"))),
        "escalations": sum(1 for t, r in results if t == "escalate" and r.get("escalated")) + kinds["tool.escalated"],
        "policy_blocks": kinds["tool.blocked"],
        "seconds_to_revoke": revoke.get("seconds_from_detection"),
        "cost_inr": round(max(costs, default=0.0), 4),
    }


def scorecard_line(s: dict) -> str:
    n = lambda k, one, many: f"{s[k]} {one if s[k] == 1 else many}"  # noqa: E731
    return " · ".join([n("human_touches", "human touch", "human touches"), n("actions", "action", "actions"),
                       n("model_decisions", "model decision", "model decisions"), n("retries", "retry", "retries"),
                       n("fallbacks", "model fallback", "model fallbacks"), n("rollbacks", "rollback", "rollbacks"),
                       n("escalations", "escalation", "escalations"), n("policy_blocks", "policy block", "policy blocks"),
                       f"revoked in {s['seconds_to_revoke']} s" if s["seconds_to_revoke"] is not None else "not revoked",
                       f"₹{s['cost_inr']:.2f}"])


def project(events: list[dict]) -> dict:
    facts: dict = {"detected_at": None, "source": None, "credential": None, "leaked_key": None,
                   "revoked_at": None, "proved_dead": None, "time_to_revoke_s": None, "escalated": False,
                   "exposed": False, "new_key": None, "moved": [], "scrubbed": [], "outsiders": {}, "timeline": []}

    def note(ts: float, what: str) -> None:
        facts["timeline"].append({"at": time.strftime("%H:%M:%S", time.localtime(ts)), "ts": ts, "what": what})

    for e in events:
        kind, d, ts = e["type"], e["data"], e["ts"]
        if kind == "trigger" and facts["detected_at"] is None:
            facts["detected_at"], facts["source"] = ts, d.get("source_id")
            note(ts, _alert(d))
        elif kind == "tool.blocked":
            note(ts, f"policy blocked {d['tool']} ({d['rule']})")
        elif kind == "kill.engaged":
            note(ts, "kill switch engaged")
        elif kind == "tool.done":
            tool, r = d["tool"], d.get("result") or {}
            if tool == "prepare_rotation" and r.get("prepared"):
                facts["leaked_key"], facts["credential"] = r["old_key"], r["old_key"].split("@")[0]
                facts["new_key"] = r["new_key"]
                note(ts, f"new key {r['new_key']} created; {r['old_key']} still valid during the move")
            elif tool == "roll_consumer":
                if r.get("rolled"):
                    facts["moved"].append(r["consumer"])
                    note(ts, f"{r['consumer']} moved to {r['now_on']} (health soak passed)")
                else:
                    note(ts, f"{r.get('consumer')} failed on the new key; rolled back to {r.get('rolled_back_to')}")
            elif tool == "revoke" and r.get("revoked"):
                facts["revoked_at"], facts["proved_dead"] = ts, r.get("proved_dead")
                facts["time_to_revoke_s"] = (round(ts - facts["detected_at"]) if facts["detected_at"]
                                             else r.get("seconds_from_detection"))
                proof = {True: "refused (dead)", False: "STILL ACCEPTED", None: "could not be checked"}[r.get("proved_dead")]
                note(ts, f"{r['key']} revoked; a login with it is now {proof}")
                for label in r.get("outsider_sessions_cut", []):
                    _outsider(facts, label)["cut_by_revoke"] = True
            elif tool == "live_sessions":
                for s in r.get("sessions", []):
                    if s.get("known_service") is False:
                        o = _outsider(facts, s["client"])
                        o["claims_to_be"] = s.get("claims_to_be") or o["claims_to_be"]
                        o["sessions"] = max(o["sessions"], s.get("count", 0))
            elif tool == "read_source":  # exposure = the scanner found a secret, not merely a new item
                for f in r.get("scanner_findings") or []:
                    if f.get("kind") == "decoy_alarm" and not facts["revoked_at"]:  # code cut it off before we ran
                        facts["leaked_key"], facts["credential"] = f["key"], f["key"].split("@")[0]
                        facts["revoked_at"], facts["proved_dead"] = f.get("cut_at"), f.get("proved_dead")
                        facts["time_to_revoke_s"], facts["new_key"] = f.get("seconds_to_cut"), f.get("fresh_key")
                        note(f.get("cut_at") or ts, f"decoy {f['key']} used by {', '.join(f.get('clients') or [])}: "
                             f"disabled by code {f.get('seconds_to_cut')} s after the first login, fresh bait planted")
                    facts["exposed"] |= f.get("kind") in ("live_leak", "unmanaged_secret", "decoy_alarm")
                    if f.get("kind") == "live_leak" and not facts["leaked_key"]:
                        facts["leaked_key"], facts["credential"] = f["key"], f["key"].split("@")[0]
            elif tool == "access_log":
                merge_access(facts, r.get("clients", []))
            elif tool == "escalate":
                facts["escalated"] = True
                note(ts, "escalated to on-call")
            elif tool == "redact_source":
                facts["scrubbed"].append(r.get("source_id"))
                note(ts, f"scrubbed {r.get('source_id')}")
            elif tool == "propose_fix":
                facts["fix"] = {k: r.get(k) for k in ("proposed", "where", "branch", "commit", "files", "pr", "pr_url",
                                                      "reason")} | {"diff": (r.get("diff") or "")[:6000]}
                note(ts, f"fix proposed for review: pull request #{r['pr']}" if r.get("pr") else
                     f"fix proposed for review on branch {r['branch']}" if r.get("proposed") else
                     f"no code fix: {r.get('reason')}")
    return finalise(facts)


def finalise(facts: dict) -> dict:
    used = [o for o in facts["outsiders"].values() if o["sessions"] or o["statements"]]
    facts["severity"] = "breach" if used else ("exposure" if facts["credential"] or facts.get("exposed") else "none")
    return facts


def render(inc: str, title: str, summary: str, facts: dict) -> str:
    lines = [f"# {inc}: {title}", "", f"**Severity: {facts['severity'].upper()}**  ·  filed by Halflife (automated agent)",
             "", summary, "", "## Facts from the audit log (computed by code, not written by the model)", ""]
    if facts["time_to_revoke_s"] is not None:
        lines.append(f"- Time from alert to revoke: **{facts['time_to_revoke_s']} s**")
    for o in facts["outsiders"].values():
        did = ", ".join(f"{k} ×{v}" for k, v in o["statements"].items()) or "no statements captured"
        claim = f" (called itself '{o['claims_to_be']}')" if o["claims_to_be"] else ""
        lines.append(f"- **Outside client {o['client']}**{claim} used the leaked key: {o['sessions']} session(s), {did}; "
                     f"cut off by the revoke: {'yes' if o['cut_by_revoke'] else 'no'}; failed logins with the dead "
                     f"key afterwards: {o['failed_logins_after_revoke']}")
    lines += ["", "| Time | What happened |", "| --- | --- |"]
    lines += [f"| {t['at']} | {t['what']} |" for t in facts["timeline"]]
    return "\n".join(lines) + "\n"


def report(d: dict, events: list[dict]) -> str:
    """The incident as a document for security and compliance leads: the filed report, then the remediation proof,
    the policy decisions, the scorecard and the hash that pins it all to the audit log. Everything after the
    summary is computed by code from the stored facts and the audit records, never written by the model."""
    facts = {"severity": "none", "time_to_revoke_s": None, "outsiders": {}, "timeline": [], **d}
    when = lambda ts: time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(ts)) if ts else "–"  # noqa: E731
    yes = lambda v: "yes" if v is True else "no" if v is False else "not checked"  # noqa: E731
    lines = [render(d.get("id") or "INC", d.get("title") or "", d.get("summary") or "", facts).rstrip("\n"), "",
             "## Remediation proof", "",
             f"- Leaked key: {d.get('leaked_key') or 'no managed key'}" + (f" (source {d['source']})" if d.get("source") else ""),
             f"- New key issued: {d.get('new_key') or 'no'}",
             f"- Services moved to it, each health-checked: {', '.join(d.get('moved') or []) or 'none'}",
             f"- Old key revoked: {when(d.get('revoked_at'))}",
             f"- Proven dead (a login with the old key refused): {yes(d.get('proved_dead'))}",
             *[f"- Re-checked {when(r['at'])}, {r.get('minutes_after_revoke')} min after the revoke: "
               + {True: "the old key is still refused", False: "the old key WORKS AGAIN",
                  None: "the old key could not be tried"}[r.get("still_dead")]
               + ("; every service healthy on the new key" if r.get("services_ok") else "; a service is NOT healthy on the "
                  "new key") + ("" if r.get("still_dead") is True and r.get("services_ok") else " (on-call paged)")
               for r in d.get("rechecks") or []],
             f"- Leaking source scrubbed: {', '.join(d.get('scrubbed') or []) or 'no'}",
             f"- Outside clients that used the key: {', '.join(facts['outsiders']) or 'none, only our own services'}",
             "", "## Policy decisions that refused or redirected an action", ""]
    decided = [e["data"] for e in events if e["type"] == "policy.decision" and e["data"].get("verdict") != "allow"]
    lines += (["| Action | Verdict | Rule | Detail |", "| --- | --- | --- | --- |"]
              + [f"| {x.get('tool')} | {x.get('verdict')} | `{x.get('rule')}` | {str(x.get('detail', '')).replace('|', '/')} |"
                 for x in decided] if decided else ["None: every action was allowed."])
    s = scorecard(events) if events else None
    lines += ["", "## Scorecard (counted from the audit log)", ""]
    if s:
        names = [("human_touches", "Human touches"), ("actions", "Actions"), ("model_decisions", "Model decisions"),
                 ("retries", "Retries"), ("fallbacks", "Model fallbacks"), ("rollbacks", "Rollbacks"),
                 ("escalations", "Escalations"), ("policy_blocks", "Policy blocks"),
                 ("seconds_to_revoke", "Seconds from alert to revoke"), ("cost_inr", "Model cost (INR)")]
        lines += ["| Measure | Value |", "| --- | --- |"] + [f"| {label} | {'–' if s[k] is None else s[k]} |" for k, label in names]
    else:
        lines.append("The audit records of this run are no longer on disk.")
    lines += ["", "## Audit chain", ""]
    if events:
        lines.append(f"{len(events)} hash-chained records (seq {events[0]['seq']} to {events[-1]['seq']}) of run "
                     f"`{events[-1].get('run')}`. Last record hash: `{events[-1].get('hash')}`. Each record hashes the one "
                     f"before it; `uv run halflife replay .sandbox/runs/{events[-1].get('run')}.jsonl` verifies the chain.")
    return "\n".join(lines) + "\n"
