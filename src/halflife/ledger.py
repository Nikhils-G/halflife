"""Since launch: one hash-chained record per finished incident, kept when the sandbox is reset.

The sandbox's own incidents (.sandbox/tracker) go with every `halflife up`. This ledger (.sandbox/ledger) is touched
by neither a reset nor a deploy, so a demo that starts fresh every day still shows everything it handled since it
was launched. Each record keeps a copy of that incident's audit records (the newest KEEP_TRACES copies stay, so disk
use is bounded) and the hash of the last of them.
"""
import json
import statistics
from collections import Counter
from pathlib import Path

from . import incidents
from .events import EventLog, verify
from .secret_store import SANDBOX

LEDGER = SANDBOX / "ledger"
KEEP_TRACES = 300
BEFORE = "before the ledger"  # incidents found in older watcher logs, whose trigger was not recorded


def add(inc: dict, events: list[dict], trigger: str, root: Path = LEDGER) -> dict:
    """Append one finished incident. events: the audit records of the run that handled it (already redacted)."""
    traces = root / "traces"
    traces.mkdir(parents=True, exist_ok=True)
    log = EventLog("ledger", root=root)
    name = f"{log.seq + 1:05d}-{inc.get('id') or 'INC'}.jsonl"
    (traces / name).write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events))
    for old in sorted(traces.glob("*.jsonl"))[:-KEEP_TRACES]:
        old.unlink()  # the newest traces stay; every record stays
    score = incidents.scorecard(events)
    return log.emit("incident.closed", incident=inc.get("id"), filed_at=inc.get("filed_at"), trigger=trigger,
                    source=inc.get("source"), severity=inc.get("severity"), credential=inc.get("credential"),
                    seconds_to_revoke=score["seconds_to_revoke"], proved_dead=inc.get("proved_dead"),
                    policy_blocks=score["policy_blocks"], human_touches=score["human_touches"],
                    cost_inr=score["cost_inr"], trace=name, trace_head=events[-1].get("hash") if events else None)


def add_rotation(order: dict, events: list[dict], root: Path = LEDGER) -> dict | None:
    """A finished rotation order: nothing leaked, so it is kept apart from the incidents and their figures."""
    revoke = next((e for e in events if e["type"] == "tool.done" and e["data"].get("tool") == "revoke"
                   and (e["data"].get("result") or {}).get("revoked")), None)
    if revoke is None:
        return None  # refused or unfinished: there is nothing to keep
    traces = root / "traces"
    traces.mkdir(parents=True, exist_ok=True)
    log = EventLog("ledger", root=root)
    name = f"{log.seq + 1:05d}-{order.get('id', 'order')}.jsonl"
    (traces / name).write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events))
    for old in sorted(traces.glob("*.jsonl"))[:-KEEP_TRACES]:
        old.unlink()
    start = next((e["ts"] for e in events if e["type"] == "trigger"), revoke["ts"])
    r, score = revoke["data"]["result"], incidents.scorecard(events)
    return log.emit("rotation.closed", order=order.get("id"), at=revoke["ts"], trigger=order.get("requested_by"),
                    credential=order.get("credential"), key=r.get("key"), seconds=round(revoke["ts"] - start),
                    proved_dead=r.get("proved_dead"), human_touches=score["human_touches"], cost_inr=score["cost_inr"],
                    trace=name, trace_head=events[-1].get("hash") if events else None)


def start(runs: Path, root: Path = LEDGER) -> int:
    """First start only: open the ledger and fill it from the watcher logs already on disk. Returns records added."""
    if (root / "ledger.jsonl").exists():
        return 0
    EventLog("ledger", root=root).emit("ledger.start", note="opened; earlier incidents read back from watcher logs")
    added = 0
    for path in sorted(runs.glob("watch-*.jsonl")):
        events = [json.loads(line) for line in path.read_text().splitlines()]
        for run in incidents.runs(events):
            facts = incidents.project(run)
            for e in run:
                if e["type"] == "incident.filed":
                    d = e["data"]
                    add({"id": d.get("incident"), "filed_at": e["ts"], "source": facts.get("source"),
                         "severity": d.get("severity"), "credential": d.get("credential"),
                         "proved_dead": facts.get("proved_dead")}, run, BEFORE, root)
                    added += 1
    return added


def entries(root: Path = LEDGER) -> list[dict]:
    path = root / "ledger.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def summary(records: list[dict], root: Path = LEDGER) -> dict:
    closed = [r["data"] for r in records if r["type"] == "incident.closed"]
    rotated = [r["data"] for r in records if r["type"] == "rotation.closed"]
    secs = [d["seconds_to_revoke"] for d in closed if d.get("seconds_to_revoke") is not None]
    times = [d["filed_at"] for d in closed if d.get("filed_at")] + [r["ts"] for r in records if r["type"] == "ledger.start"]
    path = root / "ledger.jsonl"
    ok, _, detail = verify(path) if path.exists() else (True, 0, "no incidents yet")
    return {"since": min(times) if times else None,
            "incidents": len(closed),
            "keys_revoked_and_proven_dead": sum(1 for d in closed if d.get("proved_dead") is True),
            "median_seconds_to_revoke": statistics.median(secs) if secs else None,
            "policy_blocks": sum(d.get("policy_blocks") or 0 for d in closed),
            "human_touches": sum(d.get("human_touches") or 0 for d in closed + rotated),
            "spend_inr": round(sum(d.get("cost_inr") or 0 for d in closed + rotated), 2),
            "rotations": len(rotated),
            "rotations_proven_dead": sum(1 for d in rotated if d.get("proved_dead") is True),
            "last_at": max((d["filed_at"] for d in closed if d.get("filed_at")), default=None),
            "by_trigger": dict(Counter(d.get("trigger") for d in closed)),
            "chain_ok": ok, "chain_detail": detail}
