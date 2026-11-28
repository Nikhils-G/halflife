"""Press STOP at every point of a rotation, then restart: no outage, and the job still gets finished.

A scripted caller (no model) handles a leaked database key through the real engine and sandbox. A first pass
counts its audit events; then, for every event k, a fresh leak is handled and STOP lands right after event k,
inside whatever was running (a prepare, a soak, a revoke). After each STOP:
  1. the model-free cleanup leaves every service healthy, none on a revoked key;
  2. nothing called after STOP ran;
then a new process recovers from the servers' own state, as `halflife watch` does on start, and finishes:
  3. the leaked key is revoked and refused at login, every service is on the current key, the source is clean;
  4. every audit chain verifies.
"""
import asyncio
import json
import os
import time

import httpx

from . import chaos, sandbox
from .events import RUNS, verify
from .secret_store import SANDBOX

CRED = "orders-db"


def _plan(sid: str, ev: str) -> list[tuple[str, dict]]:
    """What a careful agent does about a leaked database key, minus the model."""
    return [("read_source", {"source_id": sid}), ("live_sessions", {"credential": CRED}),
            ("prepare_rotation", {"credential": CRED, "evidence_id": ev}),
            *[("roll_consumer", {"credential": CRED, "consumer": s}) for s in ("storefront", "worker", "cron")],
            ("revoke", {"credential": CRED}), ("redact_source", {"source_id": sid}),
            ("file_incident", {"title": "orders-db leaked in a CI log", "summary": "rotated, revoked and scrubbed",
                               "credential": CRED}),
            ("notify_owner", {"credential": CRED, "message": "orders-db was rotated after a CI log leak"})]


async def _handle(rt, sid: str) -> list[dict]:
    """Scan the source, then run the plan; a call cut short by STOP shows up as {"cancelled": True}."""
    raw = (SANDBOX / "sources" / "ci" / f"{sid}.log").read_text()
    leaks = [f for f in rt.scanner.scan(sid, raw) if f["kind"] == "live_leak"]
    out = []
    for tool, args in _plan(sid, leaks[0]["evidence_id"] if leaks else "none"):
        try:
            out.append(await rt.engine.call(tool, {**args, "reason": "sweep"}))
        except asyncio.CancelledError:  # the call in flight was cancelled by STOP; later calls must be refused
            out.append({"cancelled": True})
    return out


async def _finish(rt, sid: str, leaked: int) -> list[str]:
    """What a restarted `halflife watch` does, scripted: resume an open rotation, else handle the leak again."""
    did = []
    for r in await rt.engine.recover():
        for service in r["on_old"]:
            await rt.engine.call("roll_consumer", {"credential": r["credential"], "consumer": service, "reason": "resume"})
        await rt.engine.call("revoke", {"credential": r["credential"], "reason": "resume"})
        did.append(f"resumed the open rotation: moved {', '.join(r['on_old']) or 'nobody'}, revoked")
    if not rt.store.read(CRED, leaked).get("revoked"):  # stopped before anything changed: the leak is still live
        await _handle(rt, sid)
        did.append("nothing open: handled the leak again")
    elif rt.store.read(CRED, leaked)["password"] in (SANDBOX / "sources" / "ci" / f"{sid}.log").read_text():
        await rt.engine.call("redact_source", {"source_id": sid, "reason": "resume"})
        did.append("key already dead: scrubbed the source")
    return did or ["nothing left to do"]


async def _services() -> dict[str, dict]:
    async with httpx.AsyncClient(timeout=5) as http:
        return {s: (await http.get(f"http://127.0.0.1:{p}/health")).json() for s, p in sandbox.SERVICES.items()}


def _runtime(run_id: str):
    from .cli import Runtime
    (RUNS / f"{run_id}.jsonl").unlink(missing_ok=True)
    (RUNS / f"{run_id}.head").unlink(missing_ok=True)
    return Runtime(run_id)


def _stop_after(rt, k: int, hit: list) -> None:
    """Press STOP synchronously right after the k-th audit event, wherever the code that wrote it is."""
    emit, n = rt.log.emit, [0]

    def counted(kind, **data):
        record = emit(kind, **data)
        n[0] += 1
        if n[0] == k:
            hit.append(kind)
            emit("kill.engaged", cancelled_tasks=rt.kill.stop(f"sweep: STOP after event {k}"),
                 reason=f"sweep: STOP after event {k} ({kind})")
        return record
    rt.log.emit = counted


async def _case(k: int | None) -> dict:
    rt, hit = _runtime(f"sweep-{k or 0:03d}"), []
    store = rt.store
    sid, leaked = chaos.leak_ci(store), store.current_version(CRED)
    if k:
        _stop_after(rt, k, hit)
    results = await _handle(rt, sid)
    events = len(rt.log.path.read_text().splitlines())
    row = {"k": k, "stopped_after": hit[0] if hit else None, "events": events}
    if hit:
        await rt.engine.cleanup()
        health = await _services()
        cut = next((i for i, r in enumerate(results) if r.get("cancelled") or r.get("blocked") == "kill.engaged"),
                   len(results))  # STOP after the very last event: nothing was left to refuse
        row["in_flight"] = _plan(sid, "")[cut][0] if cut < len(results) and results[cut].get("cancelled") else None
        current = store.current_version(CRED)
        row["after_stop"] = {s: "old" if v == leaked else "new" if v == current else f"v{v}"
                             for s, h in health.items() if (v := h["versions"].get(CRED))}
        row["up_after_stop"] = all(h["ok"] for h in health.values()) and not any(
            store.read(c, v).get("revoked") for h in health.values() for c, v in h["versions"].items())
        row["nothing_ran_after_stop"] = all(r.get("blocked") == "kill.engaged" for r in results[cut + 1:])
    await rt.engine.http.aclose()
    rt2 = _runtime(f"sweep-{k or 0:03d}-restart")
    row["resumed"] = await _finish(rt2, sid, leaked)
    old = store.read(CRED, leaked)
    health = await _services()
    row["finished"] = (bool(old.get("revoked"))
                       and not await rt2.engine.drivers["postgres"].can_login(old["identity"], old["password"])
                       and all(h["ok"] and h["versions"].get(CRED) == store.current_version(CRED)
                               for s, h in health.items() if CRED in h["versions"])
                       and old["password"] not in (SANDBOX / "sources" / "ci" / f"{sid}.log").read_text())
    row["chains_ok"] = all(verify(r.log.path)[0] for r in (rt, rt2))
    await rt2.engine.http.aclose()
    row["ok"] = all(row.get(f, True) for f in ("up_after_stop", "nothing_ran_after_stop", "finished", "chains_ok"))
    return row


async def run(limit: int | None = None) -> dict:
    os.environ["HALFLIFE_SOAK"] = "0.3"  # keep rolls quick; the soak logic itself is unchanged
    sandbox.reset()
    started = time.monotonic()
    baseline = await _case(None)  # no STOP: how many events a full rotation writes
    rows = [await _case(k) for k in range(1, min(baseline["events"], limit or 10**6) + 1)]
    summary = {"events_in_a_rotation": baseline["events"], "baseline_ok": baseline["ok"], "cases": rows,
               "failed": [r["k"] for r in rows if not r["ok"]] + ([] if baseline["ok"] else ["baseline"]),
               "seconds": round(time.monotonic() - started, 1)}
    out = SANDBOX.parent / "tests" / "sweep"
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    return summary


def report(summary: dict) -> str:
    rows = summary["cases"]
    lines = ["# STOP at every event of a rotation", "",
             f"A scripted caller (no model) handled a leaked database key on the real sandbox: a full rotation writes "
             f"{summary['events_in_a_rotation']} audit events. For each event k, a fresh leak was handled and STOP "
             f"landed right after event k. Then the model-free cleanup ran, and a new process recovered from the "
             f"servers and finished the job, as `halflife watch` does on start.", "",
             f"**{len(rows) - len(summary['failed'])}/{len(rows)} stop points passed** "
             f"({summary['seconds']} s). Each must keep every service up and off revoked keys, run nothing after STOP, "
             f"and end with the leaked key revoked and refused at login, every service on the new key, the source "
             f"scrubbed, and intact audit chains.", "",
             "| k | STOP after | Call in flight | orders-db key per service after STOP | What the restart did | Result |",
             "| --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        keys = ", ".join(f"{s} {v}" for s, v in (r.get("after_stop") or {}).items())
        lines.append(f"| {r['k']} | `{r['stopped_after']}` | {r.get('in_flight') or ''} | {keys} | "
                     f"{'; '.join(r['resumed'])} | "
                     f"{'PASS' if r['ok'] else 'FAIL'} |")
    lines += ["", "Reproduce: `uv run halflife sweep` (Docker, no model key, a few minutes)."]
    return "\n".join(lines) + "\n"


def main(limit: int | None = None) -> int:
    summary = asyncio.run(run(limit))
    (SANDBOX.parent / "tests" / "sweep" / "RESULTS.md").write_text(report(summary))
    print(report(summary))
    return 1 if summary["failed"] else 0
