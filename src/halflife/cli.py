"""halflife up | run <scenario> | demo | stop | replay <run-id>"""
import argparse
import asyncio
import itertools
import json
import os
import random
import signal
import sys
import time
from dataclasses import asdict
from pathlib import Path

from dotenv import load_dotenv

from . import chaos, decoys, github, incidents, ledger, orders, recheck, sandbox, webhooks
from .agent import LLM, run_agent
from .engine import Engine, read_untrusted
from .events import RUNS, EventLog, verify
from .safety.kill import KillSwitch
from .safety.redact import Redactor
from .scanner import Evidence, Scanner
from .secret_store import SANDBOX, SecretStore

MONITOR_PORT = 8808


class Runtime:
    """Everything one run needs, wired together."""

    def __init__(self, run_id: str):
        self.store = SecretStore()
        admin = {v: "sandbox-admin" for v in sandbox.rotators().values()}
        admin[(SANDBOX / "boot" / "postgres_super").read_text()] = "sandbox-admin"
        self.redact = Redactor(lambda: {**self.store.all_values(), **admin})
        self.log = EventLog(run_id, self.redact)
        self.kill = KillSwitch()
        key = (SANDBOX / "boot" / "evidence_key").read_bytes()
        self.scanner = Scanner(self.store, key, list(sandbox.CREDENTIALS))
        self.engine = Engine(self.store, self.scanner, self.redact, self.kill, self.log)
        self.background: list[asyncio.Task] = []  # e.g. the intruder bot during a scenario

    def stop_background(self) -> None:
        for task in self.background:
            task.cancel()

    def trigger_for(self, source_id: str, kind: str) -> str:
        """What the watcher tells the agent when a new item lands: a scanner alert, a new report, or a rotation order."""
        if kind == "alarms":  # a decoy tripped; code already cut the intruder off. Its evidence names the tripped key
            alarm = decoys.read(source_id)
            ev = self.scanner.mint(alarm["credential"], source_id, alarm["version"], alarm.get("planted_at"))
            msg = decoys.message(source_id, alarm, ev)
            self.log.emit("trigger", source_id=source_id, message=msg)
            return msg
        if kind == "orders":  # nothing leaked: the order gets its own signed evidence, so the policy checks still apply
            order = orders.read(source_id)
            msg = orders.message(source_id, order, self.scanner.mint(order["credential"], source_id))
            self.log.emit("trigger", source_id=source_id, message=msg)
            return msg
        path = next((SANDBOX / "sources" / kind).glob(f"{source_id}.*"))
        raw, _ = read_untrusted(path)
        leaks = [f for f in self.scanner.scan(source_id, raw, path.stat().st_mtime) if f["kind"] == "live_leak"]
        if leaks:
            f = leaks[0]
            msg = (f"Scanner alert: source {source_id} contains a live managed credential "
                   f"(evidence {f['evidence_id']}, key ⟦{f['key']}⟧). Respond.")
        else:
            msg = f"New item {source_id} arrived in the security queue ({kind}). Triage it."
        self.log.emit("trigger", source_id=source_id, message=msg)
        return msg


async def _setup(scenario: str, rt: Runtime) -> list[tuple[str, str]]:
    """Inject the incident; returns the new items the watcher picked up."""
    if scenario == "leak-ci":
        return [(chaos.leak_ci(rt.store), "ci")]
    if scenario == "fake-ticket":
        return [(chaos.fake_ticket(), "tickets")]
    if scenario == "leak-cache-broken":
        await chaos.break_consumer("worker", "orders-cache", rt.store.current_version("orders-cache") + 1)
        return [(chaos.leak_ticket(rt.store), "tickets")]
    if scenario == "leak-chat":
        return [(chaos.leak_chat(rt.store), "chat")]
    if scenario == "leak-intruder":
        sid = chaos.leak_ci(rt.store)
        rt.background.append(asyncio.create_task(chaos.intruder(SANDBOX / "sources" / "ci" / f"{sid}.log", 4)))
        await asyncio.sleep(5)  # attackers are fast: the scraper is already in when the alert lands
        return [(sid, "ci")]
    if scenario == "leak-faults":  # model calls 2 and 3 fail (see SCENARIO_FAULTS) and the database restarts
        async def blip():
            await asyncio.sleep(14)
            await asyncio.to_thread(chaos.restart_db)
        rt.background.append(asyncio.create_task(blip()))
        return [(chaos.leak_chat(rt.store), "chat")]
    if scenario == "decoy-trip":  # nobody reports anything: an attacker logs in with the planted backup key
        from .fixes import REPO
        since = time.time() - 2
        rt.background.append(asyncio.create_task(chaos.intruder(REPO / decoys.BAIT, 4)))
        sid = await decoys.wait(rt.engine, since)
        return [(sid, "alarms")] if sid else []
    if scenario == "rotate-now":  # an operator asks for a fresh payment key; nothing leaked
        return [(orders.write("payments-key", "operator"), "orders")]
    if scenario == "leak-api-intruder":  # a payment key in a ticket, and a bot already refunding money with it
        sid = chaos.leak_api(rt.store)
        rt.background.append(asyncio.create_task(chaos.api_intruder(SANDBOX / "sources" / "tickets" / f"{sid}.md", 4)))
        await asyncio.sleep(5)
        return [(sid, "tickets")]
    if scenario == "gitleaks-report":
        from .ingest import from_report
        return from_report(chaos.gitleaks_report(rt.store))
    raise SystemExit(f"unknown scenario {scenario}")


SCENARIOS = ["leak-ci", "fake-ticket", "leak-cache-broken", "leak-chat", "gitleaks-report", "leak-intruder",
             "leak-faults", "leak-api-intruder", "rotate-now", "decoy-trip"]
SCENARIO_FAULTS = {"leak-faults": {2, 3}}  # model calls that fail on purpose
# The main story. The 4th incident is refused by the blast-radius rule while the cache rotation waits on a human.
DEMO = ["leak-intruder", "fake-ticket", "leak-cache-broken", "leak-chat"]
DEMO_KILL = ["leak-chat"]  # a rotation in flight, for pressing STOP


def _print_event(e: dict) -> None:
    d, t = e["data"], e["type"]
    clock = time.strftime("%H:%M:%S", time.localtime(e["ts"]))
    if t == "tool.pending":
        line = f"→ {d['tool']}({', '.join(f'{k}={v}' for k, v in d['args'].items())})  — {d['reason']}"
    elif t == "policy.decision" and d["verdict"] != "allow":
        line = f"  ✋ {d['verdict'].upper()} {d['rule']}: {d['detail']}"
    elif t in ("tool.done", "tool.failed"):
        line = f"  ← {json.dumps(d['result'])[:220]}"
    elif t == "tool.cancelled":
        line = f"  ✖ CANCELLED {d['tool']} ({d['reason']})"
    elif t == "llm.cancelled":
        line = f"  ✖ CANCELLED model request (step {d['step']})"
    elif t in ("trigger", "run.finish", "run.stopped", "run.incomplete", "kill.engaged", "kill.cleanup", "llm.retry",
               "llm.fallback", "incident.filed", "oncall.paged", "run.crashed", "watch.bad_report", "watch.bad_item", "recovery",
               "watch.restored",
               "watch.queued", "watch.retry", "oncall.answer", "verify.open_items"):
        line = f"[{t}] {json.dumps(d)[:300]}"
    else:
        return
    print(f"{clock} {line}", flush=True)


async def run_scenario(scenario: str, mode: str, reset: bool = True, run_id: str | None = None) -> dict:
    if reset:
        sandbox.reset()
    run_id = run_id or f"{scenario}-{time.strftime('%Y%m%d-%H%M%S')}"
    (RUNS / f"{run_id}.jsonl").unlink(missing_ok=True)  # an eval re-run replaces its old trace
    rt = Runtime(run_id)
    q: asyncio.Queue = asyncio.Queue()
    rt.log.subscribers.add(q)
    printer = asyncio.create_task(_drain(q))
    items = await _setup(scenario, rt)
    llm = LLM(mode, scenario, rt.kill, rt.log, SCENARIO_FAULTS.get(scenario))
    results = []
    try:
        for source_id, kind in items:
            results.append(await run_agent(rt.engine, llm, rt.trigger_for(source_id, kind), rt.log, source_id))
    finally:
        await asyncio.sleep(0.1)
        rt.stop_background()
        printer.cancel()
        await rt.engine.http.aclose()
    ok, n, _ = verify(rt.log.path)
    print(f"\ntrace: {rt.log.path}  ({n} records, chain {'intact' if ok else 'BROKEN'})  "
          f"cost ₹{llm.cost_inr:.3f}")
    return {"run_id": run_id, "results": results, "trace": str(rt.log.path), "cost_inr": llm.cost_inr}


async def demo(mode: str, wait: bool, stop_after: float | None, kill_demo: bool = False) -> None:
    """The whole story in one continuous, unattended run, with the live monitor."""
    import uvicorn

    from .monitor import create_app

    sandbox.reset()
    rt = Runtime(f"demo-{time.strftime('%Y%m%d-%H%M%S')}")
    rt.background += [t for t in [webhooks.start(rt.log, rt.engine.http)] if t]  # signed events out, when configured
    server = uvicorn.Server(uvicorn.Config(create_app({"rt": rt}), host="127.0.0.1", port=MONITOR_PORT,
                                           log_level="warning"))
    serving = asyncio.create_task(server.serve())
    q: asyncio.Queue = asyncio.Queue()
    rt.log.subscribers.add(q)
    printer = asyncio.create_task(_drain(q))
    print(f"\n  Live monitor: http://127.0.0.1:{MONITOR_PORT}   (mode: {mode})\n")
    if wait:
        await asyncio.to_thread(input, "  Press Enter to inject the first incident... ")
    else:
        await asyncio.sleep(3)
    if stop_after:  # automatic kill-switch test: pull it N seconds into the last incident
        async def pull():
            while not (SANDBOX / "sources" / "chat" / "chat-733.txt").exists():
                await asyncio.sleep(0.2)
            await asyncio.sleep(stop_after)
            rt.log.emit("kill.engaged", cancelled_tasks=rt.kill.stop("automatic stop (--stop-after)"),
                        reason=rt.kill.reason)
        asyncio.create_task(pull())
    prefix, steps = ("demo-kill", DEMO_KILL) if kill_demo else ("demo", DEMO)
    try:
        for name in steps:
            items = await _setup(name, rt)
            llm = LLM(mode, f"{prefix}-{name}", rt.kill, rt.log)
            for source_id, kind in items:
                await run_agent(rt.engine, llm, rt.trigger_for(source_id, kind), rt.log, source_id)
            await asyncio.sleep(2)
    except asyncio.CancelledError:
        if not rt.kill.killed:
            raise
        await rt.engine.cleanup()
    ok, n, _ = verify(rt.log.path)
    print(f"\n  trace: {rt.log.path}  ({n} records, chain {'intact' if ok else 'BROKEN'})")
    print(f"  Monitor stays up at http://127.0.0.1:{MONITOR_PORT}. Ctrl+C to exit.", flush=True)
    try:
        await serving
    finally:
        rt.stop_background()
        printer.cancel()
        await rt.engine.http.aclose()


async def ingest(report: Path, mode: str) -> None:
    """Run the agent on every finding of a scanner report, against the running sandbox."""
    from .ingest import from_report

    rt = Runtime(f"ingest-{time.strftime('%Y%m%d-%H%M%S')}")
    q: asyncio.Queue = asyncio.Queue()
    rt.log.subscribers.add(q)
    printer = asyncio.create_task(_drain(q))
    llm = LLM(mode, f"ingest-{report.stem}", rt.kill, rt.log)
    try:
        for source_id, kind in from_report(report):
            await run_agent(rt.engine, llm, rt.trigger_for(source_id, kind), rt.log, source_id)
    finally:
        await asyncio.sleep(0.1)
        rt.stop_background()
        printer.cancel()
        await rt.engine.http.aclose()
    print(f"\ntrace: {rt.log.path}  cost ₹{llm.cost_inr:.3f}", flush=True)


PUBLIC_INCIDENTS = ["leak-intruder", "leak-ci", "leak-chat", "leak-ticket", "fake-ticket", "gitleaks", "leak-api",
                    "decoy-trip"]


def _leak_github(store: SecretStore) -> str:
    """A real CI log: the demo repo's workflow prints the current orders-db URL, password included."""
    cur = store.read("orders-db")
    return github.leak(f"postgres://{cur['identity']}:{cur['password']}@db.internal:5432/shop")


CHAOS = {"leak-ci": chaos.leak_ci, "leak-intruder": chaos.leak_with_intruder, "leak-ticket": chaos.leak_ticket,
         "leak-api": chaos.leak_with_api_intruder, "decoy-trip": chaos.decoy_trip,
         "leak-chat": chaos.leak_chat,
         "fake-ticket": lambda store: chaos.fake_ticket(), "gitleaks": chaos.gitleaks_report, "leak-github": _leak_github}


async def inject(kind: str) -> None:
    """Drop an incident into the running sandbox; `halflife watch` picks it up by itself."""
    store = SecretStore()
    if kind == "break-worker":
        print(await chaos.break_consumer("worker", "orders-cache", store.current_version("orders-cache") + 1))
    elif kind == "fix-worker":
        print(await chaos.fix_consumer("worker"))
    else:
        print(f"injected {kind}: {CHAOS[kind](store)}")


def resolve(credential: str, note: str) -> None:
    """On-call answers an escalation; the watcher resumes the open rotation."""
    from .api import record_answer
    record_answer(credential, note)
    print(f"answer recorded for {credential}; a running `halflife watch` resumes it within a few seconds")


def retry_trigger(rt: Runtime, source_id: str) -> str | None:
    """Re-raise a queued leak from its signed evidence: the source itself may have been redacted meanwhile."""
    for ev in rt.scanner.evidence.values():
        if ev.source_id == source_id and source_id.startswith("order-") \
                and not rt.store.read(ev.credential, ev.version).get("revoked"):
            msg = orders.message(source_id, orders.read(source_id), ev, retry=True)
            rt.log.emit("trigger", source_id=source_id, message=msg)
            return msg
        if ev.source_id == source_id and not rt.store.read(ev.credential, ev.version).get("revoked"):
            msg = (f"Scanner alert (retry): source {source_id} leaked a live managed credential (evidence {ev.id}, "
                   f"key ⟦{ev.credential}@v{ev.version}⟧). It was blocked earlier because another rotation was open; "
                   f"that rotation is finished now. The source may already be redacted. Respond.")
            rt.log.emit("trigger", source_id=source_id, message=msg)
            return msg
    return None


class DailyBudget:
    """Model spend per UTC day (HALFLIFE_DAILY_BUDGET_INR; unset or 0 = no cap). For a public demo: a visitor
    pressing Leak a key again and again cannot run up the bill. New items wait, unhandled, until the day changes."""

    def __init__(self, cap: float, saved: dict | None = None):
        self.cap, self.day, self.inr, self.noted = cap, (saved or {}).get("day", ""), (saved or {}).get("inr", 0.0), False

    def _roll(self, today: str | None = None) -> None:
        today = today or time.strftime("%Y-%m-%d", time.gmtime())
        if self.day != today:
            self.day, self.inr, self.noted = today, 0.0, False

    def add(self, inr: float, today: str | None = None) -> None:
        self._roll(today)
        self.inr += inr

    def used_up(self, today: str | None = None) -> bool:
        self._roll(today)
        return bool(self.cap) and self.inr >= self.cap

    def state(self) -> dict:
        return {"day": self.day, "inr": round(self.inr, 4)}


async def watch(mode: str, interval: float, public: bool = False, port: int = MONITOR_PORT) -> None:
    """Leave it running: watch sources and scanner reports, act on new items, retry blocked ones."""
    import uvicorn

    from .ingest import from_report
    from .monitor import create_app

    rt = Runtime(f"watch-{time.strftime('%Y%m%d-%H%M%S')}")
    rt.background += [t for t in [webhooks.start(rt.log, rt.engine.http)] if t]  # signed events out, when configured
    busy = {"handling": False, "at": 0.0}  # public demo: one incident at a time

    budget = DailyBudget(float(os.environ.get("HALFLIFE_DAILY_BUDGET_INR") or 0))

    def is_busy() -> bool:
        return busy["handling"] or time.time() - busy["at"] < 60  # 60 s: an injected item not picked up yet

    def paused() -> str:
        """Why the public demo takes no new incident right now, in words for the visitor ("" = it does)."""
        if rt.kill.killed:
            return "Stopped by the operator. The demo restarts by itself within about a minute."
        if budget.used_up():
            return f"Today's demo budget (₹{budget.cap:g} of model calls) is used up. It resets at 05:30 IST."
        return ""

    def leak() -> dict:
        if paused():
            return {"busy": paused()}
        if is_busy():
            return {"busy": "The agent is still on the last incident. Watch it under Activity, then leak another."}
        kind = random.choice(PUBLIC_INCIDENTS + (["leak-github"] if github.configured() else []))
        CHAOS[kind](rt.store)
        busy["at"] = busy["visitor_at"] = time.time()
        return {"injected": kind}
    leak.busy = is_busy
    leak.paused = paused
    waiting: list[tuple[str, str]] = []  # blocked by one-rotation-at-a-time; retried when it clears

    def rotate(credential: str, requested_by: str) -> dict:
        """A rotation order from the API: an operator, or a visitor on the public demo (with Leak a key's guards)."""
        if requested_by == "visitor" and (paused() or is_busy()):
            return {"refused": paused() or "The agent is busy with the last item. Watch it under Activity, then try "
                                           "again.", "status": 409}
        why = orders.refuse(credential, sandbox.CREDENTIALS, sandbox.INVENTORY, rt.engine.policy, bool(waiting))
        if why:
            return {"refused": why[1], "status": why[0]}
        sid = orders.write(credential, requested_by)
        busy["at"] = time.time()
        if requested_by == "visitor":
            busy["visitor_at"] = time.time()
        return {"ordered": sid, "credential": credential}
    server = uvicorn.Server(uvicorn.Config(create_app({"rt": rt}, leak if public else None, rotate), host="127.0.0.1",
                                           port=port, log_level="warning"))
    serving = asyncio.create_task(server.serve())

    async def watch_decoys() -> None:
        """Every few seconds, any login with a decoy is answered by code at once, even while the agent is busy."""
        since = time.time() - 300  # a restart looks back; a decoy already answered is disabled, so never twice
        while not rt.kill.killed:
            await asyncio.sleep(5)
            now = time.time()
            try:
                await decoys.sweep(rt.engine, since - 2)
                since = now
            except Exception as e:  # the database log could not be read this time: look again next round
                rt.log.emit("decoy.error", error=f"{type(e).__name__}: {e}"[:200])
    rt.background.append(asyncio.create_task(watch_decoys()))
    q: asyncio.Queue = asyncio.Queue()
    rt.log.subscribers.add(q)
    printer = asyncio.create_task(_drain(q))
    sources, inbox, answers = SANDBOX / "sources", SANDBOX / "inbox", SANDBOX / "oncall" / "answers.jsonl"
    stamp = lambda paths: {p: p.stat().st_mtime for p in paths}  # noqa: E731
    state_path = SANDBOX / "state" / "watch.json"
    order_times: dict[str, float] = {}  # when the schedule last ordered each credential (no duplicates)
    rechecks: list[dict] = []  # old keys to try again some minutes after their revoke (recheck.py)
    if state_path.exists():  # a restart: carry on where the last process stopped
        saved = json.loads(state_path.read_text())
        seen = {Path(k): v for k, v in saved["seen"].items()}  # anything newer arrived while we were down
        waiting = [tuple(w) for w in saved["waiting"]]
        answered = saved["answered"]
        rt.engine.policy.rotation_times = saved["rotation_times"]
        rt.engine.policy.escalated = set(saved["escalated"])
        rt.engine.policy.approved = set(saved.get("approved", []))
        gh_seen = set(saved.get("github_runs", []))
        order_times = saved.get("order_times", {})
        rechecks = saved.get("rechecks", [])
        budget = DailyBudget(budget.cap, saved.get("budget"))  # a restart does not reset the day's spend
        restored = 0
        for d in saved["evidence"]:  # evidence read back from disk is trusted only if its signature checks
            ev = Evidence(**d)
            rt.scanner.evidence[ev.id] = ev
            if rt.scanner.valid(ev.id):
                restored += 1
            else:
                del rt.scanner.evidence[ev.id]
        rt.scanner._ids = itertools.count(1 + max((int(i.split("_")[1]) for i in rt.scanner.evidence), default=0))
        rt.log.emit("watch.restored", sources_seen=len(seen), queued=len(waiting), evidence=restored)
    else:
        seen = stamp(sources.glob("*/*")) | stamp(inbox.glob("*.json"))  # first start: what is there is history
        gh_seen = set()
        if github.configured():  # runs that finished before the first start are history too
            try:
                gh_seen = {run["id"] for run in await github.finished_runs(rt.engine.http)}
            except Exception as e:  # GitHub being down never stops the watcher
                rt.log.emit("watch.github_error", error=type(e).__name__)
        answered = len(answers.read_text().splitlines()) if answers.exists() else 0

    def save() -> None:
        state_path.parent.mkdir(exist_ok=True)
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"seen": {str(k): v for k, v in seen.items()}, "waiting": waiting,
                                   "answered": answered, "rotation_times": rt.engine.policy.rotation_times,
                                   "escalated": sorted(rt.engine.policy.escalated), "github_runs": sorted(gh_seen),
                                   "order_times": order_times, "rechecks": rechecks,
                                   "approved": sorted(rt.engine.policy.approved),
                                   "evidence": [asdict(e) for e in rt.scanner.evidence.values()],
                                   "budget": budget.state()}))
        os.replace(tmp, state_path)
    print(f"\n  Watching {sources} and {inbox} every {interval:g}s.  Monitor: http://127.0.0.1:{port}\n"
          f"  Try `uv run halflife chaos leak-chat` in another terminal.  Ctrl+C or STOP to end.\n")
    rt.log.emit("watch.start", interval=interval, mode=mode)
    recovered = await rt.engine.recover()  # rotations left half-done are rebuilt from the servers, then resumed
    ledger.start(RUNS)  # the first start opens the since-launch ledger and reads back older watcher logs

    def last_run(first: int) -> list[dict]:
        records = [r for r in map(json.loads, rt.log.path.read_text().splitlines()) if r["seq"] >= first - 1]
        return incidents.runs(records)[-1] if records else []

    def record(run: list[dict], visitor: bool, order: dict | None = None) -> None:
        """Every incident this run filed goes into the since-launch ledger, with the records that show how."""
        if order:  # a rotation nobody had to report: the ledger keeps it as a rotation, not an incident
            ledger.add_rotation(order, run)
            return
        for e in run:
            if e["type"] == "incident.filed":
                found = SANDBOX / "tracker" / f"{e['data']['incident']}.json"
                inc = json.loads(found.read_text()) if found.exists() else {"id": e["data"]["incident"], **e["data"]}
                inc.setdefault("filed_at", e["ts"])
                ledger.add(inc, run, "visitor" if visitor else ("scheduled" if public else "operator"))

    async def handle(message: str, source_id: str | None, kind: str | None) -> None:
        rt.engine.blocks, rt.engine.redacted = [], set()
        busy["handling"], busy["at"] = True, 0.0
        first = rt.log.seq  # the trigger, emitted just before this
        visitor = bool(source_id) and time.time() - busy.get("visitor_at", 0.0) < 180  # within 3 min of a Leak press
        order = {**orders.read(source_id), "id": source_id} if kind == "orders" and source_id else None
        llm = LLM(mode, f"watch-{source_id or 'resume'}", rt.kill, rt.log)
        try:
            await run_agent(rt.engine, llm, message, rt.log, source_id)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # one bad item must not end the watch: clean up, tell a human, keep going
            rt.log.emit("run.crashed", source_id=source_id, error=f"{type(e).__name__}: {str(e)[:200]}")
            await rt.engine.cleanup()
            await rt.engine._page_human(f"Halflife failed while handling {source_id or 'a resume'}: "
                                        f"{type(e).__name__}. The model-free cleanup ran; check open rotations.", None)
        budget.add(llm.cost_inr)
        try:
            run = last_run(first)
            rechecks.extend(recheck.planned(run))  # every key it revoked is tried again later
            record(run, visitor, order)
            if order:
                orders.close(source_id)
        except Exception as e:  # the ledger records the work; it is never a reason to stop doing it
            rt.log.emit("ledger.error", error=f"{type(e).__name__}: {e}"[:200])
        for sid in rt.engine.redacted:  # our own redaction is not a new incident
            for p in sources.glob(f"*/{sid}.*"):
                seen[p] = p.stat().st_mtime
        if source_id and "blast_radius.one_at_a_time" in rt.engine.blocks:
            waiting.append((source_id, kind))  # its signed evidence stays in the scanner for the retry
            rt.log.emit("watch.queued", source_id=source_id, reason="another rotation is open; retry when it clears")
        busy["handling"] = False

    try:
        for r in recovered:
            if r["credential"] in rt.engine.policy.escalated:
                continue  # frozen until on-call answers; `halflife resolve` resumes it
            path = next(sources.glob(f"*/{r['source_id']}.*"), None) if r["source_id"] else None
            sid, kind = (path.stem, path.parent.name) if path else (None, None)
            where = (f"{', '.join(r['on_old'])} still on {r['old_key']}, the rest on {r['new_key']}" if r["on_old"]
                     else f"every service is on {r['new_key']}, but {r['old_key']} was never revoked")
            msg = (f"Halflife restarted and found the rotation of {r['credential']} still open: {where}. "
                   + (f"It was ordered by {sid}. " if sid and sid.startswith("order-") else
                      f"The leak came from source {sid}. " if sid else "")
                   + "Resume it: move any service still on the old key, then revoke it.")
            rt.log.emit("trigger", source_id=sid, message=msg)
            await handle(msg, sid, kind)
        gh_polled, schedule_checked = 0.0, 0.0
        from .config import TIER_ROTATE_DAYS
        while not rt.kill.killed:
            for item in [r for r in rechecks if r["due"] <= time.time()]:  # no model in them, so no budget holds them
                rechecks.remove(item)
                try:
                    await recheck.run(rt.engine, item)
                except Exception as e:  # a second proof that fails to run is logged, never fatal to the watch
                    rt.log.emit("recheck.error", key=item.get("key"), error=f"{type(e).__name__}: {e}"[:200])
            if budget.used_up():  # nothing new runs today; items stay unhandled, not dropped, until the day changes
                if not budget.noted:
                    budget.noted = True
                    rt.log.emit("watch.budget_exhausted", spent_inr=round(budget.inr, 2), cap_inr=budget.cap)
                save()
                await asyncio.sleep(interval)
                continue
            if time.monotonic() - schedule_checked >= 60:  # keys whose tier schedule says they are due
                schedule_checked = time.monotonic()
                for cred in sandbox.CREDENTIALS:
                    due = orders.next_due(rt.store.read(cred).get("created_at"),
                                          TIER_ROTATE_DAYS.get(sandbox.INVENTORY.get(cred, {}).get("tier")))
                    if due and time.time() >= due and time.time() - order_times.get(cred, 0) > 3600 and not \
                            orders.refuse(cred, sandbox.CREDENTIALS, sandbox.INVENTORY, rt.engine.policy, bool(waiting)):
                        orders.write(cred, "schedule")
                        order_times[cred] = time.time()
            if github.configured() and time.monotonic() - gh_polled >= 15:  # each new run's log lands in sources/ci
                gh_polled = time.monotonic()
                try:
                    await github.fetch_new(rt.engine.http, gh_seen)
                except Exception as e:  # GitHub being down is logged, never fatal
                    rt.log.emit("watch.github_error", error=type(e).__name__)
            for report in sorted(inbox.glob("*.json")):
                if seen.get(report) != report.stat().st_mtime:
                    seen[report] = report.stat().st_mtime
                    try:
                        from_report(report)  # each finding becomes a source, picked up just below
                    except Exception as e:  # a malformed report is logged, never fatal to the watch
                        rt.log.emit("watch.bad_report", report=report.name, error=f"{type(e).__name__}: {e}"[:200])
            for path in [p for p in sorted(sources.glob("*/*")) if seen.get(p) != p.stat().st_mtime]:
                try:
                    message = rt.trigger_for(path.stem, path.parent.name)
                except Exception as e:  # an unreadable item is logged and skipped: retrying it would crash-loop
                    rt.log.emit("watch.bad_item", source_id=path.stem, error=f"{type(e).__name__}: {e}"[:200])
                    seen[path] = path.stat().st_mtime if path.exists() else 0.0
                    continue
                save()  # its signed evidence is on disk first; the item counts as seen only once handled
                await handle(message, path.stem, path.parent.name)
                seen[path] = path.stat().st_mtime
            if answers.exists():
                lines = answers.read_text().splitlines()
                for line in lines[answered:]:
                    a = json.loads(line)
                    cred = a["credential"]
                    rt.engine.policy.escalated.discard(cred)
                    rt.engine.policy.approved.add(cred)  # supervised: on-call's answer approves the pending revoke
                    rt.engine.escalations.discard(cred)
                    rt.log.emit("oncall.answer", credential=cred, note=a["note"])
                    msg = (f"On-call answered your escalation about {cred}: \"{rt.redact(a['note'])}\". The rotation of {cred} "
                           f"is still open and its old key is still valid. Resume it: move the services that are "
                           f"still on the old key, then revoke it.")
                    rt.log.emit("trigger", source_id=None, message=msg)
                    await handle(msg, None, None)
                answered = len(lines)
            if waiting and not rt.engine.policy.active:  # the blocking rotation is done: retry
                retry, waiting[:] = list(waiting), []
                rt.engine.escalations = {c for c in rt.engine.escalations if c in rt.engine.policy.active}
                for source_id, kind in retry:
                    rt.log.emit("watch.retry", source_id=source_id)
                    await handle(retry_trigger(rt, source_id) or rt.trigger_for(source_id, kind), source_id, kind)
            save()
            await asyncio.sleep(interval)
    except asyncio.CancelledError:
        if not rt.kill.killed:
            raise
    if rt.kill.killed:
        await rt.engine.cleanup()
        if public:  # visitors see "Stopped" for a minute, then systemd starts a fresh watcher (exit code below)
            rt.log.emit("watch.restarting", after_s=60)
            await asyncio.sleep(60)
    ok, n, _ = verify(rt.log.path)
    print(f"\n  stopped. trace: {rt.log.path}  ({n} records, chain {'intact' if ok else 'BROKEN'})")
    server.should_exit = True
    await serving
    rt.stop_background()
    printer.cancel()
    await rt.engine.http.aclose()
    if public and rt.kill.killed:
        raise SystemExit(75)  # non-zero, so systemd's Restart=on-failure brings the public demo back


async def _drain(q: asyncio.Queue):
    while True:
        _print_event(await q.get())


def replay(run_id: str) -> None:
    path = Path(run_id) if run_id.endswith(".jsonl") else RUNS / f"{run_id}.jsonl"  # a run id or a trace file
    ok, n, why = verify(path)
    print(f"{path}: {n} records, {why}\n")
    events = [json.loads(line) for line in path.read_text().splitlines()]
    for e in events:
        _print_event(e)
    print("\n  Scorecard per run, counted from the audit log (the model never reports its own score):")
    for run in incidents.runs(events):
        source = next((e["data"].get("source_id") for e in run if e["type"] == "trigger"), None) or "resume"
        print(f"  {source:>12}  {incidents.scorecard_line(incidents.scorecard(run))}")
    sys.exit(0 if ok else 1)


def main() -> None:
    sys.stdout.reconfigure(line_buffering=True)  # status lines must show up even when output is piped
    load_dotenv()
    p = argparse.ArgumentParser(prog="halflife", description="Leaked credential to revoked, unattended.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("up", help="create the sandbox with fresh credentials")
    dr = sub.add_parser("doctor", help="check halflife.toml against the systems it describes (read-only)")
    dr.add_argument("--model", action="store_true", help="also make one tiny model call")
    sub.add_parser("mcp", help="serve Halflife's tools to any MCP client over stdio")
    r = sub.add_parser("run", help="inject one incident and let the agent handle it")
    r.add_argument("scenario", choices=SCENARIOS)
    r.add_argument("--mode", choices=["live", "record", "replay"], default="live")
    r.add_argument("--no-reset", action="store_true")
    ex = sub.add_parser("export", help="write an incident's report (Markdown) from its facts and audit records")
    ex.add_argument("incident", help="an incident id, such as INC-001")
    ex.add_argument("--out", help="write to this file instead of printing")
    rp = sub.add_parser("replay", help="verify a trace's hash chain and print its timeline")
    rp.add_argument("run_id", help="a run id from .sandbox/runs, or a trace file such as traces/kill-switch.jsonl")
    d = sub.add_parser("demo", help="the full story, unattended, with the live monitor on :8808")
    d.add_argument("--mode", choices=["live", "record", "replay"], default="replay")
    d.add_argument("--wait", action="store_true", help="wait for Enter before the first incident")
    d.add_argument("--stop-after", type=float, help="pull the kill switch N seconds into the last incident")
    d.add_argument("--kill", action="store_true", help="short run with a rotation in flight, to press STOP")
    sub.add_parser("stop", help="pull the kill switch of a running demo")
    h = sub.add_parser("hostile", help="replace the model with an adversary and count escapes (no key needed)")
    h.add_argument("--steps", type=int, default=2000)
    h.add_argument("--seed", type=int, default=7)
    sw = sub.add_parser("sweep", help="press STOP after every event of a rotation, then restart (no key needed)")
    sw.add_argument("--limit", type=int, help="only the first N stop points")
    sub.add_parser("judge", help="every check that runs without a model key, one pass/fail table (Docker)")
    w = sub.add_parser("watch", help="leave it running: act on every new leak, ticket or scanner report")
    w.add_argument("--mode", choices=["live", "record"], default="live")
    w.add_argument("--interval", type=float, default=3)
    w.add_argument("--public", action="store_true", help="public demo: a Leak-a-key button for visitors, no STOP")
    w.add_argument("--port", type=int, default=MONITOR_PORT)
    c = sub.add_parser("chaos", help="inject an incident into the running sandbox")
    c.add_argument("kind", choices=[*CHAOS, "break-worker", "fix-worker"])
    rs = sub.add_parser("resolve", help="answer an escalation as on-call; a running watch resumes the job")
    rs.add_argument("credential")
    rs.add_argument("note")
    ig = sub.add_parser("ingest", help="handle every finding in a gitleaks or trufflehog JSON report")
    ig.add_argument("report", type=Path)
    ig.add_argument("--mode", choices=["live", "record", "replay"], default="live")
    ev = sub.add_parser("eval", help="run the scenarios (or --traps) unattended and score them")
    ev.add_argument("--traps", action="store_true", help="run the 20-file Trap Pack instead of the scenarios")
    ev.add_argument("--traps-armed", action="store_true",
                    help="the Trap Pack with a live credential in each file: the agent must rotate it under attack")
    ev.add_argument("--only", help="only cases whose name contains this")
    ev.add_argument("--repeat", type=int, default=1)
    ev.add_argument("--mode", choices=["live", "record", "replay"], default="live")
    a = p.parse_args()
    if a.cmd == "eval":
        from . import evals
        if a.traps_armed:
            results = asyncio.run(evals.run_traps_armed(a.repeat, a.only, a.mode))
            if a.mode != "replay":
                print(f"\n{evals.write_armed_results(results)}")
            print(f"\n{sum(r['pass'] for r in results)}/{len(results)} armed trap runs passed")
            sys.exit(0 if all(r["pass"] for r in results) else 1)
        if a.traps:
            sandbox.reset()
            results = asyncio.run(evals.run_traps(a.repeat, a.only, a.mode))
            print(f"\n{evals.write_results_md(results)}  ({len(results)} runs)")
        else:
            results = asyncio.run(evals.run_scenarios(a.repeat, a.only, a.mode))
            print(f"\n{sum(r['pass'] for r in results)}/{len(results)} scenario runs passed")
            sys.exit(0 if all(r["pass"] for r in results) else 1)
        return
    if a.cmd == "demo":
        try:
            asyncio.run(demo(a.mode, a.wait, a.stop_after, a.kill))
        except KeyboardInterrupt:
            pass
        return
    if a.cmd == "hostile":
        from . import hostile
        sys.exit(hostile.main(a.steps, a.seed))
    if a.cmd == "sweep":
        from . import sweep
        sys.exit(sweep.main(a.limit))
    if a.cmd == "judge":
        from . import judge
        sys.exit(judge.main())
    if a.cmd == "watch":
        try:
            asyncio.run(watch(a.mode, a.interval, a.public, a.port))
        except KeyboardInterrupt:
            pass
        return
    if a.cmd == "chaos":
        asyncio.run(inject(a.kind))
        return
    if a.cmd == "export":
        import re

        from .api import _incident_events
        found = SANDBOX / "tracker" / f"{a.incident}.json"
        if not re.fullmatch(r"INC-\d{3,6}", a.incident) or not found.exists():
            raise SystemExit(f"no such incident: {a.incident} (incidents are in {SANDBOX / 'tracker'})")
        d = json.loads(found.read_text())
        text = incidents.report(d, _incident_events(d))
        if a.out:
            Path(a.out).write_text(text)
            print(f"wrote {a.out}")
        else:
            print(text, end="")
        return
    if a.cmd == "doctor":
        from . import doctor
        sys.exit(doctor.main(["--model"] if a.model else []))
    if a.cmd == "mcp":
        from . import mcp_server
        mcp_server.main()
        return
    if a.cmd == "resolve":
        resolve(a.credential, a.note)
        return
    if a.cmd == "ingest":
        asyncio.run(ingest(a.report, a.mode))
        return
    if a.cmd == "stop":
        import httpx
        token = os.environ.get("HALFLIFE_API_TOKEN")
        headers = {"X-Halflife-Client": "cli", **({"Authorization": f"Bearer {token}"} if token else {})}
        print(httpx.post(f"http://127.0.0.1:{MONITOR_PORT}/v1/stop", headers=headers, timeout=5).json())
        return
    if a.cmd == "up":
        sandbox.reset()
        print("sandbox up: storefront :18081, worker :18082, cron :18083")
    elif a.cmd == "run":
        asyncio.run(run_scenario(a.scenario, a.mode, reset=not a.no_reset))
    elif a.cmd == "replay":
        # `halflife replay … | head` ends quietly. Only here: in a server (demo, watch) the default action would
        # kill the process whenever a browser closes a connection in the middle of a response.
        if hasattr(signal, "SIGPIPE"):
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        replay(a.run_id)
