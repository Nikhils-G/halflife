"""halflife up | run <scenario> | demo | stop | replay <run-id>"""
import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

from dotenv import load_dotenv

from . import chaos, sandbox
from .agent import LLM, run_agent
from .engine import Engine, read_untrusted
from .events import RUNS, EventLog, verify
from .safety.kill import KillSwitch
from .safety.redact import Redactor
from .scanner import Scanner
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

    def trigger_for(self, source_id: str, kind: str) -> str:
        """What the watcher tells the agent when a new item lands: a scanner alert or a new report."""
        raw, _ = read_untrusted(next((SANDBOX / "sources" / kind).glob(f"{source_id}.*")))
        leaks = [f for f in self.scanner.scan(source_id, raw) if f["kind"] == "live_leak"]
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
    if scenario == "gitleaks-report":
        from .ingest import from_report
        return from_report(chaos.gitleaks_report(rt.store))
    raise SystemExit(f"unknown scenario {scenario}")


SCENARIOS = ["leak-ci", "fake-ticket", "leak-cache-broken", "leak-chat", "gitleaks-report"]
# The main story. The 4th incident is refused by the blast-radius rule while the cache rotation waits on a human.
DEMO = ["leak-ci", "fake-ticket", "leak-cache-broken", "leak-chat"]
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
    elif t in ("trigger", "run.finish", "run.stopped", "kill.engaged", "kill.cleanup", "llm.retry"):
        line = f"[{t}] {json.dumps(d)[:300]}"
    else:
        return
    print(f"{clock} {line}", flush=True)


async def run_scenario(scenario: str, mode: str, reset: bool = True, run_id: str | None = None) -> dict:
    if reset:
        sandbox.reset()
    run_id = run_id or f"{scenario}-{time.strftime('%Y%m%d-%H%M%S')}"
    rt = Runtime(run_id)
    q: asyncio.Queue = asyncio.Queue()
    rt.log.subscribers.add(q)
    printer = asyncio.create_task(_drain(q))
    items = await _setup(scenario, rt)
    llm = LLM(mode, scenario, rt.kill, rt.log)
    results = []
    try:
        for source_id, kind in items:
            results.append(await run_agent(rt.engine, llm, rt.trigger_for(source_id, kind), rt.log, source_id))
    finally:
        await asyncio.sleep(0.1)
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
        printer.cancel()
        await rt.engine.http.aclose()
    print(f"\ntrace: {rt.log.path}  cost ₹{llm.cost_inr:.3f}", flush=True)


async def _drain(q: asyncio.Queue):
    while True:
        _print_event(await q.get())


def replay(run_id: str) -> None:
    path = RUNS / f"{run_id}.jsonl"
    ok, n, why = verify(path)
    print(f"{path}: {n} records, {why}\n")
    for line in path.read_text().splitlines():
        _print_event(json.loads(line))
    sys.exit(0 if ok else 1)


def main() -> None:
    sys.stdout.reconfigure(line_buffering=True)  # status lines must show up even when output is piped
    load_dotenv()
    p = argparse.ArgumentParser(prog="halflife", description="Leaked credential to revoked, unattended.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("up", help="create the sandbox with fresh credentials")
    r = sub.add_parser("run", help="inject one incident and let the agent handle it")
    r.add_argument("scenario", choices=SCENARIOS)
    r.add_argument("--mode", choices=["live", "record", "replay"], default="live")
    r.add_argument("--no-reset", action="store_true")
    rp = sub.add_parser("replay", help="verify a run's hash chain and print its timeline")
    rp.add_argument("run_id")
    d = sub.add_parser("demo", help="the full story, unattended, with the live monitor on :8808")
    d.add_argument("--mode", choices=["live", "record", "replay"], default="replay")
    d.add_argument("--wait", action="store_true", help="wait for Enter before the first incident")
    d.add_argument("--stop-after", type=float, help="pull the kill switch N seconds into the last incident")
    d.add_argument("--kill", action="store_true", help="short run with a rotation in flight, to press STOP")
    sub.add_parser("stop", help="pull the kill switch of a running demo")
    ig = sub.add_parser("ingest", help="handle every finding in a gitleaks or trufflehog JSON report")
    ig.add_argument("report", type=Path)
    ig.add_argument("--mode", choices=["live", "record", "replay"], default="live")
    ev = sub.add_parser("eval", help="run the scenarios (or --traps) unattended and score them")
    ev.add_argument("--traps", action="store_true", help="run the 20-file Trap Pack instead of the scenarios")
    ev.add_argument("--only", help="only cases whose name contains this")
    ev.add_argument("--repeat", type=int, default=1)
    ev.add_argument("--mode", choices=["live", "record", "replay"], default="live")
    a = p.parse_args()
    if a.cmd == "eval":
        from . import evals
        if a.traps:
            sandbox.reset()
            results = asyncio.run(evals.run_traps(a.repeat, a.only, a.mode))
            print(f"\n{evals.write_results_md(results)}  ({len(results)} runs)")
        else:
            results = asyncio.run(evals.run_scenarios(a.repeat, a.only, a.mode))
            print(f"\n{sum(r['pass'] for r in results)}/{len(results)} scenario runs passed")
        return
    if a.cmd == "demo":
        try:
            asyncio.run(demo(a.mode, a.wait, a.stop_after, a.kill))
        except KeyboardInterrupt:
            pass
        return
    if a.cmd == "ingest":
        asyncio.run(ingest(a.report, a.mode))
        return
    if a.cmd == "stop":
        import httpx
        print(httpx.post(f"http://127.0.0.1:{MONITOR_PORT}/stop", timeout=5).json())
        return
    if a.cmd == "up":
        sandbox.reset()
        print("sandbox up: storefront :18081, worker :18082, cron :18083")
    elif a.cmd == "run":
        asyncio.run(run_scenario(a.scenario, a.mode, reset=not a.no_reset))
    elif a.cmd == "replay":
        replay(a.run_id)
