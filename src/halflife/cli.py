"""halflife up | run <scenario> | demo | stop | replay <run-id>"""
import argparse
import asyncio
import json
import sys
import time

from dotenv import load_dotenv

from . import chaos, sandbox
from .agent import LLM, run_agent
from .engine import Engine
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
        text = (SANDBOX / "sources" / kind).glob(f"{source_id}.*")
        raw = next(text).read_text()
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
    raise SystemExit(f"unknown scenario {scenario}")


SCENARIOS = ["leak-ci", "fake-ticket", "leak-cache-broken"]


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
    elif t in ("trigger", "run.finish", "run.stopped", "kill.cleanup", "llm.retry"):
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
            results.append(await run_agent(rt.engine, llm, rt.trigger_for(source_id, kind), rt.log))
    finally:
        await asyncio.sleep(0.1)
        printer.cancel()
        await rt.engine.http.aclose()
    ok, n, _ = verify(rt.log.path)
    print(f"\ntrace: {rt.log.path}  ({n} records, chain {'intact' if ok else 'BROKEN'})  "
          f"cost ₹{llm.cost_inr:.3f}")
    return {"run_id": run_id, "results": results, "trace": str(rt.log.path), "cost_inr": llm.cost_inr}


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
    a = p.parse_args()
    if a.cmd == "up":
        sandbox.reset()
        print("sandbox up: storefront :18081, worker :18082, cron :18083")
    elif a.cmd == "run":
        asyncio.run(run_scenario(a.scenario, a.mode, reset=not a.no_reset))
    elif a.cmd == "replay":
        replay(a.run_id)
