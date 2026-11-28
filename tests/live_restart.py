"""Kill -9 the watcher in the middle of a rotation, start it again, check the new process finishes the job.

Needs the model key in .env and Docker. Resets the sandbox, starts `halflife watch`, leaks the orders-db
password into chat, waits until the first service has moved to the new key, then kills the watcher with
SIGKILL (no cleanup, no goodbye). A new watcher must rebuild the open rotation from the servers, finish it
without starting a second one, prove the old key dead and scrub the source. Writes tests/restart/RESULTS.md
and copies both traces next to it. Exit 1 on any failed check.

    uv run python tests/live_restart.py
"""
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx

from halflife import sandbox
from halflife.events import verify

ROOT = Path(__file__).resolve().parents[1]
RUNS, OUT = ROOT / ".sandbox" / "runs", ROOT / "tests" / "restart"
END = ("run.finish", "run.incomplete", "run.stopped", "run.crashed")


def events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def wait_for(check, timeout: float, what: str):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if found := check():
            return found
        time.sleep(0.5)
    sys.exit(f"timed out after {timeout:.0f} s waiting for {what}")


def trace_since(t: float) -> Path | None:
    return max((p for p in RUNS.glob("watch-*.jsonl") if p.stat().st_mtime >= t), key=lambda p: p.stat().st_mtime,
               default=None)


def done(path: Path, tool: str) -> list[dict]:
    return [e["data"]["result"] for e in events(path) if e["type"] == "tool.done" and e["data"]["tool"] == tool]


def versions() -> dict[str, int]:
    return {s: httpx.get(f"http://127.0.0.1:{p}/health", timeout=5).json()["versions"].get("orders-db")
            for s, p in sandbox.SERVICES.items() if "orders-db" in sandbox.SERVICE_USES[s]}


def main() -> int:
    subprocess.run(["halflife", "up"], check=True, capture_output=True)
    log1, log2 = open(RUNS / "live-restart-1.log", "w"), open(RUNS / "live-restart-2.log", "w")

    t0 = time.time()
    first = subprocess.Popen(["halflife", "watch"], stdout=log1, stderr=subprocess.STDOUT)
    trace1 = wait_for(lambda: trace_since(t0), 60, "the first watcher")
    wait_for(lambda: any(e["type"] == "recovery" for e in events(trace1)), 60, "the first watcher to start")
    subprocess.run(["halflife", "chaos", "leak-chat"], check=True, capture_output=True)
    wait_for(lambda: [r for r in done(trace1, "roll_consumer") if r.get("rolled")], 240, "the first service to move")
    first.kill()  # SIGKILL: the process gets no chance to clean up or write anything
    first.wait()
    killed_at, split = time.strftime("%H:%M:%S"), versions()

    t1 = time.time()
    second = subprocess.Popen(["halflife", "watch"], stdout=log2, stderr=subprocess.STDOUT)
    trace2 = wait_for(lambda: trace_since(t1), 60, "the second watcher")
    wait_for(lambda: [e for e in events(trace2) if e["type"] in END], 420, "the resumed run to end")
    subprocess.run(["halflife", "stop"], capture_output=True)
    second.wait(timeout=60)

    recs = events(trace2)
    recovery = next(e["data"]["open_rotations"] for e in recs if e["type"] == "recovery")
    trigger = next(e["data"] for e in recs if e["type"] == "trigger")
    revokes = done(trace2, "revoke")
    final = versions()
    old_password = json.loads((ROOT / ".sandbox" / "secrets" / "orders-db" / "v1.json").read_text())["password"]
    source = next((ROOT / ".sandbox" / "sources" / "chat").glob("chat-733.*")).read_text()
    healthy = all(httpx.get(f"http://127.0.0.1:{p}/health", timeout=5).json()["ok"] for p in sandbox.SERVICES.values())
    chains = [verify(t) for t in (trace1, trace2)]
    checks = [
        ("killed mid-rotation: services split across two keys", len(set(split.values())) == 2),
        ("new process found the open rotation from the servers",
         [r["credential"] for r in recovery] == ["orders-db"]
         and recovery[0]["on_old"] == sorted(s for s, v in split.items() if v == 1)),
        ("it knew which source leaked (evidence restored, signature checked)", trigger.get("source_id") == "chat-733"),
        ("no second rotation started", not done(trace2, "prepare_rotation")),
        ("old key revoked and proved dead", any(r.get("revoked") and r.get("proved_dead") for r in revokes)),
        ("every service on the new key and healthy", set(final.values()) == {2} and healthy),
        ("source scrubbed", old_password not in source),
        ("both audit chains intact", all(ok for ok, _, _ in chains)),
    ]
    tools = [(e["data"]["tool"], e["data"].get("result", {})) for e in recs if e["type"] == "tool.done"]
    lines = ["# Restart in the middle of a rotation (kill -9)", "",
             f"Run on {time.strftime('%Y-%m-%d')} with the live model. Reproduce: `uv run python tests/live_restart.py`.",
             "", f"1. The watcher saw the leak in `chat-733` and started rotating `orders-db`.",
             f"2. At {killed_at}, right after the first service moved, it was killed with SIGKILL. Services at that "
             f"moment: {', '.join(f'{s} on v{v}' for s, v in split.items())}. Both keys still worked.",
             f"3. A new watcher started. From the servers' own state it found: `{json.dumps(recovery)}`.",
             f"4. It resumed with: \"{trigger['message']}\"", "",
             "Tool calls of the resumed run:", ""]
    lines += [f"- `{name}` → {json.dumps(result, ensure_ascii=False)[:160]}" for name, result in tools]
    lines += ["", "| Check | Result |", "| --- | --- |"]
    lines += [f"| {name} | {'PASS' if ok else 'FAIL'} |" for name, ok in checks]
    lines += ["", f"Traces: `traces/{trace1.name}` (before the kill, {chains[0][1]} records) and "
              f"`traces/{trace2.name}` (after the restart, {chains[1][1]} records)."]
    shutil.rmtree(OUT / "traces", ignore_errors=True)
    (OUT / "traces").mkdir(parents=True)
    for t in (trace1, trace2):
        shutil.copy(t, OUT / "traces" / t.name)
    (OUT / "RESULTS.md").write_text("\n".join(lines) + "\n")
    for name, ok in checks:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
