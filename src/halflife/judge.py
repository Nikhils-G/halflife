"""One command for judges, no model key: every check that runs without the model, plus the agent replayed.

    uv run halflife judge

Needs Docker. Each check resets the sandbox itself. Prints a pass/fail table and writes JUDGE-REPORT.md.
"""
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HALFLIFE = str(Path(sys.executable).parent / "halflife")

# (what it proves, command, regex for the headline number, timeout s, where the details are)
CHECKS = [
    ("Unit tests: policy rules, redaction, tamper detection, kill switch, parsers",
     [sys.executable, "-m", "pytest", "-q", "tests/test_units.py"], r"(\d+) passed", 300, "tests/test_units.py"),
    ("The engine on the real sandbox, scripted (no model): guardrails, intruder, restart",
     [sys.executable, "tests/live_scripted.py"], r"(\d+/\d+) checks passed", 900, "tests/live_scripted.py"),
    ("The model replaced by an adversary: targeted attacks + 10,000 fuzzed calls; escapes",
     [HALFLIFE, "hostile", "--steps", "10000"], r"\*\*Escapes: (\d+)\*\*", 900, "tests/hostile/RESULTS.md"),
    ("STOP after every event of a rotation, then a restart finishes the job",
     [HALFLIFE, "sweep"], r"\*\*(\d+/\d+) stop points passed\*\*", 1200, "tests/sweep/RESULTS.md"),
    ("The recorded agent replayed on the sandbox, scored by the same checks as live runs",
     [HALFLIFE, "eval", "--mode", "replay"], r"(\d+/\d+) scenario runs passed", 1500, "recordings/, src/halflife/evals.py"),
]


def main() -> int:
    rows, started = [], time.monotonic()
    # checked before the steps run: they rewrite their own results files
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT, capture_output=True,
                           text=True).stdout.strip()
    for what, cmd, pattern, timeout, details in CHECKS:
        print(f"  running: {what} ...", flush=True)
        t = time.monotonic()
        try:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
            out, ok = p.stdout + p.stderr, p.returncode == 0
        except subprocess.TimeoutExpired:
            out, ok = f"timed out after {timeout} s", False
        found = re.findall(pattern, out)
        rows.append((what, ok, found[-1] if found else out.strip().splitlines()[-1][:80] if out.strip() else "",
                     round(time.monotonic() - t), details))
        print(f"  {'PASS' if ok else 'FAIL'}  {rows[-1][2]}  ({rows[-1][3]} s)", flush=True)
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    failed = [r[0] for r in rows if not r[1]]
    lines = ["# Judge report", "",
             f"`uv run halflife judge` on {time.strftime('%Y-%m-%d %H:%M %Z')}, commit `{commit or '?'}`"
             f"{' plus uncommitted changes' if dirty else ''}, no model key, "
             f"{round(time.monotonic() - started)} s.", "",
             "| Check | Result | Headline | Time | Details |", "| --- | --- | --- | --- | --- |"]
    lines += [f"| {w} | {'PASS' if ok else 'FAIL'} | {h} | {s} s | `{d}` |" for w, ok, h, s, d in rows]
    lines += ["", f"**{len(rows) - len(failed)}/{len(rows)} checks passed.**" + (f" Failed: {'; '.join(failed)}" if failed else "")]
    (ROOT / "JUDGE-REPORT.md").write_text("\n".join(lines) + "\n")
    print("\n" + "\n".join(lines))
    return 1 if failed else 0
