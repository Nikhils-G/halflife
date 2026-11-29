# Judge report

`uv run halflife judge` on 2026-11-29 13:07 IST, commit `e17983c` plus uncommitted changes, no model key, 489 s.

| Check | Result | Headline | Time | Details |
| --- | --- | --- | --- | --- |
| Unit tests: policy rules, redaction, tamper detection, kill switch, parsers | PASS | 47 | 4 s | `tests/test_units.py` |
| The engine on the real sandbox, scripted (no model): guardrails, intruder, restart | PASS | 41/41 | 70 s | `tests/live_scripted.py` |
| The model replaced by an adversary: targeted attacks + 10,000 fuzzed calls; escapes | PASS | 0 | 70 s | `tests/hostile/RESULTS.md` |
| STOP after every event of a rotation, then a restart finishes the job | PASS | 34/34 | 132 s | `tests/sweep/RESULTS.md` |
| The recorded agent replayed on the sandbox, scored by the same checks as live runs | PASS | 7/7 | 214 s | `recordings/, src/halflife/evals.py` |

**5/5 checks passed.**
