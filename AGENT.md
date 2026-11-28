# AGENT.md: how Halflife works

**Track:** Developer Workflow (on-call first response). **Job:** when a managed credential leaks, take it
from "found" to "revoked and proven dead", unattended: confirm it, move every service onto a new key with
no downtime, revoke the old key, scrub the leak, file the incident and tell the owner. When it can't finish
safely, it stops and escalates with a specific question.

## Architecture

```
 leak lands in a CI log / ticket / chat            ┌────────────── sandbox (docker compose) ─────────────┐
            │                                      │  Postgres  (orders_a / orders_b alternating roles)  │
            ▼                                      │  Valkey    (orders_cache_a / _b alternating users)  │
  scanner.py  ── deterministic match of raw text   │  storefront · worker · cron  (real clients, /health │
  (no LLM)       against real key values           │   reports the key version they are using)           │
            │    → HMAC-signed evidence             └──────────────────────▲──────────────────────────────┘
            ▼                                                             │ deterministic drivers
  agent.py  ── tool-calling loop (Sarvam, OpenAI-compatible)              │ (drivers.py)
            │    sees only redacted text: ⟦orders-db@v1⟧                    │
            ▼                                                             │
  engine.py ── Engine.call: policy.check → kill-switch task → audit event ─┘
            │
            ├─ safety/policy.py   allow / block(rule) / escalate(rule), in code
            ├─ safety/redact.py   secrets → labels before the model, the trace or any message
            ├─ safety/kill.py     cancels in-flight calls; cleanup leaves every service on a working key
            └─ events.py          one hash-chained JSONL stream = audit trail = trace = monitor feed
                                         │
                               monitor.py (http://127.0.0.1:8808, STOP button)
```

The model decides **what** to do next. Code decides **how** a credential changes and **whether** an
action is allowed. A rotation always enables the idle identity first, so both keys work until the
revoke; pausing or killing at any step before revoke leaves every service working.

## Tools and permissions

| Tool | What it does | Writes? | Guard (enforced in code) |
| --- | --- | --- | --- |
| `list_inventory` | Credentials, owners, tiers, consumers on record | no | - |
| `read_source` | Read a registered CI log, ticket, chat or document, with scanner findings | no | registered source ids only, never paths; output redacted |
| `live_sessions` | Live DB/cache sessions per key version and client name | no | managed credentials only |
| `health` | Real health check of a service and its key versions | no | - |
| `service_logs` | Last lines of a service log | no | registered services only; redacted |
| `prepare_rotation` | Create the next key version (enable the idle identity) | yes | needs valid signed evidence for the **current** version; not superuser; one credential at a time; max 3 rotations/hour |
| `roll_consumer` | Move one service to the new key, soak-test it, roll back automatically on failure | yes | rotation must be prepared; service must really use the credential |
| `rollback_consumer` | Move one service back to the old key | yes | rotation must be prepared |
| `revoke` | Revoke the old key and prove it is dead | **irreversible** | refused unless every user reports the new version **and** the server shows zero sessions on the old identity |
| `redact_source` | Scrub managed secrets out of a source | yes | managed values only |
| `file_incident` | Write an incident to the tracker | yes | egress filter: no secret values or patterns |
| `notify_owner` | Message the owning team (sandbox chat) | yes | egress filter; messages are signed "Halflife, automated" |
| `escalate` | Page the on-call human; stops all action on that credential | yes | egress filter |

There is **no** shell tool, no git tool, no database-write tool and no tool that can read a secret value.
The agent's database role (`rotator`) can only manage the two orders identities and end their sessions
(`CREATEROLE` with `ADMIN` on exactly those roles, plus `pg_signal_backend`); it is not a superuser.

## How a run ends, and how it keeps running

- **Completion check.** When the model stops calling tools, `Engine.open_items` checks in code that
  nothing is left open: an open rotation must have a human asked, a leaked source must be scrubbed, and a
  key that leaked must be revoked or escalated. Liveness comes from the signed evidence, not the source
  text, so a leak that was scrubbed before it could be rotated still counts as live. If anything is open,
  the agent is sent back (twice at most), then the run ends as `incomplete` and a human is paged.
- **`halflife watch`.** Polls the registered sources and the scanner inbox, runs the agent on each new
  item, and keeps one engine (so policy state such as open rotations survives between incidents).
  Incidents blocked by `blast_radius.one_at_a_time` are queued with their evidence and retried when the
  blocking rotation is finished. `halflife resolve` records an on-call answer; the watcher unfreezes that
  credential and asks the agent to resume the rotation.
- **`halflife ingest`.** Turns gitleaks or trufflehog JSON findings into sources; the scanner re-verifies
  each against real key values before anything can be rotated.

## Models

| Use | Model | Why |
| --- | --- | --- |
| The agent loop | `deepseekv4.1-flash-1017` via Sarvam's OpenAI-compatible API | In our spike (4 models × 5 runs × 2 steps, all 40 tool calls valid) it was the only one that checked live sessions before rolling in 5/5 runs, which is what finds forgotten consumers. About 2.4 s per step. |

Any OpenAI-compatible endpoint works: set `LLM_BASE_URL`, `LLM_API_KEY` and `LLM_MODEL` in `.env`.
Replay mode needs no key at all.

## Files

| Path | Role |
| --- | --- |
| `src/halflife/agent.py` | System prompt, tool schemas, the loop, record/replay, retries with backoff, cost, step and loop limits |
| `src/halflife/engine.py` | Every tool, behind one `call()` that applies policy, the kill switch and the audit log |
| `src/halflife/drivers.py` | Postgres and Valkey rotation: enable, sessions, revoke (`NOLOGIN PASSWORD NULL` + terminate), prove dead |
| `src/halflife/scanner.py` | Deterministic leak detection and signed evidence |
| `src/halflife/safety/` | `policy.py`, `redact.py`, `kill.py` |
| `src/halflife/events.py` | Hash-chained event stream and `verify()` |
| `src/halflife/monitor.py` | The live monitor and STOP endpoint |
| `src/halflife/consumer.py`, `sandbox.py`, `chaos.py` | The sandbox company, its bootstrap, and the incidents we inject |
| `src/halflife/evals.py` | Scenario evals and the Trap Pack harness |
| `src/halflife/ingest.py` | gitleaks / trufflehog report parsing |
| `src/halflife/cli.py` | `demo`, `watch`, `chaos`, `resolve`, `ingest`, `eval`, `replay`, `stop` |
