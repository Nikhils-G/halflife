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
                               monitor.py + web/ (dashboard on http://127.0.0.1:8808, Stop)
```

The model decides **what** to do next. Code decides **how** a credential changes and **whether** an
action is allowed. A rotation always enables the idle identity first, so both keys work until the
revoke; pausing or killing at any step before revoke leaves every service working.

## Tools and permissions

| Tool | What it does | Writes? | Guard (enforced in code) |
| --- | --- | --- | --- |
| `list_inventory` | Credentials, owners, tiers, consumers on record | no | - |
| `read_source` | Read a registered CI log, ticket, chat or document, with scanner findings | no | registered source ids only, never paths; output redacted |
| `live_sessions` | Live DB/cache sessions per key version, each labelled by network address: a service name, or `external-N` for anyone else | no | managed credentials only; a client's self-reported name is untrusted and only shown if short and plain |
| `access_log` | Who used a database key since it was exposed: sessions, statement counts by verb and table, failed logins after the revoke | no | Postgres keys only; an outsider's SQL is reduced to counts before the model sees it |
| `health` | Real health check of a service and its key versions | no | - |
| `service_logs` | Last lines of a service log | no | registered services only; redacted |
| `prepare_rotation` | Create the next key version (enable the idle identity) | yes | needs valid signed evidence for the **current** version; not superuser; one credential at a time; max 3 rotations/hour |
| `roll_consumer` | Move one service to the new key, soak-test it, roll back automatically on failure | yes | rotation must be prepared; service must really use the credential |
| `rollback_consumer` | Move one service back to the old key | yes | rotation must be prepared |
| `revoke` | Revoke the old key and prove it is dead | **irreversible** | refused unless every service reports the new version **and** no session from our services remains on the old identity; an unreachable service or a hidden address blocks; an outsider's session does not (the revoke cuts it off) |
| `redact_source` | Scrub managed secrets out of a source | yes | managed values only |
| `file_incident` | Write an incident to the tracker; code appends the facts from the audit log (timeline, severity `breach` or `exposure`, outsiders, time to revoke) and pages on-call on a breach | yes | egress filter: no secret values or patterns; codes and links from untrusted sources are stripped |
| `notify_owner` | Message the owning team (sandbox chat) | yes | egress filter; messages are signed "Halflife, automated" |
| `escalate` | Page the on-call human; stops all action on that credential | yes | egress filter |

There is **no** shell tool, no git tool, no database-write tool and no tool that can read a secret value.
The agent's database role (`rotator`) can only manage the two orders identities and end their sessions
(`CREATEROLE` with `ADMIN` on exactly those roles but no inherited rights, plus `pg_signal_backend` and
`pg_read_all_stats`); it is not a superuser and cannot read the orders table. Its limits:
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md#known-limits).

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
- **Restarts.** The watcher saves its state (seen items, queue, rate history, signed evidence) and, on
  start, rebuilds any rotation left open from the servers themselves: the key version each service reports
  and the revoked keys in the store, never from memory. It resumes that rotation, naming the leaked source
  when the evidence is on disk, and refuses to start a second rotation on top of it
  (`order.rotation_in_progress_found`). Tested by `kill -9` mid-rotation ([tests/restart](tests/restart/RESULTS.md))
  and by pressing STOP after every event of a rotation ([tests/sweep](tests/sweep/RESULTS.md)).
- **HTTP API.** `POST /v1/findings` (signed like a GitHub webhook) feeds the same pipeline as the watched folders;
  other tools read incidents, key status and escalations, answer an escalation or press STOP ([docs/API.md](docs/API.md)).
- **`halflife ingest`.** Turns gitleaks or trufflehog JSON findings into sources; the scanner re-verifies
  each against real key values before anything can be rotated.

## Models

| Use | Model | Why |
| --- | --- | --- |
| The agent loop | `deepseekv4.1-flash-1017` via Sarvam's OpenAI-compatible API | In our spike (4 models × 5 runs × 2 steps, all 40 tool calls valid) it was the only one that checked live sessions before rolling in 5/5 runs, which is what finds forgotten consumers. About 2.4 s per step. |
| Fallback | `sarvam-105b` (or `LLM_FALLBACK_MODEL`) | Used after two consecutive failed model calls (`llm.fallback` in the trace). It is weaker: in one fault-injection run it called `revoke` too early and code refused it ([trace](traces/fault-fallback-revoke-blocked.jsonl)). |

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
| `src/halflife/monitor.py`, `web/` | The dashboard's server (static app, live event stream) and the dashboard itself: typed JS modules, no build |
| `src/halflife/consumer.py`, `sandbox.py`, `chaos.py` | The sandbox company, its bootstrap, and the incidents we inject |
| `src/halflife/incidents.py`, `accesslog.py` | Incident facts projected from the audit log; who used a leaked database key, from the server log |
| `src/halflife/evals.py` | Scenario evals and the Trap Pack harness |
| `src/halflife/api.py`, `config.py` | The HTTP API v1 (findings in; incidents, keys, escalations, STOP, metrics out); `halflife.toml` loading |
| `src/halflife/hostile.py`, `sweep.py`, `judge.py` | The model replaced by an adversary; STOP after every event of a rotation; one command that runs every no-key check |
| `src/halflife/ingest.py` | gitleaks / trufflehog report parsing |
| `src/halflife/cli.py` | `demo`, `watch`, `chaos`, `resolve`, `ingest`, `eval`, `judge`, `hostile`, `sweep`, `replay`, `stop` |
