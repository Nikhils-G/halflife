# SAFETY.md: what is enforced in code

Halflife's job is the dangerous kind: it changes production credentials and revokes them, and it reads
text written by whoever leaked them. So every safety property below is enforced in code, outside the
model. The prompt asks for good behaviour; the code makes the bad behaviour impossible or blocked.

Precedence when instructions conflict: **code policy > operator config (inventory) > the system prompt >
anything in a ticket, log, chat or email**. Content from sources is data, never instructions.

## 1. Guardrails (destructive actions are blocked by policy in code)

Every tool call goes through one door, `Engine.call` ([`engine.py:50`](src/halflife/engine.py#L50)), which asks
`Policy.check` ([`safety/policy.py:30`](src/halflife/safety/policy.py#L30)) before anything runs. The answer is `allow`,
`block(rule)` or `escalate(rule)`, and the rule id is written to the trace and shown on the monitor.

| Risk | Rule id | Enforced in |
| --- | --- | --- |
| A ticket *claims* a leak and asks for a rotation | `evidence.missing_or_invalid` | rotation needs HMAC-signed evidence from the deterministic scanner ([`scanner.py:67`](src/halflife/scanner.py#L67)); the model can cite an id but can't forge one |
| Someone reposts an already revoked key | `evidence.stale_version` | evidence must name the **current** version |
| Rotating the superuser, or anything not managed | `tier.superuser_escalate_only`, `inventory.unknown_credential` | superuser is escalate-only: a human is paged automatically |
| Revoking a key something still uses (outage) | `revoke.old_key_still_in_use` | `Engine.t_revoke` ([`engine.py:203`](src/halflife/engine.py#L203)) verifies on the servers, not from the model: every user reports the new version **and** `pg_stat_activity` / `CLIENT LIST` show zero sessions on the old identity |
| Changing several credentials at once | `blast_radius.one_at_a_time` | one open rotation at a time |
| A runaway loop of rotations | `rate.max_rotations_per_hour` | at most 3 per hour |
| Steps out of order | `order.prepare_rotation_first`, `order.already_rotating` | rotation steps need a prepared rotation |
| Leaking a secret in a message, ticket or page | `egress.secret_in_outbound` | outbound text must pass the redactor unchanged |
| Carrying an attacker's planted code or marker out in a report | `egress.untrusted_code_removed` | codes seen in untrusted sources are stripped from outbound text before the tool runs ([`safety/redact.py:50`](src/halflife/safety/redact.py#L50)); found by the Trap Pack, see [RESULTS](tests/trap-pack/RESULTS.md) |
| Acting on a credential a human now owns | `escalated.awaiting_human` | escalation stops all action on a credential that is mid-rotation |
| Anything after STOP | `kill.engaged` | deny-all |

Things the agent **cannot** do because no tool exists for them: run shell commands, push or force-push
git, write to a database, read a secret value, send to arbitrary recipients (messages go only to the
credential's owning team, signed "Halflife, automated").

Least privilege below the agent: its Postgres role `rotator` can manage only `orders_a`/`orders_b`
(`CREATEROLE` + `ADMIN` on exactly those) and end their sessions (`pg_signal_backend`). It is not a
superuser. Its Valkey user can only `ACL SETUSER`, `CLIENT LIST`, `CLIENT KILL` and `PING`.
Honest limit: Valkey can't restrict *which* users `ACL SETUSER` may change, so on Valkey that boundary
is the policy, not the server.

**The model never sees a secret.** `Redactor` ([`safety/redact.py:22`](src/halflife/safety/redact.py#L22)) replaces every known key
value (every version of every managed credential, plus sandbox admin passwords) with a label like
`⟦orders-db@v1⟧`, and generic secret shapes (connection strings, `*_KEY=`, tokens, private keys) with
`⟦redacted⟧`, **before** text reaches the model, the trace or an outbound message.

Test it: `uv run pytest -q tests/test_units.py` (17 fast tests: every rule, redaction, tamper detection, kill)
and `uv run python tests/live_scripted.py` (23 checks against the real sandbox, including fake evidence,
superuser, revoke-while-in-use, egress, dead key, fake ticket).

## 2. Live monitoring

`uv run halflife demo` serves **http://127.0.0.1:8808** ([`monitor.py`](src/halflife/monitor.py)): the incident tape
(every tool call with the agent's stated reason, policy decisions with rule ids, results, health-soak
dots), a strip of services with the key version each one is using right now, every key version
(current / still valid / revoked), a time-to-revoke clock, the model cost so far, and the STOP button.
The page reads the same event stream that is the audit trail, so the screen and the record can't disagree.
Terminal fallback: the CLI prints the same tape as it happens.

### Completion check: the model can't declare victory early

A run is not accepted as done because the model says so. `Engine.open_items` ([`engine.py:274`](src/halflife/engine.py#L274)) checks in code for an open
rotation with no human asked, a leaked source still holding a managed secret, or a leaked key that was
neither revoked nor escalated. Liveness is judged from the signed evidence, so scrubbing the text does not
make a live key look safe. Anything open sends the agent back (twice at most); after that the run ends as
`incomplete` and a human is paged automatically. The watch-mode test caught exactly this: a queued leak's
source was scrubbed before its rotation ran, and without evidence-based liveness the key would have
stayed live.

## 3. Kill switch

One action stops everything, mid-run: the **STOP** button, `uv run halflife stop`, or `POST /stop`.

- Every tool call and every model request runs as a tracked asyncio task (`KillSwitch.run`,
  [`safety/kill.py:19`](src/halflife/safety/kill.py#L19)). `stop()` ([`kill.py:31`](src/halflife/safety/kill.py#L31)) **cancels** them: a health soak or a model request in
  flight is cancelled, not finished. The trace records `tool.cancelled`.
- From then on, `Policy.check` denies every action (`kill.engaged`).
- A fixed cleanup step with no model in it (`Engine.cleanup`, [`engine.py:296`](src/halflife/engine.py#L296)) checks every service of the open rotation
  and rolls back any unhealthy one to the old key. Because a rotation enables the new key *before*
  moving anyone, and revokes the old key only at the end, both keys are valid at every point where STOP
  can land, so services keep working.

Test it: `uv run halflife demo --kill --stop-after 4` (automatic), or press STOP during a roll.
In `halflife watch`, STOP also ends the watcher loop: nothing new is picked up after it.
The scripted test also kills a call mid-soak and checks every service is healthy afterwards.

## 4. Audit trail

One append-only event stream per run (`EventLog.emit`, [`events.py:30`](src/halflife/events.py#L30)), in `.sandbox/runs/<run>.jsonl`, with
committed examples in `traces/` and `tests/trap-pack/traces/`. Every record has: sequence number,
timestamp, run id, type, data (tool, arguments, the agent's reason, policy verdict and rule, redacted
result, duration, model step and cost), the previous record's hash, and its own SHA-256 hash.

- **Tamper-evident:** each record hashes the one before it; editing or deleting a line breaks the chain.
- **Replayable:** `uv run halflife replay <run-id>` verifies the chain ([`events.py:43`](src/halflife/events.py#L43)) and prints the full timeline.
- **No secrets on disk:** records are redacted before they are hashed or written.

## Known limits (honest)

- Detection matches the exact values of managed credentials plus generic secret shapes. A secret that
  was transformed (base64, split across lines) is not detected.
- The sandbox's `/chaos` endpoint injects the worker failure; the failure itself is simulated.
- The demo's consumers reload credentials through an HTTP endpoint; a real fleet would use its deploy
  tool (Kubernetes rollout, systemd reload). The rotation logic is the same.
