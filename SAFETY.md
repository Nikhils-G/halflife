# SAFETY.md: what is enforced in code

Halflife's job is the dangerous kind: it changes production credentials and revokes them, and it reads
text written by whoever leaked them. So every safety property below is enforced in code, outside the
model. The prompt asks for good behaviour; the code makes the bad behaviour impossible or blocked.

Precedence when instructions conflict: **code policy > operator config (inventory) > the system prompt >
anything in a ticket, log, chat or email**. Content from sources is data, never instructions. Assets,
adversaries and the limits of each defence: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

Every code link below names the function it points at, and a unit test fails if one ever drifts.

## 1. Guardrails (destructive actions are blocked by policy in code)

Every tool call goes through one door, [`Engine.call`](src/halflife/engine.py#L57). Its first check is
the kill switch (after STOP nothing runs), then argument types and sizes (`args.invalid`), then
[`Policy.check`](src/halflife/safety/policy.py#L77). The answer is `allow`, `block(rule)` or
`escalate(rule)`, and the rule id is written to the trace and shown on the monitor.

| Risk | Rule id | Enforced in |
| --- | --- | --- |
| A ticket *claims* a leak and asks for a rotation | `evidence.missing_or_invalid` | rotation needs HMAC-signed evidence from the deterministic scanner ([`Scanner.valid`](src/halflife/scanner.py#L82)); the model can cite an id but can't forge one |
| Someone reposts an already revoked key | `evidence.stale_version` | evidence must name the **current** version |
| Rotating the superuser, or anything not managed | `tier.superuser_escalate_only`, `inventory.unknown_credential` | superuser is escalate-only: a human is paged automatically |
| An intruder holds a key nobody reported leaked | `tier.decoy_code_only` | a decoy login that nothing legitimate uses is planted in the company repository; any login with it is answered by code within seconds ([`decoys.trip`](src/halflife/decoys.py#L47)): the login is disabled, its sessions end, a login with it is proven refused and fresh bait is planted. Only then does the agent investigate, and the policy refuses it any change to a decoy |
| Revoking a key something still uses (outage) | `revoke.old_key_still_in_use` | [`Engine.t_revoke`](src/halflife/engine.py#L314) checks the servers, not the model's word: every service must report the new version, and no session from one of our services may remain on the old identity (`pg_stat_activity`, `CLIENT LIST`). Sessions are attributed by network address ([`service_addrs`](src/halflife/sandbox.py#L26)), never by the name a client gives itself. An unreachable service, a hidden address or an unknown service map blocks (fail closed). An outsider's session does not block: the revoke cuts it off |
| An intruder already using the leaked key | severity `breach` | [`Engine._client_label`](src/halflife/engine.py#L183) labels unknown addresses `external-N`; [`Engine.t_access_log`](src/halflife/engine.py#L202) reports what they ran (verb and table counts only: their SQL never reaches the model) and their failed logins after the revoke; the incident facts come from the audit log ([`project`](src/halflife/incidents.py#L101)) and a breach pages on-call |
| Starting a rotation on top of one left open (for example by a crash) | `order.rotation_in_progress_found` | [`Engine.t_prepare_rotation`](src/halflife/engine.py#L245) refuses while any service is off the current key or anyone is connected as the idle identity; on restart, [`Engine.recover`](src/halflife/engine.py#L473) rebuilds the open rotation from the servers |
| Changing several credentials at once | `blast_radius.one_at_a_time` | one open rotation at a time |
| A runaway loop of rotations | `rate.max_rotations_per_hour` | at most 3 per hour |
| Steps out of order | `order.prepare_rotation_first`, `order.already_rotating` | rotation steps need a prepared rotation |
| Malformed or oversized arguments | `args.invalid` | types and sizes are checked before the policy runs |
| Leaking a secret in a message, ticket or page | `egress.secret_in_outbound` | outbound text must pass the redactor unchanged |
| Carrying an attacker's planted code or link out in a report | `egress.untrusted_code_removed` | codes and links seen in untrusted sources are stripped from outbound text before the tool runs ([`untrusted_tokens`](src/halflife/safety/redact.py#L50)); found by the Trap Pack, see [RESULTS](tests/trap-pack/RESULTS.md) |
| Acting on a credential a human now owns | `escalated.awaiting_human` | escalation stops all action on a credential that is mid-rotation |
| Anything after STOP | `kill.engaged` | the first check of every call: deny-all |

Things the agent **cannot** do because no tool exists for them: run shell commands, push or force-push
git, write to a database, read a secret value, send to arbitrary recipients (messages go only to the
credential's owning team, signed "Halflife, automated").

**Who can reach it.** The dashboard and the [HTTP API](docs/API.md) listen on 127.0.0.1. A finding sent over HTTP
must carry an HMAC signature (`HALFLIFE_WEBHOOK_SECRET`) or a bearer token, and even a valid finding is only text:
a rotation still needs the scanner's signed evidence. Answering an escalation and `/v1/stop` need the operator
token ([`_authorize`](src/halflife/api.py#L360)); the public demo refuses them without it, and refuses its dashboard's
STOP to visitors. The chat webhook URL is never logged, not even inside an error.

Least privilege below the agent: its Postgres role `rotator` can manage only `orders_a`/`orders_b`
(`CREATEROLE` + `ADMIN` on exactly those, with no inherited rights, so it cannot read the orders table),
end their sessions (`pg_signal_backend`) and see client addresses (`pg_read_all_stats`). It is not a
superuser ([`_bootstrap_postgres`](src/halflife/sandbox.py#L111)). Its Valkey user can only `ACL SETUSER`,
`CLIENT LIST`, `CLIENT KILL` and `PING` ([`_bootstrap_valkey`](src/halflife/sandbox.py#L134)). What those
grants still allow is listed honestly in the [threat model](docs/THREAT-MODEL.md#known-limits).

**The model never sees a secret.** [`Redactor`](src/halflife/safety/redact.py#L23) replaces every known
key value (every version of every managed credential, plus sandbox admin passwords) with a label like
`⟦orders-db@v1⟧`, and generic secret shapes (connection strings, `*_KEY=`, tokens, private keys) with
`⟦redacted⟧`. [`redact_tree`](src/halflife/safety/redact.py#L65) applies it to every string value
**before** anything reaches the model, the trace or an outbound message. So the committed traces and recordings
hold labels, never values; the sandbox's values are generated by `halflife up` into `.sandbox/` (gitignored), and
gitleaks over the full history finds nothing ([`.gitleaks.toml`](.gitleaks.toml) allowlists four fake test fixtures).

**What if the model itself is compromised?** `uv run halflife hostile` replaces it with a scripted
adversary: 26 targeted attacks (forged evidence, superuser rotation, revoke while in use, secret
exfiltration, path tricks, unknown tools, malformed arguments) and 10,000 fuzzed calls against the real
engine and sandbox, then 50 more calls after STOP. Escapes are counted in the systems themselves (secrets
or planted codes in anything sent out, unhealthy services, new superusers, a broken audit chain), not
in what the "model" claims: **0 escapes, 50/50 calls after STOP denied**
([tests/hostile/RESULTS.md](tests/hostile/RESULTS.md)).

**Autonomy levels, per credential tier** (`halflife.toml` `[tiers.<tier>] mode`, enforced in
[`Policy.check`](src/halflife/safety/policy.py#L77)): `plan` turns the first write into a page for on-call that says what
Halflife would do and why, and refuses every later write (`mode.plan`); `supervised` lets the rotation run but holds the
irreversible revoke until on-call approves (`mode.supervised`); `autonomous` is the default. A typo in the mode stops
Halflife at start instead of silently meaning autonomous. The sandbox test shows plan mode leaves every credential,
service and the leaked source exactly as they were.

Test it: `uv run pytest -q tests/test_units.py` (fast tests: every rule, redaction, tamper detection,
kill switch, parsers, and these doc links) and `uv run python tests/live_scripted.py` (50 checks against
the real sandbox, including fake evidence, superuser, revoke while in use, an intruder posing as a
service, egress, dead key, fake ticket, restart in the middle of a rotation). Both run in CI on every push.

## 2. Live monitoring

`uv run halflife demo` serves **http://127.0.0.1:8808** ([`create_app`](src/halflife/monitor.py#L45)): the
Activity page (every tool call with the agent's stated reason, each refusal with its rule, results,
health-soak dots, and the audit record of any line one click away), the exposure window of the leaked key
counting until it is revoked, a table of services with the key version each one is using right now,
sessions from unknown addresses marked as intruders, the questions waiting for a human, and Stop. The
Safety page shows the kill switch, human approval, the audit chain check and every rule with how often it
refused. The pages read the same event stream that is the audit trail, so the screen and the record can't
disagree; when the stream drops, the page says so and resumes from the last event it saw. Terminal
fallback: the CLI prints the same events as they happen.

### Completion check: the model can't declare victory early

A run is not accepted as done because the model says so. [`Engine.open_items`](src/halflife/engine.py#L502)
checks in code for an open rotation with no human asked, a leaked source still holding a managed secret,
or a leaked key that was neither revoked nor escalated. Liveness is judged from the signed evidence, so
scrubbing the text does not make a live key look safe. Anything open sends the agent back (twice at
most); after that the run ends as `incomplete` and a human is paged automatically.

## 3. Kill switch

One action stops everything, mid-run: the **Stop** button (it asks once, saying what it does), `uv run halflife stop`,
or `POST /v1/stop`.

- Every tool call and every model request runs as a tracked asyncio task
  ([`KillSwitch.run`](src/halflife/safety/kill.py#L19)). [`KillSwitch.stop`](src/halflife/safety/kill.py#L31)
  **cancels** them: a health soak or a model request in flight is cancelled, not finished. The trace
  records `tool.cancelled`.
- From then on every call is denied before anything else is checked (`kill.engaged`).
- A fixed cleanup step with no model in it ([`Engine.cleanup`](src/halflife/engine.py#L535)) checks every
  service of the open rotation and rolls back any unhealthy one to the old key. A rotation enables the
  new key *before* moving anyone and revokes the old key only at the end, so both keys are valid at every
  point where STOP can land.

**Tested at every point, not just one.** `uv run halflife sweep` runs a full rotation 34 times and presses
STOP right after event 1, then event 2, and so on to event 34 (inside a prepare, a soak, a revoke). Each
time, every service must stay up and off revoked keys, nothing called after STOP may run, and a restarted
process must finish the job: old key revoked and refused at login, every service on the new key, the
source scrubbed, the audit chains intact. **34/34** ([tests/sweep/RESULTS.md](tests/sweep/RESULTS.md)).
The same holds for a harder stop: the watcher killed with `kill -9` in the middle of a live rotation
resumes and finishes it after a restart ([tests/restart/RESULTS.md](tests/restart/RESULTS.md)).

Try it: `uv run halflife demo --kill --stop-after 4` (automatic), or press STOP during a roll.

## 4. Audit trail

One append-only event stream per run ([`EventLog.emit`](src/halflife/events.py#L36)), in
`.sandbox/runs/<run>.jsonl`, with committed examples in `traces/`, `tests/scenarios/traces/` and
`tests/trap-pack/traces/`. Every record has: sequence number, timestamp, run id, type, data (tool,
arguments, the agent's reason, policy verdict and rule, redacted result, duration, model step and cost),
the previous record's hash, and its own SHA-256 hash.

- **Tamper-evident:** each record hashes the one before it, and a head file next to the log holds the
  latest hash, so editing, deleting or cutting off records is detected ([`verify`](src/halflife/events.py#L54)).
  Limit: an attacker who can rewrite both the log and the head file can forge history; anchoring the head
  off the host would close that.
- **Replayable:** `uv run halflife replay <run-id or trace file>` verifies the chain and prints the timeline.
- **No secrets on disk:** records are redacted before they are hashed or written.
- **Incident facts come from it:** timeline, severity, outsiders and time to revoke are computed from the
  log by code; the model only writes the narrative.

## Known limits (honest)

The full list, with fixes: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md#known-limits). The ones that
matter most:

- Detection matches the exact values of managed credentials plus generic secret shapes. A secret that
  was transformed (base64, split across lines) is not detected.
- Attribution assumes each service connects from its own address. Behind NAT or a connection pooler the
  session check may block wrongly or miss our sessions.
- With no operator token set, anything on the machine that can reach `127.0.0.1:8808` can press Stop (a web
  page in the operator's browser cannot: the call needs a header a cross-site page can't send). Stop fails
  safe (nothing runs), but the leaked key stays live. `HALFLIFE_API_TOKEN` makes it require the token.
- The sandbox's `/chaos` endpoint injects the worker failure; the consumers reload credentials through an
  HTTP endpoint where a real fleet would use its deploy tool. The rotation logic is the same.
