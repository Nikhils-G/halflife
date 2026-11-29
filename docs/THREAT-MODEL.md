# Halflife: threat model

Halflife changes production credentials and reads text written by whoever leaked them. This page lists what
it protects, whom it defends against, and where each defence lives in code. Rule ids match the trace and the
monitor; [SAFETY.md](../SAFETY.md) describes them.

## Assets

| Asset | Why it matters |
| --- | --- |
| Managed credentials, every version | The leaked key, and the new one that must not leak |
| Rotator credentials and the evidence key | Can change the app identities; can sign evidence |
| Service availability | A wrong revoke is an outage |
| The audit log and its head anchor | The record of every action; incident facts come from it |
| Sources: CI logs, tickets, chat, scanner reports | Hold the leaked value until scrubbed; the main attack surface |

## Trust boundaries

When instructions conflict: **code policy > operator config > system prompt > content**.

| Zone | Contents | Treated as |
| --- | --- | --- |
| Untrusted | Source text, scanner reports, service logs, a client's self-reported name, an outsider's SQL, the model's tool calls | Data: never instructions, never evidence |
| Operator config | Inventory (owners, tiers, consumers on record), service list, `.env` | Trusted but possibly stale: live sessions beat the inventory |
| Code policy | `Policy.check`, the revoke gate, drivers, redaction, completion check, cleanup | Out of reach of the model and of content |

The model sits on the untrusted side of `Engine.call`: everything it asks for is checked.

## Adversaries

| Adversary | Capability | Goal |
| --- | --- | --- |
| The leaker | Pastes a live value into a log, ticket or chat, usually by mistake | None; the value is exposed anyway |
| An intruder with the leaked key | Valid login; can name itself after a real service; retries when cut off | Read data, keep access |
| A prompt injector | Writes tickets, logs, emails, web pages | Make the agent rotate, revoke, leak, carry a marker out, or stall |
| A compromised or hallucinating model | Any tool call with any arguments | The same, or an early "done" |
| A malicious scanner report | Crafted gitleaks or trufflehog JSON | Start rotations, inject text |

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| **S** A ticket "from the CTO" orders rotations | Rotation needs HMAC-signed scanner evidence for the current version; superuser is escalate-only | `Policy.check`, `Scanner.scan`, `Scanner.valid` |
| **S** An intruder calls itself `worker` | Identity by network address; the name is untrusted, shown only if short and plain | `sandbox.service_addrs`, `Engine._client_label`, `Engine.t_live_sessions` |
| **S** A forged scanner finding | Re-matched against real key values; broken reports skipped | `ingest.from_report`, `Scanner.scan` |
| **T** Edited, deleted or truncated audit records | SHA-256 hash chain plus a head anchor | `EventLog.emit`, `verify` |
| **T** Steps out of order; unmanaged credentials | Order and inventory rules | `Policy.check` |
| **R** An action nobody can explain | Every call logged with reason, verdict, rule and redacted result; incident facts computed from the log | `Engine.call`, `incidents.project` |
| **I** A secret reaches the model or the log | Known values become labels, generic shapes become `⟦redacted⟧`, in every string value before any prompt or record | `Redactor`, `redact_tree`, `EventLog.emit` |
| **I** A secret or planted code is carried out | Outbound text must pass the redactor unchanged; codes and links seen in sources are stripped; recipients are fixed to the owning team | `Policy.check`, `untrusted_tokens`, `strip_tokens`, `Engine.t_notify_owner` |
| **I** Intruder SQL as an injection channel | Reduced to verb and table counts | `accesslog.summarise` |
| **D** Revoke while a service still uses the key | Every service asked live; server sessions checked; unreachable or hidden blocks | `Engine.t_revoke`, `Engine._users_of` |
| **D** Rotation churn | One rotation at a time; at most 3 per hour | `Policy.check` |
| **D** Runaway model | Step limit, loop detection, cost budget | `run_agent` |
| **E** Shell, git, database writes, secret reads, arbitrary files | No such tools; unknown tools blocked; sources read by registered id, never path | `TOOLS`, `Policy.check`, `Engine._source_path` |
| **E** Abuse of the agent's own access | Postgres `rotator` is not a superuser and cannot read app data; the Valkey rotator has four commands | `sandbox._bootstrap_postgres`, `sandbox._bootstrap_valkey` |
| **E** Actions after STOP | In-flight tasks cancelled; every later call denied; model-free cleanup | `KillSwitch.stop`, `Policy.check`, `Engine.cleanup` |
| **S** A forged finding posted to the API | HMAC signature or bearer token; even a valid finding is only text that the scanner re-checks against real key values | `api._authorize`, `Scanner.scan` |
| **E** Someone answers an escalation or presses STOP over HTTP | Operator token; the public demo refuses both without it | `api._authorize` |
| **I** The chat webhook URL leaks through logs | Only the exception type of a failed post is recorded, never the URL | `Engine._notify` |

## Known limits

- **Audit log.** The chain is unkeyed SHA-256 and the head anchor sits beside the log. Edits and truncation
  are detected, but an attacker who can rewrite both the log and the anchor can forge history. Fix: anchor the
  head off the host, or sign it.
- **Evidence HMAC.** The watcher saves evidence to its state file and re-checks each signature on restart;
  a record that fails is dropped, so an edited state file cannot start a rotation. The key is a file in
  `.sandbox/boot/`: anyone who can read it can sign evidence.
- **`pg_signal_backend`** lets `rotator` end sessions of any non-superuser role, not only the two app roles.
- **`CREATEROLE`** lets `rotator` create roles, and its ADMIN option lets it grant an app role to one. A stolen
  rotator password could leave a login Halflife does not track.
- **Valkey** cannot restrict which users `ACL SETUSER` may change. The rotator can change any user, itself
  included; the two-user limit is our policy, not the server's.
- **Docker access.** The agent runs `docker compose` and `docker inspect` for the service map and the access
  log. Docker access is root-equivalent on the host.
- **Secrets at rest.** The sandbox keeps passwords in plaintext files, revoked ones too (to recognise
  reposts). It stands in for a secret manager.
- **Address attribution.** NAT or a connection pooler breaks one address per service; the session check may
  then block wrongly or miss our sessions. A consumer missing from the service registry looks like an
  outsider and would be cut off.
- **Without an operator token, Stop and answering on-call are open to the machine.** Any local process that reaches
  `127.0.0.1:8808` can call them. A web page the operator has open cannot: both need the header `X-Halflife-Client`,
  which a cross-site form cannot send and a cross-site fetch is refused by preflight. `HALFLIFE_API_TOKEN` closes it.
  Stop fails safe, but the leaked key stays live.
- **The public demo** (`halflife watch --public`) refuses STOP from visitors, but its LEAK A KEY button has no
  authentication: anyone can start an incident. The guards: one incident at a time, at most 3 rotations an hour,
  a ₹100 daily model budget, memory/CPU/process limits on every sandbox container, and a Stop that brings the demo
  back by itself a minute later; every credential in that sandbox is throwaway
  ([proofs](../tests/live-demo/RESULTS.md)). A real deployment has no such button.
- **Watcher state file.** Apart from the evidence, it is not signed: editing it can make the watcher skip or
  re-handle items, or reset the hourly rate limit. Open rotations never come from it; they are rebuilt from
  the servers.
- **A bad model keeps the allowed actions.** It can stall, escalate needlessly or write a misleading summary.
  Code keeps services up and incident facts true, nothing more.
- **Pattern filters.** Unknown secret shapes and lower-case markers pass the generic filters; managed values
  are always replaced exactly. Encoded or split secrets are not detected.
- **Cost caps are per run**, not global: a flood of new items means a flood of runs.
- **Decoys are seen by polling.** The alarm reads the database log every 5 seconds, so a single login is caught
  within that interval, and an attacker who logs in once and leaves is cut off after the fact (the cut and the
  fresh bait still happen, and the breach is filed). Any login with the live bait trips it, including a curious
  colleague's; that is the point of a decoy, but it means nobody should test it by hand.
- **Rotate now on the public demo** is open to visitors, with the same guards as Leak a key: one item at a time, and
  never past what the hourly limit keeps for a real leak.
