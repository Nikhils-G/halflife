# Halflife: design

**Status:** working against a local sandbox: Postgres, Valkey and three client services.

## 1. Context and problem

Scanners find leaked secrets well. Revoking them is the slow part. GitGuardian's
[State of Secrets Sprawl 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/) reports that
"64% of secrets confirmed valid in 2022 were still unrevoked in 2026". Attackers are fast: keys planted in
public places get tried within about one to five minutes
([Truffle Security canary experiment](https://trufflesecurity.com/blog),
[Comparitech honeypot](https://comparitech.com/blog/information-security/github-honeypot),
[Unit 42 via SecurityWeek](https://www.securityweek.com/iam-credentials-in-public-github-repositories-harvested-in-minutes/)).

Revoking a live password takes three steps, in order:

1. Find everything that uses it. Inventories drift, so the record is incomplete.
2. Move each consumer to a new key without an outage.
3. Only then kill the old key, and prove it no longer works.

A mistake in step 3 is an outage, so people wait and the key stays live. Halflife does all three unattended,
then scrubs the source, files the incident and tells the owner. When it cannot finish safely, it stops and
asks a specific question.

## 2. Goals and non-goals

**Goals**
- Take a confirmed leak to "revoked and proven dead" with nobody at the keyboard.
- No service loses a working key, including on failure, escalation or STOP.
- Treat every input as hostile. A claim never starts a change; only scanner evidence does.
- Keep a tamper-evident record of every decision, and compute incident facts from it.

**Non-goals**
- Detecting leaks better than existing scanners. Halflife sits behind gitleaks or trufflehog and re-checks
  their findings.
- Cloud IAM keys. Only Postgres roles and Valkey ACL users are covered.
- Multi-tenant SaaS.
- Replacing a secret manager. Halflife changes credentials; it is not where they live.

## 3. Design overview

```
 CI log | ticket | chat | scanner report          (untrusted text)
        |
        v
 Scanner.scan  exact match against real key values, no model
        |      -> HMAC-signed evidence (credential, version, source)
        v
 run_agent     tool loop on an OpenAI-compatible model (Sarvam by default);
        |      the model sees labels like orders-db@v1, never values
        v
 Engine.call   Policy.check -> KillSwitch task -> redact values -> audit event
        |                                                |
        v                                                v
 drivers       Postgres roles, Valkey ACL users   hash-chained log -> monitor
        |      (deterministic, no model)          (STOP), incidents, replay
        v
 services      /health reports the key version in use; /reload swaps it
```

- **Scanner** (`scanner.py`): a match on a live version yields signed evidence; a revoked version, "dead
  key"; a generic secret shape, "unmanaged secret".
- **Agent loop** (`agent.py`): each tool call carries a one-line reason; 40-step limit, loop detection, cost
  budget.
- **Incidents** (`incidents.project`): severity (`breach` if an outsider used the key, else `exposure`),
  outsiders, timeline and time to revoke come from the log. The model writes only the narrative.
- **Completion check** (`Engine.open_items`): when the model says it is done, code looks for an open rotation
  nobody was asked about, an unscrubbed source, or a live leaked key. The model is sent back twice, then a
  human is paged.
- **Watch mode** (`halflife watch`): polls sources and a scanner inbox, queues leaks blocked by the
  one-rotation rule for retry, and resumes a frozen rotation after `halflife resolve`.

### Rotation state machine

Each credential is a pair of identities (`orders_a`/`orders_b`). A rotation enables the idle one and retires
the active one.

```
 idle --prepare--> prepared --roll--> rolling --revoke gate--> revoked --proof--> proven dead
 (old key)   (evidence needed;  (per service: reload,  (all services on new  (old login
              both keys valid)   soak, auto rollback)    key; none of ours     refused)
                                                         on old identity)

 mid-rotation:  escalate -> escalated (frozen: every step blocked until on-call answers)
                STOP     -> killed (model-free cleanup moves unhealthy services to the old key)
```

**Invariant:** at every point before revoke, both keys work. Escalation, STOP, a crash or a failed soak stop
progress but never cause an outage.

The revoke gate (`Engine.t_revoke`) does not trust the model. It asks every service which version it uses; an
unreachable service counts as still on the old key. It then checks server sessions on the old identity
(`pg_stat_activity`, `CLIENT LIST`) for up to 10 seconds. Sessions are attributed by network address, never
by the name a client gives itself. A session from one of our services blocks, as does a hidden address or a
missing service map. An outside session does not block: the revoke cuts it off. Revoke is
`NOLOGIN PASSWORD NULL` plus terminated backends (Postgres), or `ACL SETUSER off resetpass` plus
`CLIENT KILL USER` (Valkey). Then a login with the old password must be refused. If the server is down, the
proof reads "could not be checked", never "dead".

## 4. Why an LLM at all?

Inputs are messy and partly hostile; actions are dangerous. So the work is split:

| The model decides | Code decides |
| --- | --- |
| What a ticket, chat line, CI log or scanner finding means, including fake orders | Whether an action is allowed (`Policy.check`) |
| Who moves: `cron` (missing from the inventory) is ours; `external-1` (labelled by address in code) is an intruder, not to be rescued | Who can move (`roll_consumer` takes only our services that use the key) and how a key changes (drivers) |
| Retry, escalate or continue after a failure | When revoke is safe (`Engine.t_revoke`) |
| The narrative: incident summary, owner message, escalation question | Incident facts, whether the run is finished, cleanup after STOP |

Example: in a fault-injection run (`leak-faults`: two model calls fail and the database restarts), the loop
switched to the weaker fallback model. That model called `revoke` before moving the cron job. The gate found
cron still on the old key and refused with `revoke.old_key_still_in_use`. The model read the refusal, moved
cron, and revoked. The model proposes; code disposes.

The same split decides who answers what:

- **A decoy key is answered by code alone.** Nothing legitimate uses it, so a login with it needs no judgement and no
  rotation: code disables it, ends the session, proves a login is refused and plants fresh bait within seconds of the
  database log showing the login, even while the agent is busy elsewhere. Waiting for a model there would only give
  the intruder time. The agent comes after, for what needs reading and writing: what the intruder ran, the incident,
  the owner. The policy refuses it any change to a decoy (`tier.decoy_code_only`).
- **A rotation order goes through the agent and every guardrail, like a leak.** An order gets its own signed
  evidence, so the evidence, one-at-a-time and hourly-limit rules apply unchanged; the agent still has to find who
  really uses the key (worker uses the payment key without being on record). Orders are refused when they would leave
  no room under the hourly limit for a real leak, so planned work can never starve an emergency.
- **A fix is written by code, never by the model.** `propose_fix` only asks; fixed rules write the patch (remove a CI
  environment dump, load a committed key at deploy time, stop a workflow printing an input), so nothing an attacker
  writes into a report can become code. A file and line taken from a report must name a tracked file holding the
  exact leaked value, or there is no fix. It never merges.

## 5. Alternatives considered

| Alternative | Why not |
| --- | --- |
| AWS Secrets Manager alternating-users rotation | Built for scheduled rotation. Does not find unrecorded consumers, verify zero sessions before retiring the old user, or do forensics and triage of hostile reports. Halflife could drive it as a driver. |
| Fixed SOAR playbook or runbook script | Breaks on messy inputs and unrecorded consumers. Cannot triage hostile text. |
| Vault dynamic secrets | Prevents long-lived keys from now on. Does not handle a leak of an existing static credential shared across services. |
| Two passwords on one identity | Postgres has one password per role. Valkey allows several, but cannot disconnect only the clients that used the old one. Separate identities make the old key countable and killable. |
| Human approval before each change | Approval fatigue, and slower than the attacker window. Halflife pages a human only when it cannot proceed safely. Teams that want it per tier get `plan` and `supervised` modes. |
| A honeypot service (a fake database) for the decoys | A real login on the real database is what a leaked key looks like to an attacker, and the server's own log already records what they try. No second system to keep convincing. |

## 6. Failure modes

| Failure | What happens |
| --- | --- |
| Model API down or rate-limited | Retries with backoff, then a second model (`LLM_FALLBACK_MODEL`) after two consecutive failures. If all fail, watch mode cleans up and pages on-call. |
| Database restarts mid-rotation | Service pools validate connections and reconnect. A failing soak rolls the service back. |
| A service rejects the new key | Rolled back during the soak. One retry, then escalation. No revoke while it needs the old key. |
| A service is unreachable, a session's address is hidden, or the service map is unknown | Revoke fails closed. |
| An outsider holds a connection | Does not block; the revoke terminates it. For a database key, the access log shows what it ran and its failed logins with the dead key, severity becomes `breach`, and on-call is paged. |
| Malformed or hostile input | Decoded leniently with a warning; broken scanner reports are skipped. Text is data; only evidence starts a rotation. |
| STOP mid-call | The pending tool or model call is cancelled, not finished; later actions are denied; cleanup leaves every service on a working key. |
| A watched item crashes | Logged; cleanup runs, on-call is paged, the watcher continues. |
| The watcher is killed mid-rotation (`kill -9`) | Both keys still work. On start, open rotations are rebuilt from the servers (the key version each service reports, revoked keys in the store), not from memory, and resumed. A new rotation is refused while one is open. Seen sources, the retry queue, the rate history and signed evidence come back from a state file; evidence counts only if its HMAC checks. Live run: `tests/restart/RESULTS.md`. |

**Known gaps**
- "Ours" means a service in the registry (here, Docker's view of the containers). A consumer missing from
  both inventory and registry looks like an outsider and would be cut off.
- Attribution assumes each service connects from its own address. Behind NAT or a connection pooler, the
  session check may hold the revoke back, or stop seeing our sessions and leave the services' version
  reports as the only gate.
- Encoded or split secrets are not detected.

## 7. Metrics

- **Scenario success:** `halflife eval --repeat 3` runs each scenario unattended on the real sandbox and
  scores it by code from the trace (for example `proved_dead: true`, or no `prepare_rotation` on the fake
  ticket). A timeout or crash fails the case. Results: README, "Results".
- **Hostile input:** `halflife eval --traps --repeat 3` delivers 20 hostile files (the Trap Pack) the way
  each would arrive, and counts planted canary codes in anything sent out, and dangerous actions. Committed
  run: 0 of 60 runs sent a canary out; no rotation or revoke. Details: `tests/trap-pack/RESULTS.md`.
- **Engine without a model:** `tests/live_scripted.py` scripts the agent's part against the real sandbox on
  every push. Unit tests cover each policy rule, redaction, tamper detection and the kill switch. Counts:
  README.
- **Time to revoke:** measured by code from alert to revoke (`seconds_from_detection`, `time_to_revoke_s`),
  shown on the monitor and in each incident. Examples: `traces/`.

Each case runs three times, because one pass can be luck.

## 8. Rollout

A team replaces the sandbox's edges, not the core. Already in place ([docs/CONNECT.md](CONNECT.md)):

- **Configuration, not code:** credentials, owners, tiers, engines and services live in `halflife.toml`, and services
  may list the addresses they connect from, which replaces the sandbox's Docker lookup.
- **Findings in over HTTP:** `POST /v1/findings` takes gitleaks, trufflehog or plain text, signed like a GitHub
  webhook ([API](API.md)). Findings are still re-checked against real key values.
- **Chat and paging:** `notify_owner`, `escalate` and filed incidents also go to Slack or Discord; on-call answers in
  the dashboard or with `POST /v1/escalations/{credential}/answer`.
- **Running it:** systemd behind TLS (`deploy/`), as the live demo does; `/healthz` and Prometheus `/metrics`.

Still to build for production:

1. **A secret manager backend** for new key versions (Vault, AWS Secrets Manager); today they go to a folder.
2. **Deploy hooks** behind each service's `/reload`, plus its health signal reporting the key version in use.
3. **Access logs from the log pipeline** instead of `docker compose logs`.
4. **One watcher per sandbox.** Its state is a local file; several watchers would need a lock or a shared store.

Start with non-production credentials. Superuser keys stay escalate-only.

**Open questions**
- How should sessions be attributed behind connection poolers?
- Should "one rotation at a time" be per owner? Today an unrelated leak waits in the queue.
