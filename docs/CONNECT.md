# Connect your own systems

Halflife ships with a sandbox company so you can watch it work in five minutes. This page is how a team points it
at its own database, cache and services. It is all one file, `halflife.toml` (or `HALFLIFE_CONFIG=/path/to/file`).
Start with a non-production credential.

## What Halflife needs from you

| You provide | Why |
| --- | --- |
| **Two logins per credential**, taking turns | Rotation without downtime: enable the idle login, move every service to it, revoke the old one |
| **A rotator login** with just enough rights | Halflife changes passwords with it; it cannot read your data |
| **Two small endpoints on each service** | Halflife asks which key a service is using, and tells it to switch |
| **Where leaks show up** | Your scanner or CI posts findings to the API, or drops them in a watched folder |
| **Who owns what** | Owner messages and on-call pages go to the right team |

## 1. The database: two logins and a rotator

Postgres, the same grants the sandbox uses (`sandbox._bootstrap_postgres`):

```sql
CREATE ROLE orders_app NOLOGIN;                                    -- owns the tables; both logins inherit from it
CREATE ROLE orders_a LOGIN PASSWORD '<current password>' IN ROLE orders_app;   -- live today
CREATE ROLE orders_b NOLOGIN IN ROLE orders_app;                   -- idle until the first rotation
CREATE ROLE rotator LOGIN CREATEROLE PASSWORD '<rotator password>';
GRANT orders_a, orders_b TO rotator WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;  -- may change these two, never use them
GRANT pg_signal_backend TO rotator;                               -- end the sessions of a revoked login
GRANT pg_read_all_stats TO rotator;                               -- see who is connected and from which address
-- optional, for the access log ("what did the intruder run?"):
ALTER ROLE orders_a SET log_statement = 'all';
ALTER ROLE orders_b SET log_statement = 'all';
```

For the access log, the server also needs `log_connections=on` and `log_line_prefix='[%p] u=%u h=%h a=%a '`
(see `docker-compose.yml`). Valkey or Redis: two ACL users that take turns, and a rotator user limited to
`+acl|setuser +client|list +client|kill +ping` (`sandbox._bootstrap_valkey`).

## 2. halflife.toml

```toml
[engines.postgres]
host = "db.internal"
port = 5432
database = "shop"

[credentials.orders-db]
engine = "postgres"
identities = ["orders_a", "orders_b"]
tier = "app"                                  # "superuser" = never rotated, always escalated
owner = "payments-team"
consumers_on_record = ["storefront", "worker"] # your inventory; Halflife checks who really connects

[services.storefront]
url = "http://storefront.internal:8080"
uses = ["orders-db"]
addresses = ["10.0.4.17", "10.0.4.18"]        # where its database sessions come from: these count as ours
```

More you can say in the same file:

```toml
[tiers.app]
mode = "autonomous"        # or "supervised" (the revoke waits for on-call) or "plan" (files what it would do)
rotate_every_days = 30     # also rotated on this schedule, the same zero-downtime way; nothing needs to leak first

[engines.payments]         # a SaaS provider's API keys: issued, listed and revoked through its admin API
url = "https://payments.internal"

[credentials.payments-key]
engine = "payments"
identities = ["payments_a", "payments_b"]     # two key slots, so the old and the new key work at once
tier = "app"
owner = "billing-team"

[credentials.orders-db-decoy]                 # a decoy: a real login nothing legitimate uses, planted as bait
engine = "postgres"
identities = ["orders_replica_a", "orders_replica_b"]
tier = "decoy"                                # any login with it is an intruder: code disables it at once
owner = "security-team"
```

A decoy login needs no rights at all (create it like the pair above, without `IN ROLE`, and with
`log_statement = 'all'` so the alarm can say what the intruder tried). Halflife commits its value where an attacker
looks first; in the sandbox that is a forgotten `.env.backup` in the company repository. Run `halflife doctor` after
any change: it checks, read-only, that this file matches the systems it describes and says what to fix.

`addresses` matters for safety: a session on the old key from a listed address blocks the revoke (moving it first
avoids an outage); a session from any other address is an outsider, and the revoke cuts it off. Without addresses,
the sandbox reads them from Docker; with neither, revoke fails closed. Behind NAT or a connection pooler one address
no longer means one service: see the [threat model](THREAT-MODEL.md#known-limits).

## 3. Each service: two endpoints

```text
GET  /health  ->  {"service": "storefront", "ok": true, "versions": {"orders-db": 3}}
POST /reload  <-  {"credential": "orders-db", "version": 4}
```

`ok` means its connections work right now. On `/reload`, the service fetches version 4 from the secret store, opens
new connections with it, and only then closes the old ones. In a real fleet `/reload` is a thin wrapper around your
deploy tool, for example a rolling restart that reads the new secret. Halflife health-checks the service for a few
seconds after each move, and moves it back on its own if it breaks (`consumer.py` is a complete example).

## 4. Leaks in, messages out

- **In:** `POST /v1/findings` from your scanner or CI, signed with `HALFLIFE_WEBHOOK_SECRET` ([API](API.md)), or
  files dropped in `.sandbox/sources/<kind>/` and scanner reports in `.sandbox/inbox/`.
- **Rotate on request:** *Rotate now* on the Keys page, or `POST /v1/credentials/{credential}/rotate` with the operator
  token. It is refused while another rotation is open or waiting, or when it would leave no room under the hourly
  limit for a real leak.
- **Out:** set `HALFLIFE_NOTIFY_WEBHOOK` to a Slack incoming webhook (or a Discord webhook URL ending in `/slack`):
  owner messages, on-call questions and filed incidents go there too. The dashboard and `/v1/escalations` show what
  is waiting for a human; on-call answers with one click or one API call.

## 5. Run it

`uv run halflife watch` under systemd, behind a TLS proxy: `deploy/` has the unit files and the install script we
use for the [live demo](https://halflife.188-245-251-229.sslip.io). It binds 127.0.0.1 only.

## Not built yet (honest)

- **Secret manager backends.** New key versions are written to a folder (`.sandbox/secrets/`). In production that
  store should be Vault or AWS Secrets Manager; it is one small class (`secret_store.py`).
- **Cloud IAM keys** (AWS, GCP, Azure). Only Postgres roles, Valkey or Redis ACL users, and API keys of a provider
  with an admin API shaped like the sandbox's (issue, list recent callers, revoke, a request log).
- **A deploy-tool integration** behind `/reload`; you write the thin wrapper.
