# Halflife HTTP API (v1)

`halflife watch` serves this API next to the dashboard: http://127.0.0.1:8808 locally, and on the live demo at
https://halflife.188-245-251-229.sslip.io. The full reference, with examples, auth, errors and a request console, is at **`/docs`**
(OpenAPI: `/openapi.json`).

What it is for: your scanner or CI sends leak findings **in**; your dashboards, chat bots and on-call tools read
incidents and key status, answer an escalation, or pull the kill switch.

## Auth

| Endpoint | Needs |
| --- | --- |
| `POST /v1/findings` | `X-Halflife-Signature: sha256=<HMAC-SHA256 of the raw body>`, keyed with `HALFLIFE_WEBHOOK_SECRET` (how GitHub and GitGuardian sign webhooks), or `Authorization: Bearer <HALFLIFE_API_TOKEN>` |
| `POST /v1/escalations/{credential}/answer`, `POST /v1/stop` | `Authorization: Bearer <HALFLIFE_API_TOKEN>` |
| Reads (`GET`) | nothing: no secret value ever appears in them, only labels like `orders-db@v1` |

With neither variable set, a local install is open (it listens on 127.0.0.1 only), except that answering and
stopping need the header `X-Halflife-Client: <anything>`: a web page from another site cannot send it, so a browser
tab you happen to have open cannot press Stop. The public demo is never open. Answering a question that is already
answered returns `409`. Every error is `{"detail": "<one sentence>"}`.
A finding cannot rotate anything by itself: the scanner re-checks the text against the real key values, and only a
live managed key starts a rotation.

## Send a leak finding

Plain text, e.g. a CI log, signed with the webhook secret:

```bash
body='{"source":"ci-build-77","kind":"ci","text":"connecting to postgres://orders_a:<the leaked value>@db:5432/shop"}'
sig="sha256=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$HALFLIFE_WEBHOOK_SECRET" | awk '{print $NF}')"
curl -X POST http://127.0.0.1:8808/v1/findings \
  -H 'Content-Type: application/json' -H "X-Halflife-Signature: $sig" -d "$body"
# 202 {"accepted": ["ci-build-77"]}
```

`kind` is one of `ci`, `tickets`, `chat`, `email`, `documents`, `web`, `scanner`, `pull-requests`, `transcripts`
(default `ci`). The watcher picks the finding up within a few seconds and the agent responds.

A scanner report, as it comes out of the scanner:

```bash
gitleaks detect --report-format json --report-path report.json     # or: trufflehog git file://. --json > report.jsonl
curl -X POST http://127.0.0.1:8808/v1/findings -H "Authorization: Bearer $HALFLIFE_API_TOKEN" --data-binary @report.json
# 202 {"accepted": ["gitleaks-123456789-1", "gitleaks-123456789-2"]}
```

From a GitHub Actions job, after your scanner step:

```yaml
- name: Send findings to Halflife
  if: always()
  run: curl -fsS -X POST "$HALFLIFE_URL/v1/findings" -H "Authorization: Bearer $HALFLIFE_API_TOKEN" --data-binary @report.json
  env: { HALFLIFE_URL: "${{ vars.HALFLIFE_URL }}", HALFLIFE_API_TOKEN: "${{ secrets.HALFLIFE_API_TOKEN }}" }
```

## Read

```bash
curl http://127.0.0.1:8808/v1/incidents                 # newest first: id, severity, credential, time_to_revoke_s, outsiders
curl http://127.0.0.1:8808/v1/incidents/INC-001         # facts from the audit log, the timeline and the report (markdown)
curl http://127.0.0.1:8808/v1/credentials               # current key, valid and revoked versions, rotating, waiting_for_human
curl http://127.0.0.1:8808/v1/escalations               # questions asked to on-call, and whether each was answered
curl http://127.0.0.1:8808/v1/overview                  # the numbers at a glance, computed on the server
curl http://127.0.0.1:8808/v1/services                  # who holds which key right now, asked live from each service
curl http://127.0.0.1:8808/v1/policy                    # every rule enforced in code, and how often it fired
curl http://127.0.0.1:8808/v1/audit                     # recompute the audit hash chain: {"ok": true, "records": 248, ...}
curl http://127.0.0.1:8808/v1/incidents/INC-001/trace   # that incident's audit records, one JSON object per line
curl -OJ http://127.0.0.1:8808/v1/incidents/INC-001/report.md  # the incident as a Markdown report (also: halflife export INC-001)
curl http://127.0.0.1:8808/v1/ledger                    # every incident since launch, kept across sandbox resets, with totals
curl http://127.0.0.1:8808/v1/ledger/12/trace           # a past incident's audit records (the newest 300 are kept)
curl "http://127.0.0.1:8808/v1/events?after=120"        # audit events after a sequence number (or ?before=, ?limit=)
curl -N http://127.0.0.1:8808/stream                    # every audit event, live (server-sent events)
```

`/v1/incidents` takes `?severity=breach|exposure|none`, `?limit=` and `?before=<incident id>`; each row has a `status`
(`fixed`, `waiting`, `held`, `no_action`), `detected_at` and `filed_at` (Unix seconds, UTC). The stream sends
`id: <run>:<seq>` with every event and resumes from `Last-Event-ID` (or `?after=`), so a reconnect gets only what it
missed. `GET /v1/session` says which actions exist for the caller.

An incident, shortened:

```json
{"id": "INC-001", "severity": "breach", "credential": "orders-db", "leaked_key": "orders-db@v1",
 "time_to_revoke_s": 30, "proved_dead": true, "outsiders": {"external-1": {"claims_to_be": "worker",
 "statements": {"SELECT orders": 19}, "cut_by_revoke": true}}, "timeline": [{"at": "23:17:42", "what": "alert: ..."}],
 "report_markdown": "# INC-001: ...",
 "scorecard": {"human_touches": 0, "actions": 12, "model_decisions": 12, "retries": 0, "fallbacks": 0, "rollbacks": 0,
               "escalations": 0, "policy_blocks": 0, "seconds_to_revoke": 28, "cost_inr": 0.7136}}
```

`scorecard` is counted in code from the incident's audit records, never reported by the model: actions taken,
model decisions, human touches, retries (model calls and second rolls), model fallbacks, automatic rollbacks,
escalations, policy blocks, seconds to revoke and model cost.

## Act

```bash
# on-call answers the question Halflife asked; a running watcher resumes the rotation within seconds
curl -X POST http://127.0.0.1:8808/v1/escalations/orders-cache/answer \
  -H "Authorization: Bearer $HALFLIFE_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"note": "fixed the worker allowlist, go ahead"}'

# the kill switch: pending calls are cancelled, every later action is denied, a model-free cleanup runs
curl -X POST http://127.0.0.1:8808/v1/stop -H "Authorization: Bearer $HALFLIFE_API_TOKEN"
```

## Operations

```bash
curl http://127.0.0.1:8808/healthz     # {"ok": true, "killed": false}
curl http://127.0.0.1:8808/metrics     # Prometheus text
```

```text
halflife_incidents_total{severity="breach"} 1
halflife_time_to_revoke_seconds_count 4
halflife_time_to_revoke_seconds_sum 131
halflife_policy_blocks_total{rule="revoke.old_key_still_in_use"} 1
halflife_model_cost_inr_total 2.4800
halflife_rotations_open 0
halflife_kill_switch_engaged 0
```

## Errors

`401` missing or wrong signature or token · `404` unknown incident or credential · `413` body over 1 MB ·
`422` not a finding, a bad `source` id (letters, digits, `.`, `_`, `-`; no paths) or an unknown `kind`.
