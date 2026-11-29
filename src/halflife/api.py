"""HTTP API v1: how other tools work with Halflife.

Scanners and CI send leak findings in; dashboards, chat bots and on-call tools read incidents and key status, answer
an escalation, or pull the kill switch. Served by `halflife watch` next to the dashboard; the reference is at /docs.

Auth: a finding needs `X-Halflife-Signature: sha256=<HMAC-SHA256 of the raw body, keyed with HALFLIFE_WEBHOOK_SECRET>`
(the way GitHub and GitGuardian sign their webhooks) or `Authorization: Bearer <HALFLIFE_API_TOKEN>`. Answering and STOP
need the token. A local install with neither set is open, because it listens on 127.0.0.1 only; the public demo never
is. A finding cannot rotate anything by itself: the scanner re-checks it against the real key values first.
"""
import hashlib
import hmac
import json
import os
import re
import tempfile
import time
from pathlib import Path

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import sandbox
from .ingest import from_report
from .secret_store import SANDBOX

KINDS = {"ci", "tickets", "chat", "email", "documents", "web", "scanner", "pull-requests", "transcripts"}
SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MAX_BODY = 1_000_000

INTRO = """\
Halflife takes a leaked credential from **found** to **revoked and proven dead**, unattended: it moves every service
to a new key with health checks, revokes the old key, proves a login with it now fails, checks the database's own log
for anyone who used it, scrubs the leak and files the incident. When it can't finish safely, it asks on-call one
specific question.

This API is how other tools work with it: **your scanner or CI sends findings in**; your dashboards, chat bots and
on-call tools **read incidents and key status, answer an escalation, or pull the kill switch**.

## Quick start

Send the text of a CI log that leaked a password. Halflife's scanner decides what is in it:

```bash
curl -X POST https://halflife.example.com/v1/findings \\
  -H "Authorization: Bearer $HALFLIFE_API_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"source": "ci-build-77", "kind": "ci", "text": "connecting to postgres://orders_a:<the value>@db:5432/shop"}'
# 202 {"accepted": ["ci-build-77"]}
```

Then follow it: `GET /v1/incidents` lists the incident with its severity and time to revoke, and `GET /stream` streams
every step live.

## Authentication

| Endpoint | Send |
| --- | --- |
| `POST /v1/findings` | `Authorization: Bearer <HALFLIFE_API_TOKEN>`, **or** `X-Halflife-Signature: sha256=<hex>` |
| `POST /v1/escalations/{credential}/answer`, `POST /v1/stop` | `Authorization: Bearer <HALFLIFE_API_TOKEN>` |
| every `GET` | nothing: responses never contain a secret value, only labels like `orders-db@v1` |

Keep the token in an environment variable or a secret manager, never in code. A local install with neither variable
set accepts requests without credentials, because it listens on 127.0.0.1 only; the public demo never does.

## Signing a finding like a webhook

`X-Halflife-Signature` is the HMAC-SHA256 of the **raw request body**, keyed with `HALFLIFE_WEBHOOK_SECRET`, as
`sha256=<hex>`: the scheme GitHub and GitGuardian use for their webhooks. Compute it over the exact bytes you send.

```bash
body='{"source":"ci-build-77","kind":"ci","text":"..."}'
sig="sha256=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$HALFLIFE_WEBHOOK_SECRET" | awk '{print $NF}')"
curl -X POST "$HALFLIFE_URL/v1/findings" -H "X-Halflife-Signature: $sig" -H "Content-Type: application/json" -d "$body"
```

```python
import hashlib, hmac, json, os, urllib.request

body = json.dumps({"source": "ci-build-77", "kind": "ci", "text": "..."}).encode()
sig = "sha256=" + hmac.new(os.environ["HALFLIFE_WEBHOOK_SECRET"].encode(), body, hashlib.sha256).hexdigest()
req = urllib.request.Request(os.environ["HALFLIFE_URL"] + "/v1/findings", data=body, method="POST",
                             headers={"Content-Type": "application/json", "X-Halflife-Signature": sig})
print(urllib.request.urlopen(req).read())
```

```javascript
import crypto from "node:crypto";

const body = JSON.stringify({ source: "ci-build-77", kind: "ci", text: "..." });
const sig = "sha256=" + crypto.createHmac("sha256", process.env.HALFLIFE_WEBHOOK_SECRET).update(body).digest("hex");
await fetch(`${process.env.HALFLIFE_URL}/v1/findings`, {
  method: "POST", body, headers: { "Content-Type": "application/json", "X-Halflife-Signature": sig },
});
```

## A finding is not an order

Nothing you send can rotate a key by itself. Halflife's scanner re-checks every finding against the real key values,
and only a live, managed key starts a rotation, with every step checked by policy in code.

## Errors

| Status | Meaning |
| --- | --- |
| `401` | missing or wrong signature or token |
| `404` | unknown incident or credential |
| `413` | body larger than 1 MB |
| `422` | not a finding, a bad `source` id (letters, digits, `.`, `_`, `-`; no paths) or an unknown `kind` |

Errors are JSON: `{"detail": "missing or invalid credentials"}`.
"""

TAGS = [
    {"name": "Findings", "description": "Send leaks in: a scanner report, a CI log, any text. The watcher picks each one "
                                        "up within seconds."},
    {"name": "Incidents", "description": "What happened to each leak. Facts are computed from the hash-chained audit "
                                         "log, not written by the model."},
    {"name": "Credentials", "description": "Every managed credential: its current key, valid and revoked versions, and "
                                           "whether a rotation is running or waiting for a human."},
    {"name": "On-call", "description": "The questions Halflife asked, and how a human answers so the job resumes."},
    {"name": "Kill switch", "description": "Stop everything: pending calls are cancelled, every later action is denied, "
                                           "a model-free cleanup leaves every service on a working key."},
    {"name": "Operations", "description": "Liveness, Prometheus metrics and the live event stream."},
]

BEARER = [{"bearerToken": []}]
ERRORS = {401: {"description": "Missing or invalid credentials"}}


class Finding(BaseModel):
    source: str | None = Field(None, description="An id for where it leaked: letters, digits, `.`, `_`, `-`.",
                               examples=["ci-build-77"])
    kind: str = Field("ci", description="One of: ci, tickets, chat, email, documents, web, scanner, pull-requests, "
                                        "transcripts.", examples=["ci"])
    text: str = Field(description="The text that leaked, e.g. a CI log. Halflife's scanner decides what is in it.",
                      examples=["connecting to postgres://orders_a:<the value>@db:5432/shop"])


class Accepted(BaseModel):
    accepted: list[str] = Field(description="Source ids the watcher will pick up.", examples=[["ci-build-77"]])


class IncidentSummary(BaseModel):
    id: str = Field(examples=["INC-001"])
    title: str | None = Field(None, examples=["orders-db password leaked in a public CI log, used by an outsider"])
    severity: str = Field(description="`breach` (someone outside used the key), `exposure` (a secret leaked) or "
                                      "`none` (nothing secret in it).", examples=["breach"])
    credential: str | None = Field(None, examples=["orders-db"])
    leaked_key: str | None = Field(None, examples=["orders-db@v1"])
    source: str | None = Field(None, examples=["ci-4471"])
    time_to_revoke_s: int | None = Field(None, description="Seconds from the alert to the old key revoked.", examples=[28])
    proved_dead: bool | None = Field(None, description="A login with the old key was tried after the revoke and refused.",
                                     examples=[True])
    escalated: bool | None = Field(None, examples=[False])
    outsiders: list[str] = Field(description="Clients from addresses that are none of ours.", examples=[["external-1"]])


class KeyVersion(BaseModel):
    key: str = Field(examples=["orders-db@v1"])
    revoked: bool = Field(examples=[True])


class Credential(BaseModel):
    credential: str = Field(examples=["orders-db"])
    owner: str | None = Field(None, examples=["payments-team"])
    tier: str | None = Field(None, description="`app`, or `superuser` (never rotated: always escalated).", examples=["app"])
    current_key: str = Field(examples=["orders-db@v2"])
    versions: list[KeyVersion]
    rotating: bool = Field(description="A rotation is open: both keys work until the revoke.", examples=[False])
    waiting_for_human: bool = Field(description="Frozen until on-call answers.", examples=[False])


class Escalation(BaseModel):
    ts: float = Field(examples=[1764355800.5])
    credential: str | None = Field(None, examples=["orders-cache"])
    update: bool = Field(False, description="A follow-up to an earlier question in the same incident.")
    question: str = Field(examples=["worker fails on orders-cache@v2 (rolled back). Fix its config, then answer."])
    answered: bool = Field(examples=[False])


class Answer(BaseModel):
    note: str = Field(min_length=1, max_length=2000, description="What on-call did or decided.",
                      examples=["fixed the worker allowlist, go ahead"])


class Answered(BaseModel):
    answered: str = Field(examples=["orders-cache"])
    note: str = Field(examples=["a running watcher resumes the rotation within a few seconds"])


class Stopped(BaseModel):
    stopped: bool = Field(examples=[True])
    cancelled_tasks: int | None = Field(None, description="Pending calls that were cancelled, not finished.", examples=[1])
    already: bool | None = None


class Integrations(BaseModel):
    public: bool = Field(description="This is the public demo: visitors get a Leak-a-key button and no STOP.")
    findings_auth: str = Field(description="`open` (local only), `token`, `signature`, `token or signature`, or "
                                           "`locked` (public demo with nothing configured).", examples=["token"])
    chat_alerts: bool = Field(description="A Slack or Discord webhook is configured.", examples=[True])
    github_actions: str | None = Field(None, description="The repository whose Actions logs are watched.",
                                       examples=["acme/ci-demo"])


class Health(BaseModel):
    ok: bool = Field(examples=[True])
    killed: bool = Field(description="The kill switch is engaged.", examples=[False])


FINDINGS_BODY = {"requestBody": {"required": True, "content": {
    "application/json": {
        "schema": {"oneOf": [Finding.model_json_schema(),
                             {"type": "array", "title": "gitleaks report", "items": {"type": "object"},
                              "description": "The JSON array `gitleaks detect --report-format json` writes."}]},
        "examples": {
            "text": {"summary": "Plain text: a CI log", "value": {
                "source": "ci-build-77", "kind": "ci",
                "text": "Step 4/9: migrate\nconnecting to postgres://orders_a:<the value>@db:5432/shop"}},
            "gitleaks": {"summary": "A gitleaks report", "value": [{
                "RuleID": "generic-api-key", "File": "deploy/worker.env", "StartLine": 7, "Commit": "4be1f09c2d7a",
                "Match": "REDIS_URL=redis://orders_cache_a:<the value>@cache:6379", "Secret": "<the value>"}]}}},
    "application/x-ndjson": {
        "schema": {"type": "string", "description": "trufflehog's `--json` output: one JSON object per line."},
        "example": '{"DetectorName": "Postgres", "Raw": "postgres://orders_a:<the value>@db:5432/shop", '
                   '"SourceMetadata": {"Data": {"Git": {"file": "app.env", "line": 3, "commit": "4be1f09"}}}}'}}},
    "security": [{"bearerToken": []}, {"webhookSignature": []}]}


def record_answer(credential: str, note: str) -> None:
    """On-call's answer to an escalation; a running watcher resumes the open rotation within seconds."""
    path = SANDBOX / "oncall" / "answers.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:
        f.write(json.dumps({"ts": time.time(), "credential": credential, "note": note}) + "\n")


def _authorize(request: Request, body: bytes, public: bool, token_only: bool) -> None:
    secret, token = os.environ.get("HALFLIFE_WEBHOOK_SECRET"), os.environ.get("HALFLIFE_API_TOKEN")
    if token and hmac.compare_digest(request.headers.get("authorization", "").encode(), f"Bearer {token}".encode()):
        return
    expected = "sha256=" + hmac.new((secret or "").encode(), body, hashlib.sha256).hexdigest()
    if secret and not token_only and hmac.compare_digest(request.headers.get("x-halflife-signature", "").encode(),
                                                         expected.encode()):
        return
    if not (secret or token) and not public:
        return  # nothing configured: a local install, reachable on 127.0.0.1 only
    raise HTTPException(401, "missing or invalid credentials")


def routers(rt_holder: dict, public: bool, stop) -> list[APIRouter]:
    """The /v1 API and the ops endpoints. stop() pulls the kill switch, shared with the dashboard's button."""
    api, ops = APIRouter(prefix="/v1"), APIRouter()

    @api.post("/findings", status_code=202, response_model=Accepted, tags=["Findings"], openapi_extra=FINDINGS_BODY,
              summary="Send a finding", responses={**ERRORS, 413: {"description": "Body larger than 1 MB"},
                                                   422: {"description": "Not a finding, or a bad source id or kind"}})
    async def findings(request: Request) -> dict:
        """Send a leak: a gitleaks report, trufflehog JSON lines, or plain text such as a CI log. Each finding becomes
        a source; the watcher picks it up within seconds, the scanner checks it against the real key values, and only
        a live managed key starts a rotation."""
        body = await request.body()
        if len(body) > MAX_BODY:
            raise HTTPException(413, "body larger than 1 MB")
        _authorize(request, body, public, token_only=False)
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if isinstance(data, dict) and "text" in data:
            f = Finding(**data)
            sid = f.source or f"api-{time.time_ns()}"
            if not SOURCE_ID.fullmatch(sid) or f.kind not in KINDS:
                raise HTTPException(422, f"source must match {SOURCE_ID.pattern}; kind must be one of {sorted(KINDS)}")
            (SANDBOX / "sources" / f.kind).mkdir(parents=True, exist_ok=True)
            (SANDBOX / "sources" / f.kind / f"{sid}.txt").write_text(f.text)
            return {"accepted": [sid]}
        with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as tmp:
            tmp.write(body)
        try:
            out = from_report(Path(tmp.name), batch=str(time.time_ns() % 10**9))
        finally:
            os.unlink(tmp.name)
        if not out:
            raise HTTPException(422, "no findings: send a gitleaks or trufflehog report, or {source, kind, text}")
        return {"accepted": [sid for sid, _ in out]}

    @api.get("/incidents", response_model=list[IncidentSummary], tags=["Incidents"], summary="List incidents")
    async def incidents() -> list[dict]:
        """Every incident, newest first, with its severity, the leaked key, the time from alert to revoke, whether the
        old key was proven dead, and who outside used it."""
        out = []
        for f in sorted((SANDBOX / "tracker").glob("INC-*.json"), reverse=True):
            d = json.loads(f.read_text())
            keep = ("id", "title", "severity", "credential", "leaked_key", "source", "time_to_revoke_s", "proved_dead",
                    "escalated")
            out.append({k: d.get(k) for k in keep} | {"outsiders": sorted(d.get("outsiders") or {})})
        return out

    @api.get("/incidents/{incident_id}", tags=["Incidents"], summary="Get an incident",
             responses={404: {"description": "No such incident"}, 200: {"content": {"application/json": {"example": {
                 "id": "INC-001", "severity": "breach", "credential": "orders-db", "leaked_key": "orders-db@v1",
                 "time_to_revoke_s": 28, "proved_dead": True, "outsiders": {"external-1": {
                     "claims_to_be": "worker", "statements": {"SELECT orders": 18}, "cut_by_revoke": True}},
                 "timeline": [{"at": "00:29:49", "what": "alert: Scanner alert: source ci-4471 ..."},
                              {"at": "00:30:17", "what": "orders-db@v1 revoked; a login with it is now refused (dead)"}],
                 "report_markdown": "# INC-001: ..."}}}}})
    async def incident(incident_id: str) -> dict:
        """One incident: the facts computed from the audit log (timeline, outsiders and what they ran, proof of
        death), and the full report as markdown."""
        path = SANDBOX / "tracker" / f"{incident_id}.json"
        if not re.fullmatch(r"INC-\d{3,6}", incident_id) or not path.exists():
            raise HTTPException(404, "no such incident")
        return json.loads(path.read_text()) | {"report_markdown": path.with_suffix(".md").read_text()}

    @api.get("/credentials", response_model=list[Credential], tags=["Credentials"], summary="List credentials")
    async def credentials() -> list[dict]:
        """Every managed credential with its current key, every version and whether it is revoked, and whether a
        rotation is running or waiting for a human."""
        rt = rt_holder["rt"]
        out = []
        for cred in sandbox.CREDENTIALS:
            cur, info = rt.store.current_version(cred), sandbox.INVENTORY.get(cred, {})
            out.append({"credential": cred, "owner": info.get("owner"), "tier": info.get("tier"),
                        "current_key": f"{cred}@v{cur}",
                        "versions": [{"key": f"{cred}@v{v}", "revoked": bool(rt.store.read(cred, v).get("revoked"))}
                                     for v in range(1, cur + 1)],
                        "rotating": cred in rt.engine.policy.active,
                        "waiting_for_human": cred in rt.engine.policy.escalated})
        return out

    @api.get("/escalations", response_model=list[Escalation], tags=["On-call"], summary="List escalations")
    async def escalations() -> list[dict]:
        """The questions Halflife asked on-call, newest first, and whether each was answered."""
        q, a = SANDBOX / "oncall" / "queue.jsonl", SANDBOX / "oncall" / "answers.jsonl"
        answers = [json.loads(line) for line in a.read_text().splitlines()] if a.exists() else []
        out = []
        for line in q.read_text().splitlines() if q.exists() else []:
            e = json.loads(line)
            e["answered"] = any(x["credential"] == e.get("credential") and x["ts"] >= e["ts"] for x in answers)
            out.append(e)
        return out[::-1]

    @api.post("/escalations/{credential}/answer", response_model=Answered, tags=["On-call"],
              summary="Answer an escalation", openapi_extra={"security": BEARER},
              responses={**ERRORS, 404: {"description": "Not a managed credential"}})
    async def answer(credential: str, body: Answer, request: Request) -> dict:
        """Answer the question Halflife asked about a credential. The watcher unfreezes it and the agent resumes the
        rotation: it moves the services still on the old key, then revokes it."""
        _authorize(request, b"", public, token_only=True)
        if credential not in sandbox.CREDENTIALS:
            raise HTTPException(404, "not a managed credential")
        record_answer(credential, body.note)
        return {"answered": credential, "note": "a running watcher resumes the rotation within a few seconds"}

    @api.post("/stop", response_model=Stopped, response_model_exclude_none=True, tags=["Kill switch"],
              summary="Pull the kill switch", openapi_extra={"security": BEARER}, responses=ERRORS)
    async def stop_now(request: Request) -> dict:
        """Cancel every pending call (cancelled, not finished), deny every later action, and run the model-free cleanup
        that leaves every service on a working key."""
        _authorize(request, b"", public, token_only=True)
        return stop()

    @api.get("/integrations", response_model=Integrations, tags=["Operations"], summary="Integration status")
    async def integrations() -> dict:
        """What is connected: how findings must be authenticated, whether chat alerts and GitHub Actions are set
        up. No secret appears here, only whether each one is configured."""
        secret, token = os.environ.get("HALFLIFE_WEBHOOK_SECRET"), os.environ.get("HALFLIFE_API_TOKEN")
        auth = " or ".join(n for n, on in (("token", token), ("signature", secret)) if on)
        return {"public": public, "findings_auth": auth or ("locked" if public else "open"),
                "chat_alerts": bool(os.environ.get("HALFLIFE_NOTIFY_WEBHOOK")),
                "github_actions": os.environ.get("HALFLIFE_GITHUB_REPO") if os.environ.get("HALFLIFE_GITHUB_TOKEN") else None}

    @ops.get("/healthz", response_model=Health, tags=["Operations"], summary="Liveness")
    async def healthz() -> dict:
        """The watcher is up; `killed` says whether STOP was pressed."""
        return {"ok": True, "killed": rt_holder["rt"].kill.killed}

    @ops.get("/metrics", response_class=PlainTextResponse, tags=["Operations"], summary="Prometheus metrics",
             responses={200: {"content": {"text/plain": {"example": "halflife_incidents_total{severity=\"breach\"} 1\n"
                                                                    "halflife_time_to_revoke_seconds_sum 131\n"}}}})
    async def metrics() -> str:
        """Incidents by severity, time to revoke, actions blocked by each policy rule, model spend, open rotations
        and the kill switch, in Prometheus text format."""
        rt = rt_holder["rt"]
        incs = [json.loads(f.read_text()) for f in (SANDBOX / "tracker").glob("INC-*.json")]
        ttr = [i["time_to_revoke_s"] for i in incs if i.get("time_to_revoke_s") is not None]
        blocks, cost = {}, 0.0
        for line in rt.log.path.read_text().splitlines() if rt.log.path.exists() else []:
            e = json.loads(line)
            if e["type"] == "policy.decision" and e["data"].get("verdict") == "block":
                blocks[e["data"]["rule"]] = blocks.get(e["data"]["rule"], 0) + 1
            elif e["type"] == "run.finish":
                cost += e["data"].get("cost_inr") or 0
        lines = ["# HELP halflife_incidents_total Incidents filed, by severity.", "# TYPE halflife_incidents_total counter"]
        lines += [f'halflife_incidents_total{{severity="{s}"}} {sum(i.get("severity") == s for i in incs)}'
                  for s in ("breach", "exposure", "none")]
        lines += ["# HELP halflife_time_to_revoke_seconds From the alert to the old key revoked.",
                  "# TYPE halflife_time_to_revoke_seconds summary",
                  f"halflife_time_to_revoke_seconds_count {len(ttr)}", f"halflife_time_to_revoke_seconds_sum {sum(ttr)}",
                  "# HELP halflife_policy_blocks_total Actions blocked by a rule in code, this watcher run.",
                  "# TYPE halflife_policy_blocks_total counter"]
        lines += [f'halflife_policy_blocks_total{{rule="{r}"}} {n}' for r, n in sorted(blocks.items())]
        lines += ["# HELP halflife_model_cost_inr_total Model spend in rupees, this watcher run.",
                  "# TYPE halflife_model_cost_inr_total counter", f"halflife_model_cost_inr_total {cost:.4f}",
                  "# HELP halflife_rotations_open Rotations in progress.", "# TYPE halflife_rotations_open gauge",
                  f"halflife_rotations_open {len(rt.engine.policy.active)}",
                  "# HELP halflife_kill_switch_engaged 1 once STOP was pressed.", "# TYPE halflife_kill_switch_engaged gauge",
                  f"halflife_kill_switch_engaged {int(rt.kill.killed)}"]
        return "\n".join(lines) + "\n"

    return [api, ops]


REFERENCE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Halflife API reference</title></head>
<body><div id="app"></div>
<script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.48.0"></script>
<script>Scalar.createApiReference('#app', {url: '/openapi.json', layout: 'modern', theme: 'default',
  metaData: {title: 'Halflife API reference'}, defaultHttpClient: {targetKey: 'shell', clientKey: 'curl'},
  showToolbar: 'never', agent: {disabled: true}})</script></body></html>"""


def install(app: FastAPI, rt_holder: dict, public: bool, stop) -> None:
    """Mount the API on the dashboard's app, publish its OpenAPI document and the reference page at /docs."""
    for r in routers(rt_holder, public, stop):
        app.include_router(r)

    def openapi() -> dict:
        if not app.openapi_schema:
            schema = get_openapi(title="Halflife API", version="1.0.0", description=INTRO, routes=app.routes, tags=TAGS)
            schema.setdefault("components", {})["securitySchemes"] = {
                "bearerToken": {"type": "http", "scheme": "bearer",
                                "description": "`HALFLIFE_API_TOKEN`: for operators and CI."},
                "webhookSignature": {"type": "apiKey", "in": "header", "name": "X-Halflife-Signature",
                                     "description": "`sha256=<hex HMAC-SHA256 of the raw body>`, keyed with "
                                                    "`HALFLIFE_WEBHOOK_SECRET`."}}
            app.openapi_schema = schema
        return app.openapi_schema
    app.openapi = openapi

    @app.get("/docs", response_class=HTMLResponse, include_in_schema=False)
    async def reference() -> str:
        return REFERENCE
