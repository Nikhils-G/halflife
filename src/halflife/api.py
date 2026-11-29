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
import statistics
import tempfile
import time
from pathlib import Path

import httpx
from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import sandbox, webhooks
from .events import RUNS, verify
from .incidents import RUN_END, scorecard
from .incidents import report as incident_report_md
from .ingest import from_report
from .orders import next_due
from .ledger import entries as ledger_entries, summary as ledger_summary
from .safety.policy import ACTION_TOOLS, RULES, WRITE_TOOLS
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
    status: str = Field(description="`fixed` (old key revoked), `waiting` (a human was asked), `held` (a live key is "
                                    "not revoked yet) or `no_action` (nothing leaked).", examples=["fixed"])
    detected_at: float | None = Field(None, description="When the alert arrived (Unix seconds, UTC).", examples=[1764355789.2])
    filed_at: float | None = Field(None, description="When the incident was filed (Unix seconds, UTC).", examples=[1764355821.9])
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
    mode: str = Field("autonomous", description="How much Halflife may do alone for this tier: `plan` (files what it "
                      "would do, changes nothing), `supervised` (the revoke waits for on-call) or `autonomous`.",
                      examples=["autonomous"])
    created_at: float | None = Field(None, description="When the current key was made (Unix seconds).")
    rotate_every_days: float | None = Field(None, description="Its tier's schedule, if any.")
    next_rotation_at: float | None = Field(None, description="When the schedule rotates it next (Unix seconds).")


class Escalation(BaseModel):
    id: str = Field(examples=["Q-3"])
    asked_at: float = Field(description="When Halflife asked (Unix seconds, UTC).", examples=[1764355800.5])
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
    events_webhook: bool = Field(False, description="Signed event webhooks are set up (HALFLIFE_EVENTS_WEBHOOK and "
                                                    "HALFLIFE_EVENTS_SECRET). The URL itself is never shown.")


class EventTest(BaseModel):
    delivered: bool = Field(description="The receiver answered with a 2xx status.", examples=[True])
    status: int | None = Field(None, description="The receiver's HTTP status, when it answered.", examples=[200])
    detail: str = Field(description="What happened, in words.", examples=["accepted with HTTP 200"])


class Session(BaseModel):
    public: bool = Field(description="The public demo: visitors can leak a key, and cannot stop or answer.")
    can_stop: bool
    can_answer: bool
    can_leak: bool
    needs_token: bool = Field(description="Stop and Answer need the operator token (`Authorization: Bearer ...`).")
    demo_busy: bool = Field(description="The public demo is handling an incident: Leak a key will be refused.")
    demo_paused: str | None = Field(None, description="Why the public demo takes no new incident right now "
                                                      "(stopped, or the day's model budget is used up), in words.")
    can_rotate: bool = Field(False, description="Rotate now is offered: to the operator, and to visitors of the "
                                                "public demo with the same guards as Leak a key.")


class Overview(BaseModel):
    incidents: dict[str, int] = Field(examples=[{"total": 4, "breach": 1, "exposure": 2, "none": 1}])
    time_to_revoke_s: dict[str, int | None] = Field(examples=[{"count": 1, "median": 28, "fastest": 28, "slowest": 28}])
    keys_revoked: int = Field(examples=[1])
    policy_blocks: int = Field(description="Actions refused by a rule in code, this watcher run.", examples=[2])
    model_spend_inr: float = Field(description="Model spend in rupees, this watcher run.", examples=[2.33])
    waiting: int = Field(description="Questions for on-call that nobody answered yet.", examples=[1])
    killed: bool


class KeyInUse(BaseModel):
    credential: str = Field(examples=["orders-db"])
    version: int = Field(examples=[2])
    state: str = Field(description="`current`, `old` (still valid, not current) or `revoked`.", examples=["current"])
    in_inventory: bool = Field(description="The inventory lists this service as a user of the credential.")


class Service(BaseModel):
    service: str = Field(examples=["cron"])
    ok: bool
    keys: list[KeyInUse]
    errors: list[str] = []


class Rule(BaseModel):
    rule: str = Field(examples=["revoke.old_key_still_in_use"])
    description: str = Field(examples=["One of our services still uses the old key: revoking it would cause an outage"])
    blocked: int = Field(description="How often it refused or cleaned an action, this watcher run.", examples=[1])


class AgentTool(BaseModel):
    name: str = Field(examples=["revoke"])
    description: str
    parameters: list[str] = Field(description="Its arguments (every call also carries a short reason).")
    kind: str = Field(description="`read` (looks only), `act` (reports or asks: incidents, messages, questions) or "
                                  "`write` (changes a system: new keys, moved services, revokes, scrubs).")


class AgentInfo(BaseModel):
    model: str = Field(examples=["deepseekv4.1-flash-1017"])
    fallback_model: str | None = Field(None, examples=["sarvam-105b"])
    max_steps: int = Field(description="Model decisions allowed in one run before it stops itself.")
    budget_inr: float = Field(description="Model spend at which one run stops itself.")
    system_prompt: str = Field(description="The agent's instructions, verbatim. Nothing else is sent to it except "
                                           "the trigger and the results of its own tool calls.")
    tools: list[AgentTool]
    rules: list[dict] = Field(description="Every rule the code enforces on its calls, whatever the model decides.")
    modes: dict[str, str] = Field(description="How much it may do alone, per credential tier.")
    completion_check: str


class Audit(BaseModel):
    ok: bool = Field(description="Every record hashes the one before it and the head anchor matches.")
    records: int = Field(examples=[248])
    detail: str = Field(examples=["chain intact, head anchor matches"])
    run: str = Field(examples=["watch-20261129-013000"])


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




def _status(d: dict) -> str:
    if d.get("revoked_at"):
        return "fixed"
    if d.get("escalated"):
        return "waiting"
    return "held" if d.get("leaked_key") else "no_action"


def _incidents() -> list[dict]:
    return [json.loads(f.read_text()) for f in sorted((SANDBOX / "tracker").glob("INC-*.json"), reverse=True)]


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _questions() -> list[dict]:
    """Every question asked to on-call, oldest first, with whether a later answer covers it."""
    q, a = SANDBOX / "oncall" / "queue.jsonl", SANDBOX / "oncall" / "answers.jsonl"
    answers = _records(a)
    return [e | {"id": f"Q-{n}", "asked_at": e["ts"],
                 "answered": any(x["credential"] == e.get("credential") and x["ts"] >= e["ts"] for x in answers)}
            for n, e in enumerate(_records(q), 1)]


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
        # nothing configured: a local install, reachable on 127.0.0.1 only. Operator actions still need a header that
        # another web page cannot send (a cross-site form or image can't; a cross-site fetch is stopped by preflight)
        if not token_only or request.headers.get("x-halflife-client"):
            return
        raise HTTPException(401, "send the header X-Halflife-Client with this request (any value)")
    raise HTTPException(401, "missing or invalid credentials")


class LedgerEntry(BaseModel):
    n: int = Field(description="Position in the ledger (the record's sequence number).", examples=[12])
    kind: str = Field("incident", description="`incident` (a leak handled), or `rotation` (a key rotated on request or "
                                              "on schedule; nothing leaked).")
    key: str | None = Field(None, description="For a rotation: the key it revoked.")
    at: float | None = Field(description="When the incident was filed (Unix seconds).")
    trigger: str = Field(description="`visitor` (handled within 3 minutes of a Leak a key press on the public demo), "
                                     "`scheduled`, `operator`, or `before the ledger` (read back from older logs).")
    incident: str | None = Field(description="The incident id in its sandbox at the time (ids restart after a reset).")
    source: str | None
    severity: str | None
    credential: str | None
    seconds_to_revoke: float | None
    proved_dead: bool | None
    policy_blocks: int
    human_touches: int
    cost_inr: float
    trace: bool = Field(description="Its audit records are still kept (the newest 300 are).")


class LedgerSummary(BaseModel):
    since: float | None = Field(description="The earliest incident or the ledger's opening, whichever is first.")
    incidents: int
    keys_revoked_and_proven_dead: int
    median_seconds_to_revoke: float | None
    policy_blocks: int
    human_touches: int
    spend_inr: float
    last_at: float | None
    by_trigger: dict[str, int]
    rotations: int = Field(0, description="Keys rotated on request or on schedule (nothing leaked).")
    rotations_proven_dead: int = 0
    chain_ok: bool = Field(description="Every ledger record hashes the one before it.")
    chain_detail: str


class Ledger(BaseModel):
    summary: LedgerSummary
    incidents: list[LedgerEntry]


LEDGER_FIELDS = ("trigger", "incident", "source", "severity", "credential", "seconds_to_revoke", "proved_dead",
                 "policy_blocks", "human_touches", "cost_inr")
EXAMPLES = Path(__file__).resolve().parents[2] / "traces"  # the real runs committed with Halflife


class Example(BaseModel):
    name: str = Field(examples=["demo-full-story"])
    records: int = Field(description="Audit records in the file.", examples=[248])
    runs: int = Field(description="Agent runs in it (one per alert or resume).", examples=[4])
    mode: str | None = Field(None, description="`live`, `record` (live, and saved for replay) or `replay`.")
    cost_inr: float = Field(description="Model cost of its runs.")
    human_touches: int = Field(description="Answers from on-call during it.")
    stopped: bool = Field(description="Stop was pressed during it.")
    first_trigger: str | None = Field(None, description="What started its first run.")


def _ledger_row(r: dict) -> dict:
    d = r["data"]
    if r["type"] == "rotation.closed":
        return {"kind": "rotation", "at": d.get("at"), "trigger": d.get("trigger") or "operator", "incident": None,
                "source": d.get("order"), "severity": None, "credential": d.get("credential"), "key": d.get("key"),
                "seconds_to_revoke": d.get("seconds"), "proved_dead": d.get("proved_dead"), "policy_blocks": 0,
                "human_touches": d.get("human_touches") or 0, "cost_inr": d.get("cost_inr") or 0.0}
    return {"kind": "incident", "at": d.get("filed_at"), **{k: d.get(k) for k in LEDGER_FIELDS}}


class Ordered(BaseModel):
    ordered: str = Field(description="The order's id: it shows up in Activity like any other item.", examples=["order-3"])
    credential: str = Field(examples=["payments-key"])


def _incident_events(d: dict) -> list[dict]:
    """The audit records of the run that handled an incident: from its alert to the end of the run."""
    records, start = _records(RUNS / f"{d.get('run')}.jsonl"), d.get("seq_start") or 1
    while start > 1 and records[start - 2:start - 1] and records[start - 2]["type"] in ("trigger", "oncall.answer"):
        start -= 1  # the alert (or on-call's answer) that started the run sits just before it
    out = []
    for e in records[start - 1:]:
        out.append(e)
        if e["type"] in RUN_END:
            break
    return out


def routers(rt_holder: dict, public: bool, stop, busy=None, paused=None, rotate=None) -> list[APIRouter]:
    """The /v1 API and the ops endpoints. stop() pulls the kill switch; busy() says the public demo is occupied."""
    api, ops = APIRouter(prefix="/v1"), APIRouter()
    http = httpx.AsyncClient(timeout=3)

    @api.get("/session", response_model=Session, tags=["Operations"], summary="What this visitor may do")
    async def session() -> dict:
        """Which actions exist for whoever is looking: the dashboard shows only what will work."""
        return {"public": public, "can_stop": not public, "can_answer": not public, "can_leak": public,
                "needs_token": not public and bool(os.environ.get("HALFLIFE_API_TOKEN")),
                "demo_busy": bool(busy and busy()), "demo_paused": (paused() or None) if paused else None,
                "can_rotate": rotate is not None}

    @api.get("/overview", response_model=Overview, tags=["Incidents"], summary="The numbers at a glance")
    async def overview() -> dict:
        """Incident counts, time from alert to old key revoked, keys revoked, actions refused by policy, model
        spend and questions waiting: computed once here, so every screen and client shows the same figures."""
        rt, incs = rt_holder["rt"], _incidents()
        ttr = sorted(i["time_to_revoke_s"] for i in incs if i.get("time_to_revoke_s") is not None)
        events = _records(rt.log.path)
        waiting = {q["credential"] for q in _questions() if not q["answered"] and q.get("credential") and not q.get("update")}
        return {"incidents": {"total": len(incs)} | {s: sum(i.get("severity") == s for i in incs)
                                                     for s in ("breach", "exposure", "none")},
                "time_to_revoke_s": {"count": len(ttr), "median": statistics.median_low(ttr) if ttr else None,
                                     "fastest": ttr[0] if ttr else None, "slowest": ttr[-1] if ttr else None},
                "keys_revoked": sum(bool(rt.store.read(c, v).get("revoked")) for c in sandbox.CREDENTIALS
                                    for v in range(1, rt.store.current_version(c) + 1)),
                "policy_blocks": sum(e["type"] == "tool.blocked" for e in events),
                "model_spend_inr": round(sum(e["data"].get("cost_inr") or 0 for e in events if e["type"] == "run.finish"), 2),
                "waiting": len(waiting), "killed": rt.kill.killed}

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
    async def incidents(severity: str | None = None, limit: int = 50, before: str | None = None) -> list[dict]:
        """Incidents, newest first. `severity` filters (`breach`, `exposure`, `none`); `limit` (1 to 200) and `before`
        (an incident id) page through older ones."""
        keep = ("id", "title", "severity", "credential", "leaked_key", "source", "time_to_revoke_s", "proved_dead",
                "escalated", "detected_at", "filed_at")
        out = [{k: d.get(k) for k in keep} | {"outsiders": sorted(d.get("outsiders") or {}), "status": _status(d)}
               for d in _incidents() if (not severity or d.get("severity") == severity) and (not before or d["id"] < before)]
        return out[:max(1, min(limit, 200))]

    @api.get("/incidents/{incident_id}", tags=["Incidents"], summary="Get an incident",
             responses={404: {"description": "No such incident"}, 200: {"content": {"application/json": {"example": {
                 "id": "INC-001", "severity": "breach", "credential": "orders-db", "leaked_key": "orders-db@v1",
                 "time_to_revoke_s": 28, "proved_dead": True, "outsiders": {"external-1": {
                     "claims_to_be": "worker", "statements": {"SELECT orders": 18}, "cut_by_revoke": True}},
                 "timeline": [{"at": "00:29:49", "what": "alert: Scanner alert: source ci-4471 ..."},
                              {"at": "00:30:17", "what": "orders-db@v1 revoked; a login with it is now refused (dead)"}],
                 "report_markdown": "# INC-001: ...",
                 "scorecard": {"human_touches": 0, "actions": 12, "model_decisions": 12, "retries": 0, "fallbacks": 0,
                               "rollbacks": 0, "escalations": 0, "policy_blocks": 0, "seconds_to_revoke": 28,
                               "cost_inr": 0.7136},
                 "rechecks": [{"at": 1764356417.4, "still_dead": True, "services_ok": True, "minutes_after_revoke": 10}]}}}}})
    async def incident(incident_id: str) -> dict:
        """One incident: the facts computed from the audit log (timeline, outsiders and what they ran, proof of
        death), and the full report as markdown. `rechecks` lists the later proofs: some minutes after the revoke
        the old key was tried again (`still_dead`) and every service asked (`services_ok`)."""
        path = SANDBOX / "tracker" / f"{incident_id}.json"
        if not re.fullmatch(r"INC-\d{3,6}", incident_id) or not path.exists():
            raise HTTPException(404, "no such incident")
        d = json.loads(path.read_text())
        found = _incident_events(d)
        return d | {"status": _status(d), "report_markdown": path.with_suffix(".md").read_text(),
                    "scorecard": scorecard(found) if found else None}

    @api.get("/incidents/{incident_id}/trace", response_class=PlainTextResponse, tags=["Incidents"],
             summary="Get an incident's audit records", responses={404: {"description": "No such incident"}})
    async def incident_trace(incident_id: str) -> str:
        """The hash-chained audit records of the run that handled this incident, one JSON object per line: every
        tool call with the agent's reason, each policy verdict, each result (redacted before it was written)."""
        path = SANDBOX / "tracker" / f"{incident_id}.json"
        if not re.fullmatch(r"INC-\d{3,6}", incident_id) or not path.exists():
            raise HTTPException(404, "no such incident")
        return "\n".join(json.dumps(e, sort_keys=True) for e in _incident_events(json.loads(path.read_text()))) + "\n"

    @api.get("/incidents/{incident_id}/report.md", response_class=PlainTextResponse, tags=["Incidents"],
             summary="Download an incident report", responses={404: {"description": "No such incident"}})
    async def incident_report(incident_id: str) -> PlainTextResponse:
        """The incident as a Markdown document for security and compliance: summary, timeline, remediation proof, who
        used the key, the policy decisions, the scorecard and the hash of its last audit record."""
        path = SANDBOX / "tracker" / f"{incident_id}.json"
        if not re.fullmatch(r"INC-\d{3,6}", incident_id) or not path.exists():
            raise HTTPException(404, "no such incident")
        d = json.loads(path.read_text())
        return PlainTextResponse(incident_report_md(d, _incident_events(d)), media_type="text/markdown; charset=utf-8",
                                 headers={"Content-Disposition": f'attachment; filename="{incident_id}.md"'})

    @api.post("/credentials/{credential}/rotate", status_code=202, response_model=Ordered, tags=["Credentials"],
              summary="Rotate a key now", responses={404: {"description": "Not a credential Halflife rotates"},
                                                     409: {"description": "Not now: the reason says why"}})
    async def rotate_now(credential: str, request: Request) -> dict:
        """Rotate a credential although nothing leaked: a new key, every service moved and health-checked, the old
        key revoked and proven dead, no incident. It becomes an order the watcher hands to the agent.

        Refused while another rotation is open or queued, while one is already ordered, or when the last hour's
        rotations would leave no room under the hourly limit for a real leak. The operator token is needed, except
        on the public demo, where visitors may press it with the same guards as Leak a key."""
        if rotate is None:
            raise HTTPException(404, "rotation orders need the watcher (halflife watch)")
        if not public:
            _authorize(request, await request.body(), public, token_only=True)
        out = rotate(credential, "visitor" if public else "operator")
        if "refused" in out:
            raise HTTPException(out.get("status", 409), out["refused"])
        return out

    @api.get("/ledger", response_model=Ledger, tags=["Incidents"], summary="Every incident since launch")
    async def ledger(limit: int = 50, before: int | None = None) -> dict:
        """Every incident the watcher finished since it was first started, newest first, kept across sandbox resets
        in a hash-chained ledger, with totals. `before` pages back (a ledger position), `limit` 1 to 500."""
        root = SANDBOX / "ledger"
        records = ledger_entries(root)
        kept = [r for r in records if r["type"] in ("incident.closed", "rotation.closed")
                and (before is None or r["seq"] < before)]
        rows = [{"n": r["seq"], **_ledger_row(r), "trace": (root / "traces" / str(r["data"].get("trace"))).exists()}
                for r in reversed(kept)][:max(1, min(limit, 500))]
        return {"summary": ledger_summary(records, root), "incidents": rows}

    @api.get("/ledger/{n}/trace", response_class=PlainTextResponse, tags=["Incidents"],
             summary="A past incident's audit records", responses={404: {"description": "Not kept (only the newest 300 are)"}})
    async def ledger_trace(n: int) -> str:
        """The audit records of the run that handled ledger entry `n`, one JSON object per line."""
        found = sorted((SANDBOX / "ledger" / "traces").glob(f"{n:05d}-*.jsonl"))
        if not found:
            raise HTTPException(404, "not kept: only the newest 300 traces are")
        return found[0].read_text()

    # ---------------------------------------------------------------- system check, drift, badge
    class Check(BaseModel):
        id: str = Field(examples=["service:cron"])
        title: str = Field(examples=["Service cron answers"])
        ok: bool | None = Field(description="true: works. false: will not work until fixed. null: a note, or not "
                                            "checkable without changing an account.")
        detail: str
        fix: str = Field(description="What to do, when there is something to do.")

    class Doctor(BaseModel):
        checked_at: float = Field(description="When these checks ran (Unix seconds); results are reused for 15 s.")
        checks: list[Check]

    class Drift(BaseModel):
        credential: str = Field(examples=["orders-db"])
        service: str = Field(examples=["cron"])
        snippet: str = Field(description="The halflife.toml lines that put it on record.",
                             examples=['[credentials.orders-db]\nconsumers_on_record = ["storefront", "worker", "cron"]'])

    cached: dict[str, tuple[float, object]] = {}

    async def once_per(key: str, seconds: float, make):
        hit = cached.get(key)
        if hit and time.time() - hit[0] < seconds:
            return hit[1]
        value = await make()
        cached[key] = (time.time(), value)
        return value

    @api.get("/doctor", response_model=Doctor, tags=["Operations"], summary="System check")
    async def doctor_check() -> dict:
        """Read-only checks that halflife.toml matches the systems it describes: engines reachable, the rotator
        allowed to manage each login, every service answering and reporting the keys it uses, service addresses
        known, the evidence key present, chat alerts configured. Nothing is changed; results are reused for 15 s."""
        from . import doctor

        async def make():
            return {"checked_at": round(time.time(), 3), "checks": await doctor.run(http=http)}
        return await once_per("doctor", 15, make)

    @api.get("/drift", response_model=list[Drift], tags=["Credentials"], summary="Inventory drift")
    async def drift() -> list[dict]:
        """Services that use a credential but are not on record for it, each with the halflife.toml lines that fix
        the record. Asked live from each service; Halflife still moves them in a rotation."""
        from . import doctor

        return await once_per("drift", 15, lambda: doctor.drift(http=http))

    def badge_svg(left: str, right: str) -> str:
        from xml.sax.saxutils import escape

        q = {'"': "&quot;"}
        lw, rw = 7 * len(left) + 12, 7 * len(right) + 12  # about 7 px a character at 11 px
        label = escape(f"{left}: {right}", q)
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + rw}" height="20" role="img" aria-label="{label}">'
                f'<title>{label}</title><clipPath id="r"><rect width="{lw + rw}" height="20" rx="3" fill="#fff"/></clipPath>'
                f'<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#555"/>'
                f'<rect x="{lw}" width="{rw}" height="20" fill="#2e7d32"/></g>'
                f'<g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
                f'<text x="{lw / 2}" y="14">{escape(left)}</text><text x="{lw + rw / 2}" y="14">{escape(right)}</text></g></svg>')

    @ops.get("/badge.svg", response_class=PlainTextResponse, tags=["Operations"], summary="A live badge",
             responses={200: {"content": {"image/svg+xml": {}}}})
    async def badge() -> PlainTextResponse:
        """A small image for a README: keys revoked and proven dead since launch, and the median time to revoke,
        from the hash-chained ledger."""
        root = SANDBOX / "ledger"
        s = ledger_summary(ledger_entries(root), root)
        right = str(s["keys_revoked_and_proven_dead"]) + (
            f" · median {round(s['median_seconds_to_revoke'])} s" if s["median_seconds_to_revoke"] is not None else "")
        return PlainTextResponse(badge_svg("leaks killed", right), media_type="image/svg+xml",
                                 headers={"Cache-Control": "max-age=60"})

    # ---- the records behind the Agent and Audit log pages: committed example runs, and the live run's raw log
    @api.get("/examples", response_model=list[Example], tags=["Incidents"], summary="Example runs to watch")
    async def examples() -> list[dict]:
        """The real runs committed with Halflife (`traces/`), so anyone can watch and verify a run without waiting
        for one: how many records and runs each has, how it ran, and what started it."""
        out = []
        for path in sorted(EXAMPLES.glob("*.jsonl")):
            records = _records(path)
            start = next((e for e in records if e["type"] == "run.start"), {"data": {}})
            out.append({"name": path.stem, "records": len(records),
                        "runs": sum(e["type"] == "run.start" for e in records),
                        "mode": start["data"].get("mode"),
                        "cost_inr": round(sum(e["data"].get("cost_inr") or 0 for e in records if e["type"] == "run.finish"), 4),
                        "human_touches": sum(e["type"] == "oncall.answer" for e in records),
                        "stopped": any(e["type"] == "kill.engaged" for e in records),
                        "first_trigger": next((e["data"].get("message") for e in records if e["type"] == "trigger"), None)})
        return out

    @api.get("/examples/{name}", response_class=PlainTextResponse, tags=["Incidents"],
             summary="An example run's audit records", responses={404: {"description": "No such example"}})
    async def example(name: str) -> str:
        """One committed run's hash-chained audit records, one JSON object per line, exactly as they were written."""
        found = {p.stem: p for p in EXAMPLES.glob("*.jsonl")}  # only names in the folder: never a path from the request
        if name not in found:
            raise HTTPException(404, "no such example")
        return found[name].read_text()

    @api.get("/audit/records", response_class=PlainTextResponse, tags=["Operations"], summary="The live audit log")
    async def audit_records(tail: int = 5000) -> str:
        """The running watcher's audit records, one JSON object per line, exactly as written, so a browser can check
        the hash chain itself. `tail` keeps the newest records (1 to 20000); a cut log starts mid-chain."""
        path = rt_holder["rt"].log.path
        lines = path.read_text().splitlines() if path.exists() else []
        keep = lines[-max(1, min(tail, 20000)):]
        return "\n".join(keep) + ("\n" if keep else "")

    @api.get("/services", response_model=list[Service], tags=["Credentials"], summary="Who holds which key")
    async def services() -> list[dict]:
        """Each service's health and the key version it is using right now for every credential, asked live from
        the service, with whether the inventory knows about it."""
        rt, out = rt_holder["rt"], []
        current = {c: rt.store.current_version(c) for c in sandbox.CREDENTIALS}
        for name, url in sandbox.SERVICES.items():
            try:
                h = (await http.get(f"{url}/health")).json()
            except Exception as e:  # an unreachable service is data for the screen, not a failed request
                out.append({"service": name, "ok": False, "keys": [], "errors": [f"unreachable: {type(e).__name__}"]})
                continue
            keys = [{"credential": c, "version": v, "in_inventory": name in sandbox.INVENTORY.get(c, {}).get("consumers", []),
                     "state": "revoked" if rt.store.read(c, v).get("revoked") else "current" if v == current.get(c) else "old"}
                    for c, v in (h.get("versions") or {}).items() if c in current]
            out.append({"service": name, "ok": bool(h.get("ok")), "keys": keys, "errors": list((h.get("errors") or {}).values())})
        return out

    @api.get("/events", tags=["Operations"], summary="List audit events")
    async def events(before: int | None = None, after: int | None = None, limit: int = 400) -> list[dict]:
        """Audit events of the running watcher, oldest first: `before` or `after` a sequence number, at most `limit`
        (1 to 2000). Use it to load earlier history; `/stream` delivers new ones live."""
        records = [e for e in _records(rt_holder["rt"].log.path)
                   if (before is None or e["seq"] < before) and (after is None or e["seq"] > after)]
        limit = max(1, min(limit, 2000))
        return records[:limit] if after is not None and before is None else records[-limit:]

    @api.get("/audit", response_model=Audit, tags=["Operations"], summary="Verify the audit chain")
    async def audit() -> dict:
        """Recompute the hash chain of the running watcher's audit log and compare its head with the anchor kept
        outside the log: an edited, deleted or cut-off record makes this fail."""
        log = rt_holder["rt"].log
        ok, n, why = verify(log.path) if log.path.exists() else (True, 0, "no records yet")
        return {"ok": ok, "records": n, "detail": why, "run": getattr(log, "run_id", "")}

    @api.get("/agent", response_model=AgentInfo, tags=["Operations"], summary="How the agent is set up")
    async def agent_info() -> dict:
        """Everything that shapes the agent, with nothing hidden: its instructions verbatim, every tool it can call
        and whether that tool only reads, reports, or changes a system, the rules enforced in code on every call,
        and how much it may do alone per tier."""
        from . import agent
        from .config import TIER_MODES

        tools = []
        for t in agent.TOOLS:
            f = t["function"]
            tools.append({"name": f["name"], "description": f["description"],
                          "parameters": [p for p in f["parameters"]["properties"] if p != "reason"],
                          "kind": "write" if f["name"] in WRITE_TOOLS else "act" if f["name"] in ACTION_TOOLS else "read"})
        return {"model": agent.MODEL, "fallback_model": agent.FALLBACK_MODEL, "max_steps": agent.MAX_STEPS,
                "budget_inr": agent.BUDGET_INR, "system_prompt": agent.SYSTEM, "tools": tools,
                "rules": [{"rule": r, "description": d} for r, d in RULES.items()], "modes": TIER_MODES or {"app": "autonomous"},
                "completion_check": "When the model says it is done, code checks for a rotation left open, a leaked key "
                                    "still live, or a source still holding a key; it sends the model back twice at "
                                    "most, then pages a human."}

    @api.get("/policy", response_model=list[Rule], tags=["Operations"], summary="The rules enforced in code")
    async def policy() -> list[dict]:
        """Every rule that can refuse or redirect an action, in plain words, with how often it fired in this run."""
        fired: dict[str, int] = {}
        for e in _records(rt_holder["rt"].log.path):
            if e["type"] == "policy.decision" and e["data"].get("verdict") in ("block", "escalate", "sanitise"):
                fired[e["data"]["rule"]] = fired.get(e["data"]["rule"], 0) + 1
        return [{"rule": r, "description": d, "blocked": fired.get(r, 0)} for r, d in RULES.items()]

    @api.get("/credentials", response_model=list[Credential], tags=["Credentials"], summary="List credentials")
    async def credentials() -> list[dict]:
        """Every managed credential with its current key, every version and whether it is revoked, and whether a
        rotation is running or waiting for a human."""
        rt = rt_holder["rt"]
        out = []
        from .config import TIER_ROTATE_DAYS
        for cred in sandbox.CREDENTIALS:
            cur, info = rt.store.current_version(cred), sandbox.INVENTORY.get(cred, {})
            created, every = rt.store.read(cred, cur).get("created_at"), TIER_ROTATE_DAYS.get(info.get("tier"))
            out.append({"credential": cred, "owner": info.get("owner"), "tier": info.get("tier"),
                        "current_key": f"{cred}@v{cur}",
                        "versions": [{"key": f"{cred}@v{v}", "revoked": bool(rt.store.read(cred, v).get("revoked"))}
                                     for v in range(1, cur + 1)],
                        "rotating": cred in rt.engine.policy.active,
                        "waiting_for_human": cred in rt.engine.policy.escalated, "mode": info.get("mode", "autonomous"),
                        "created_at": created, "rotate_every_days": every, "next_rotation_at": next_due(created, every)})
        return out

    @api.get("/escalations", response_model=list[Escalation], tags=["On-call"], summary="List escalations")
    async def escalations() -> list[dict]:
        """The questions Halflife asked on-call, newest first, and whether each was answered."""
        return _questions()[::-1]

    @api.post("/escalations/{credential}/answer", response_model=Answered, tags=["On-call"],
              summary="Answer an escalation", openapi_extra={"security": BEARER},
              responses={**ERRORS, 404: {"description": "Not a managed credential"},
                         409: {"description": "No open question about this credential"}})
    async def answer(credential: str, body: Answer, request: Request) -> dict:
        """Answer the question Halflife asked about a credential. The watcher unfreezes it and the agent resumes the
        rotation: it moves the services still on the old key, then revokes it. Answering twice is refused, so a
        double submit cannot start two runs."""
        _authorize(request, b"", public, token_only=True)
        if credential not in sandbox.INVENTORY:
            raise HTTPException(404, "not a managed credential")
        if not any(q.get("credential") == credential and not q["answered"] for q in _questions()):
            raise HTTPException(409, "there is no open question about this credential; it may already be answered")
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
                "github_actions": os.environ.get("HALFLIFE_GITHUB_REPO") if os.environ.get("HALFLIFE_GITHUB_TOKEN") else None,
                "events_webhook": webhooks.configured()}

    @api.post("/integrations/events/test", response_model=EventTest, tags=["Operations"], summary="Send a test event",
              openapi_extra={"security": BEARER},
              responses={**ERRORS, 403: {"description": "Not on the public demo"},
                         409: {"description": "No event webhook is set up"}})
    async def test_event(request: Request) -> dict:
        """Post one signed `test` event to the event webhook now, once, and say what the receiver answered. Nothing
        else happens. Needs the operator token; the public demo refuses it."""
        if public:
            raise HTTPException(403, "the public demo sends no test events")
        _authorize(request, b"", public, token_only=True)
        if not webhooks.configured():
            raise HTTPException(409, "no event webhook is set up: set HALFLIFE_EVENTS_WEBHOOK and HALFLIFE_EVENTS_SECRET, "
                                     "then restart Halflife")
        ts = round(time.time(), 3)
        body = json.dumps({"id": f"test:{ts}", "type": "test", "ts": ts,
                           "data": {"message": "A test event from Halflife. Nothing happened."}}, sort_keys=True).encode()
        delivered, status, detail = await webhooks.deliver(http, body, "test", f"test:{ts}", tries=1)
        return {"delivered": delivered, "status": status, "detail": detail}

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


def install(app: FastAPI, rt_holder: dict, public: bool, stop, busy=None, paused=None, rotate=None) -> None:
    """Mount the API on the dashboard's app, publish its OpenAPI document and the reference page at /docs."""
    for r in routers(rt_holder, public, stop, busy, paused, rotate):
        app.include_router(r)

    @app.exception_handler(RequestValidationError)
    async def one_error_shape(request: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0]  # every error is {"detail": "<one sentence>"}, validation errors included
        where = ".".join(str(x) for x in first.get("loc", ()) if x != "body")
        return JSONResponse({"detail": f"{where}: {first.get('msg', 'invalid')}".strip(": ")}, status_code=422)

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
