"""HTTP API v1: how other tools work with Halflife.

Scanners and CI send leak findings in; dashboards, chat bots and on-call tools read incidents and key status, answer
an escalation, or pull the kill switch. Served by `halflife watch` next to the monitor; interactive docs at /docs.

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

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from . import sandbox
from .ingest import from_report
from .secret_store import SANDBOX

KINDS = {"ci", "tickets", "chat", "email", "documents", "web", "scanner", "pull-requests", "transcripts"}
SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MAX_BODY = 1_000_000


class Finding(BaseModel):
    source: str | None = Field(None, description="an id for where it leaked, e.g. ci-build-77 (letters, digits, . _ -)")
    kind: str = Field("ci", description="ci, tickets, chat, email, documents, web, scanner, pull-requests or transcripts")
    text: str = Field(description="the text that leaked, e.g. the CI log; Halflife's scanner decides what is in it")


class Answer(BaseModel):
    note: str = Field(min_length=1, max_length=2000, description="what on-call did or decided")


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
    api, ops = APIRouter(prefix="/v1", tags=["API v1"]), APIRouter(tags=["Operations"])

    @api.post("/findings", status_code=202, summary="Send a leak finding: a gitleaks or trufflehog report, or plain text")
    async def findings(request: Request) -> dict:
        """Body: a gitleaks JSON report, trufflehog JSON lines, or `{"source": "ci-build-77", "kind": "ci", "text": "..."}`.
        Each finding becomes a source; the watcher picks it up within seconds and the agent responds."""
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

    @api.get("/incidents", summary="Incidents filed, newest first")
    async def incidents() -> list[dict]:
        out = []
        for f in sorted((SANDBOX / "tracker").glob("INC-*.json"), reverse=True):
            d = json.loads(f.read_text())
            keep = ("id", "title", "severity", "credential", "leaked_key", "source", "time_to_revoke_s", "proved_dead",
                    "escalated")
            out.append({k: d.get(k) for k in keep} | {"outsiders": sorted(d.get("outsiders") or {})})
        return out

    @api.get("/incidents/{incident_id}", summary="One incident: facts computed from the audit log, timeline, report")
    async def incident(incident_id: str) -> dict:
        path = SANDBOX / "tracker" / f"{incident_id}.json"
        if not re.fullmatch(r"INC-\d{3,6}", incident_id) or not path.exists():
            raise HTTPException(404, "no such incident")
        return json.loads(path.read_text()) | {"report_markdown": path.with_suffix(".md").read_text()}

    @api.get("/credentials", summary="Every managed credential: current key, valid and revoked versions, rotation state")
    async def credentials() -> list[dict]:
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

    @api.get("/escalations", summary="Questions Halflife asked on-call, newest first, and whether each was answered")
    async def escalations() -> list[dict]:
        q, a = SANDBOX / "oncall" / "queue.jsonl", SANDBOX / "oncall" / "answers.jsonl"
        answers = [json.loads(line) for line in a.read_text().splitlines()] if a.exists() else []
        out = []
        for line in q.read_text().splitlines() if q.exists() else []:
            e = json.loads(line)
            e["answered"] = any(x["credential"] == e.get("credential") and x["ts"] >= e["ts"] for x in answers)
            out.append(e)
        return out[::-1]

    @api.post("/escalations/{credential}/answer", summary="Answer an escalation as on-call; Halflife resumes the job")
    async def answer(credential: str, body: Answer, request: Request) -> dict:
        _authorize(request, b"", public, token_only=True)
        if credential not in sandbox.CREDENTIALS:
            raise HTTPException(404, "not a managed credential")
        record_answer(credential, body.note)
        return {"answered": credential, "note": "a running watcher resumes the rotation within a few seconds"}

    @api.post("/stop", summary="Kill switch: cancel every pending call and deny everything after")
    async def stop_now(request: Request) -> dict:
        _authorize(request, b"", public, token_only=True)
        return stop()

    @ops.get("/healthz", summary="Liveness, and whether the kill switch is engaged")
    async def healthz() -> dict:
        return {"ok": True, "killed": rt_holder["rt"].kill.killed}

    @ops.get("/metrics", response_class=PlainTextResponse, summary="Prometheus metrics")
    async def metrics() -> str:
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
