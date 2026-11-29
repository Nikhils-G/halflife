"""The dashboard's server: the static app in web/, the live event stream, and the HTTP API (api.py).

Served on http://127.0.0.1:8808 by `halflife demo` and `halflife watch`. The stream is the same hash-chained
event log that is the audit trail, so the screen and the record can't disagree.
"""
import asyncio
import json
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import api

WEB = Path(__file__).parent / "web"
# The app is its own files and nothing else: no inline script or style, no third-party host, no framing.
CSP = ("default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
       "frame-ancestors 'none'; form-action 'none'")


class WebApp(StaticFiles):
    """The dashboard's static files, each sent with the content security policy."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-cache"  # no build step, so no hashed file names: always revalidate
        return response


def backlog(records: list[dict], last_seq: str, tail: int) -> list[dict]:
    """What a new stream connection gets first: only what it missed, or recent history from an incident's start."""
    if last_seq.isdigit():
        return [e for e in records if e["seq"] > int(last_seq)]
    if len(records) <= tail:
        return records
    start = len(records) - tail
    while start > 0 and records[start]["type"] != "trigger":
        start -= 1  # never start in the middle of an incident
    return records[start:]


def create_app(rt_holder: dict, leak=None, rotate=None) -> FastAPI:
    """rt_holder["rt"] is the live Runtime; it can change between runs.

    leak, when given, makes this the public demo: visitors get a "Leak a key" button that calls it, and no STOP.
    rotate, when given (by the watcher), takes rotation orders: Rotate now in the dashboard and the API.
    """
    app = FastAPI(title="Halflife API", docs_url=None, redoc_url=None)  # /docs is the Scalar reference (api.install)

    def pull_stop() -> dict:
        rt = rt_holder["rt"]
        if rt.kill.killed:
            return {"stopped": True, "already": True}
        n = rt.kill.stop("operator pressed STOP")
        rt.log.emit("kill.engaged", cancelled_tasks=n, reason=rt.kill.reason)
        return {"stopped": True, "cancelled_tasks": n}

    api.install(app, rt_holder, public=leak is not None, stop=pull_stop, busy=getattr(leak, "busy", None),
                paused=getattr(leak, "paused", None), rotate=rotate)

    @app.post("/leak", include_in_schema=False)
    async def leak_a_key():
        if not leak:
            return JSONResponse({"error": "only in the public demo"}, status_code=404)
        return leak()

    @app.get("/stream", tags=["Operations"], summary="Live events (server-sent events)",
             response_class=StreamingResponse, responses={200: {"content": {"text/event-stream": {
                 "example": 'data: {"seq": 41, "type": "tool.done", "data": {"tool": "revoke", "result": '
                            '{"revoked": true, "key": "orders-db@v1", "proved_dead": true}}}'}}}})
    async def stream(request: Request, after: str | None = None, tail: int = 600):
        """Every audit event of the running watcher as it happens: recent history first, then live. Each event is one
        hash-chained record: tool calls with the agent's reason, policy decisions with rule ids, results (redacted).

        Each event carries `id: <run>:<seq>`. A reconnect sends it back (`Last-Event-ID`, or `?after=`) and gets only
        what it missed. A first connection gets about the last `tail` events, starting at the alert of an incident."""
        rt = rt_holder["rt"]
        run = getattr(rt.log, "run_id", "")
        q: asyncio.Queue = asyncio.Queue()
        rt.log.subscribers.add(q)  # subscribe first, then send the backlog; the page drops duplicates by seq
        last_run, _, last_seq = (request.headers.get("last-event-id") or after or "").rpartition(":")

        async def gen():
            try:
                yield "retry: 2000\n\n"
                records = [json.loads(line) for line in rt.log.path.read_text().splitlines()] if rt.log.path.exists() else []
                for e in backlog(records, last_seq if last_run == run else "", tail):
                    yield f"id: {run}:{e['seq']}\ndata: {json.dumps(e)}\n\n"
                while True:
                    try:
                        e = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"id: {run}:{e['seq']}\ndata: {json.dumps(e)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
            finally:
                rt.log.subscribers.discard(q)

        return StreamingResponse(gen(), media_type="text/event-stream")

    # last, so every API route above wins: the dashboard's own files and nothing else
    app.mount("/", WebApp(directory=WEB, html=True), name="dashboard")
    return app

