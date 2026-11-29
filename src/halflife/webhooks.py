"""Signed event webhooks: the events a SIEM or a pager cares about, posted as they happen.

Set HALFLIFE_EVENTS_WEBHOOK (where to post) and HALFLIFE_EVENTS_SECRET (the HMAC key); both are needed, so every
delivery can be verified. Each one is JSON {"id", "type", "ts", "data"}: the audit record's own data, already
redacted when it was written. X-Halflife-Signature is "sha256=" + the hex HMAC-SHA256 of the raw body.

Delivery never blocks or stops the agent: a bounded queue that drops the oldest event, three tries, and a final
failure is written to the audit log with the error type or HTTP status only (the URL can carry a token).
"""
import asyncio
import hashlib
import hmac
import json
import os

TYPES = {"incident.filed", "oncall.paged", "tool.escalated", "kill.engaged", "recheck.done", "decoy.tripped"}
BACKOFF = (1, 4)  # seconds before the second and the third try


def configured() -> bool:
    return bool(os.environ.get("HALFLIFE_EVENTS_WEBHOOK") and os.environ.get("HALFLIFE_EVENTS_SECRET"))


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def body_of(record: dict) -> bytes:
    return json.dumps({"id": f"{record['run']}:{record['seq']}", "type": record["type"], "ts": record["ts"],
                       "data": record["data"]}, sort_keys=True).encode()


async def deliver(http, body: bytes, kind: str, delivery: str, tries: int = 3) -> tuple[bool, int | None, str]:
    """Post one event. Returns (delivered, last HTTP status, what happened in words)."""
    headers = {"Content-Type": "application/json", "X-Halflife-Event": kind, "X-Halflife-Delivery": delivery,
               "X-Halflife-Signature": sign(os.environ["HALFLIFE_EVENTS_SECRET"], body)}
    status, detail = None, ""
    for n in range(tries):
        if n:
            await asyncio.sleep(BACKOFF[n - 1])
        try:
            r = await http.post(os.environ["HALFLIFE_EVENTS_WEBHOOK"], content=body, headers=headers, timeout=5)
            status = r.status_code
            if r.is_success:
                return True, status, f"accepted with HTTP {status}"
            detail = f"refused with HTTP {status}"
        except Exception as e:  # httpx errors carry the URL, so only the exception type is kept
            status, detail = None, f"not reachable ({type(e).__name__})"
    return False, status, detail


class _Newest(asyncio.Queue):
    """Only the forwarded event types, and only the newest of them when full: the audit log never waits on a webhook."""

    def put_nowait(self, record: dict) -> None:
        if record["type"] not in TYPES:
            return
        if self.full():
            self.get_nowait()
        super().put_nowait(record)


def start(log, http) -> asyncio.Task | None:
    """Forward the log's events from now on, in the background. None when no webhook is configured."""
    if not configured():
        return None
    q = _Newest(maxsize=200)
    log.subscribers.add(q)

    async def forward():
        while True:
            record = await q.get()
            ok, _, detail = await deliver(http, body_of(record), record["type"], f"{record['run']}:{record['seq']}")
            if not ok:
                log.emit("events_webhook.failed", event=record["type"], error=detail)
    return asyncio.create_task(forward())
