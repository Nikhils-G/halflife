"""A sandbox payment provider: the SaaS whose API keys Halflife rotates (runs in Docker as `payments`).

Like real providers, it keeps only a hash of each key, can hold two live keys per account (two slots, so a rotation
never breaks anyone), and logs who called with which key. Halflife's rotator uses the admin API, never the data.

Admin API (X-Admin-Token):
  PUT    /admin/keys/{slot}      issue a new key for the slot (the slot's previous key stops working)
  DELETE /admin/keys/{slot}      revoke the slot's key (idempotent)
  GET    /admin/clients          per client address, the key of its latest authenticated call in the last few seconds
  GET    /admin/usage            raw request rows since a time (route templates only, never paths or bodies)
Public API (Authorization: Bearer <key>):  GET/POST /v1/charges, POST /v1/refunds

Imports only the standard library and FastAPI: it runs from the consumer image, where Halflife's config is absent.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

DATA = Path(os.environ.get("PAYMENTS_DIR", "/data"))
SLOT = re.compile(r"[a-z0-9_]{1,32}")
ROUTES = {("GET", "/v1/charges"), ("POST", "/v1/charges"), ("POST", "/v1/refunds")}
MAX_ROWS = 5000  # bounded: the access log looks back minutes, not days
_lock = threading.Lock()


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _load() -> dict:
    path = DATA / "keys.json"
    return json.loads(path.read_text()) if path.exists() else {"slots": {}, "revoked": {}}


def _save(state: dict) -> None:
    tmp = DATA / "keys.json.tmp"
    tmp.write_text(json.dumps(state))
    os.replace(tmp, DATA / "keys.json")


def _admin(request: Request) -> None:
    token_file = DATA / "admin_token"
    expected = token_file.read_text().strip() if token_file.exists() else ""
    if not expected or not hmac.compare_digest(request.headers.get("x-admin-token", ""), expected):
        raise HTTPException(401, "admin token required")


def _load_rows() -> deque:
    rows: deque = deque(maxlen=MAX_ROWS)
    log = DATA / "requests.jsonl"
    if log.exists():
        for line in log.read_text().splitlines()[-MAX_ROWS:]:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    return rows


app = FastAPI(title="Sandbox payments provider")
ROWS = _load_rows()
CHARGES: deque = deque(maxlen=200)


def _record(row: dict) -> None:
    with _lock:
        ROWS.append(row)
        with (DATA / "requests.jsonl").open("a") as f:
            f.write(json.dumps(row) + "\n")
        if len(ROWS) == MAX_ROWS and (DATA / "requests.jsonl").stat().st_size > 4_000_000:
            (DATA / "requests.jsonl").write_text("".join(json.dumps(r) + "\n" for r in ROWS))  # trim the file


def _who(request: Request) -> tuple[str | None, bool, str]:
    """The slot a bearer key belongs to, whether it is live, and the key's id (the start of its hash, so calls made with
    an earlier key of the same slot are told apart). A revoked key still names its slot, for the usage log."""
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return None, False, ""
    h = _hash(auth[7:].strip())
    state = _load()
    for slot, s in state["slots"].items():
        if s.get("enabled") and hmac.compare_digest(s["hash"], h):
            return slot, True, h[:12]
    return state["revoked"].get(h), False, h[:12]


@app.middleware("http")
async def log_calls(request: Request, call_next):
    path = request.url.path
    if path.startswith("/admin") or path == "/health":
        return await call_next(request)  # the rotator's own calls are not usage of a key
    slot, live, kid = _who(request)
    route = f"{request.method} {path}" if (request.method, path) in ROUTES else "(other)"
    response = await call_next(request) if live else JSONResponse({"error": "invalid API key"}, status_code=401)
    amount = getattr(request.state, "amount", None)  # set by the refund endpoint; request.state is shared with it
    _record({"ts": round(time.time(), 3), "slot": slot, "kid": kid, "addr": request.client.host if request.client else None,
             "ua": request.headers.get("user-agent", "")[:60], "route": route, "status": response.status_code,
             **({"amount": amount} if amount is not None else {})})
    return response


@app.get("/health")
async def health():
    return {"ok": True}


@app.get("/v1/charges")
async def list_charges():
    return {"data": list(CHARGES)[-20:]}


@app.post("/v1/charges")
async def create_charge(request: Request):
    body = await request.json()
    charge = {"id": f"ch_{secrets.token_hex(6)}", "amount": float(body.get("amount", 0)), "ts": round(time.time(), 3)}
    CHARGES.append(charge)
    return charge


@app.post("/v1/refunds")
async def create_refund(request: Request):
    body = await request.json()
    try:
        amount = round(float(body.get("amount", 0)), 2)
    except (TypeError, ValueError):
        raise HTTPException(422, "amount must be a number")
    request.state.amount = amount  # the usage log records how much money moved
    return {"id": f"re_{secrets.token_hex(6)}", "amount": amount, "status": "succeeded"}


# ---------------------------------------------------------------- admin API (the rotator)
def _slot(slot: str) -> str:
    if not SLOT.fullmatch(slot):
        raise HTTPException(422, "bad slot")
    return slot


@app.put("/admin/keys/{slot}")
async def issue(slot: str, request: Request):
    _admin(request)
    slot, key = _slot(slot), "pay_live_" + secrets.token_urlsafe(24)
    with _lock:
        state = _load()
        old = state["slots"].get(slot)
        if old:
            state["revoked"][old["hash"]] = slot  # the slot's previous key stops working
        state["slots"][slot] = {"hash": _hash(key), "enabled": True, "issued_at": round(time.time(), 3)}
        _save(state)
    return {"slot": slot, "key": key}


@app.delete("/admin/keys/{slot}")
async def revoke(slot: str, request: Request):
    _admin(request)
    slot = _slot(slot)
    with _lock:
        state = _load()
        s = state["slots"].get(slot)
        if s and s.get("enabled"):
            state["revoked"][s["hash"]] = slot
            s["enabled"] = False
            _save(state)
    return {"slot": slot, "revoked": True}


@app.get("/admin/clients")
async def clients(request: Request, slots: str = "", window: float = 5.0):
    """Per client address: the slot of its latest authenticated call within the window, counted only while that call's
    key is still the slot's live key. A service that moved to the new key counts there at its next call, so a revoke
    is not held back by its past calls; after a revoke nobody is left on the dead key."""
    _admin(request)
    wanted, since = set(slots.split(",")) - {""}, time.time() - max(0.5, min(window, 60.0))
    live = {slot: s["hash"][:12] for slot, s in _load()["slots"].items() if s.get("enabled")}
    latest: dict[str, dict] = {}
    for r in list(ROWS):
        if r["ts"] >= since and r["status"] < 400 and r["slot"]:
            latest[r["addr"]] = r
    latest = {a: r for a, r in latest.items() if live.get(r["slot"]) == r.get("kid")}
    return [{"slot": r["slot"], "addr": r["addr"], "ua": r["ua"]} for r in latest.values()
            if not wanted or r["slot"] in wanted]


@app.get("/admin/usage")
async def usage(request: Request, slots: str = "", since: float = 0.0, limit: int = 2000):
    _admin(request)
    wanted = set(slots.split(",")) - {""}
    rows = [r for r in list(ROWS) if r["ts"] >= since and r["slot"] and (not wanted or r["slot"] in wanted)]
    return rows[-max(1, min(limit, MAX_ROWS)):]


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def unknown(path: str):  # last, so every real route above wins
    raise HTTPException(404, "no such endpoint")
