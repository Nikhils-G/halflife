"""Rotation orders: rotate a credential although nothing leaked. Ordered by an operator, a visitor on the live demo,
or a schedule (rotate_every_days per tier in halflife.toml).

An order is an item like any other: a file in sources/orders that the watcher hands to the agent, with an evidence
record signed for that order, so the policy's checks apply unchanged (a stale key, one at a time, the hourly
limit). Orders never starve a real leak. One is accepted only when nothing is rotating or queued, and at most one
rotation ran in the last hour, so the policy's allowance still has room for a leak that arrives next.
"""
import json
import os
import re
import time

from .safety.policy import MAX_ROTATIONS_PER_HOUR
from .secret_store import SANDBOX

FOLDER = SANDBOX / "sources" / "orders"
WHO = {"operator": "requested by an operator", "visitor": "requested by a visitor on the live demo",
       "schedule": "scheduled"}


def _orders() -> list[tuple[str, dict]]:
    out = []
    for path in sorted(FOLDER.glob("order-*.json")):
        try:
            out.append((path.stem, json.loads(path.read_text())))
        except ValueError:
            continue
    return out


def pending(credential: str) -> bool:
    return any(o.get("credential") == credential and o.get("state") == "waiting" for _, o in _orders())


def refuse(credential: str, credentials: dict, inventory: dict, policy, queued: bool) -> tuple[int, str] | None:
    """Why this order can't be accepted now, as (HTTP status, reason); None when it can."""
    if credential not in credentials:
        return 404, f"{credential} is not a credential Halflife rotates"
    meta = inventory.get(credential, {})
    if meta.get("tier") in ("superuser", "decoy"):
        return 404, f"{credential} is never rotated by Halflife"
    if meta.get("mode") == "plan":
        return 409, f"{credential} is in plan mode: Halflife files plans for it and never rotates it"
    if policy.active or queued:
        return 409, "another rotation is open or waiting: one credential at a time"
    if pending(credential):
        return 409, f"a rotation of {credential} is already ordered"
    recent = [t for t in policy.rotation_times if time.time() - t < 3600]
    if len(recent) >= MAX_ROTATIONS_PER_HOUR - 1:
        return 409, (f"{len(recent)} rotations in the last hour: the rest of the hourly allowance is kept for a real "
                     f"leak. Try again later")
    return None


def write(credential: str, requested_by: str, reason: str = "") -> str:
    FOLDER.mkdir(parents=True, exist_ok=True)
    taken = [int(m[1]) for sid, _ in _orders() if (m := re.fullmatch(r"order-(\d+)", sid))]
    sid = f"order-{max(taken, default=0) + 1}"
    (FOLDER / f"{sid}.json").write_text(json.dumps({"credential": credential, "requested_by": requested_by,
                                                   "reason": reason[:200], "at": round(time.time(), 3),
                                                   "state": "waiting"}))
    return sid


def read(source_id: str) -> dict:
    return json.loads((FOLDER / f"{source_id}.json").read_text())


def close(source_id: str) -> None:
    path = FOLDER / f"{source_id}.json"
    if path.exists():
        st = path.stat()
        path.write_text(json.dumps({**read(source_id), "state": "done"}))
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))  # the watcher keys items by mtime: closing is not a new order


def message(source_id: str, order: dict, ev, retry: bool = False) -> str:
    """What the agent is told. Never starts with "Scanner alert": nothing leaked."""
    return (f"Rotation order {source_id} ({'retry, ' if retry else ''}{WHO.get(order.get('requested_by'), 'requested')}): rotate "
            f"⟦{ev.credential}@v{ev.version}⟧ with zero downtime. Order evidence {ev.id} authorizes it. Nothing "
            f"leaked: file no incident and redact nothing; notify the owner when it is done.")


def next_due(created_at: float | None, every_days: float | None) -> float | None:
    """When a key of this age is due under its tier's schedule (None: no schedule). An unknown age counts as new."""
    if not every_days:
        return None
    return (created_at or time.time()) + every_days * 86400
