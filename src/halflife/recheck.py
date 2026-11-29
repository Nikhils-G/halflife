"""A second proof, later: minutes after a revoke the old key is tried again, and every service is checked.

The revoke is proven when it happens. This proves it stayed done: nobody re-enabled the login or re-issued the key,
and every service still works on the new one. A failed re-check pages on-call.
"""
import json
import os
import time

from . import sandbox
from .secret_store import SANDBOX


def planned(run: list[dict]) -> list[dict]:
    """A re-check for every key this run revoked, due HALFLIFE_RECHECK_S (600) after its revoke, with its incident."""
    delay = float(os.environ.get("HALFLIFE_RECHECK_S") or 600)
    filed = {e["data"].get("credential"): e["data"]["incident"] for e in run if e["type"] == "incident.filed"}
    out = []
    for e in run:
        r = e["data"].get("result") or {}
        if e["type"] == "tool.done" and e["data"].get("tool") == "revoke" and r.get("revoked") and r.get("key"):
            credential, version = r["key"].rsplit("@v", 1)
            out.append({"credential": credential, "version": int(version), "key": r["key"], "revoked_at": e["ts"],
                        "due": e["ts"] + delay, "incident": filed.get(credential)})
    return out


async def run(engine, item: dict) -> dict | None:
    """Try the old key and ask every service; emit recheck.done, add it to the incident, page on-call if not fine.
    None when that key no longer exists to check (the sandbox was reset since)."""
    store, credential, version = engine.store, item["credential"], item["version"]
    try:
        old = store.read(credential, version)
    except FileNotFoundError:
        return None
    if not old.get("revoked"):
        return None
    driver = engine.drivers[sandbox.CREDENTIALS[credential][0]]
    store.mark_revoked(credential, version, proof_at=time.time())  # so the access log does not count our own try
    try:
        still_dead = not await driver.can_login(old["identity"], old["password"])
    except Exception:  # the server is down: neither dead nor alive is claimed
        still_dead = None
    store.mark_revoked(credential, version, proof_at=time.time())
    bad = []
    for service in sandbox.SERVICES:
        try:
            h = await engine._health(service)
        except Exception:
            bad.append(f"{service} (unreachable)")
            continue
        v = (h.get("versions") or {}).get(credential)
        # nobody on a revoked key, nobody failing: a later rotation of the same key may have services mid-move
        if v is not None and (store.read(credential, v).get("revoked") or credential in (h.get("errors") or {})):
            bad.append(service)
    minutes = round((time.time() - item["revoked_at"]) / 60)
    out = {"credential": credential, "key": item["key"], "still_dead": still_dead, "services_ok": not bad,
           "minutes_after_revoke": minutes, **({"services_not_ok": bad} if bad else {}),
           **({"incident": item["incident"]} if item.get("incident") else {})}
    engine.log.emit("recheck.done", **out)
    path = SANDBOX / "tracker" / f"{item.get('incident')}.json"
    if item.get("incident") and path.exists():
        d = json.loads(path.read_text())
        d.setdefault("rechecks", []).append({"at": round(time.time(), 3), "still_dead": still_dead,
                                             "services_ok": not bad, "minutes_after_revoke": minutes})
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(d, indent=1))
        os.replace(tmp, path)
    if still_dead is not True or bad:
        engine.paged.discard((engine.log.seq_run_start, credential))  # a failed re-check is a new page, never an update
        await engine._page_human(
            f"Re-check {minutes} min after the revoke of {item['key']} failed: "
            + ("a login with the old key WORKS AGAIN; disable it by hand and find out who re-enabled it" if still_dead is False
               else "the old key could not be tried (the server did not answer)" if still_dead is None
               else "the old key is still refused")
            + (f"; not healthy on the new key: {', '.join(bad)}" if bad else "") + ".", credential)
    return out
