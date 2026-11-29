"""Decoy keys: real logins that nothing legitimate uses, planted where an attacker looks (a forgotten settings backup in
the company's repository). Any login with one is an intruder, even when nobody reported a leak.

Code answers before any model is asked: the tripped login is disabled, its sessions end, a login with it is proven
refused, and fresh bait (the pair's other login, a new password) takes its place. Then the agent gets a signed alarm and
investigates: what the intruder ran, the incident, the owner. It may change nothing on a decoy (rule tier.decoy_code_only).
"""
import asyncio
import json
import time

from . import accesslog, sandbox
from .fixes import commit_on_main
from .secret_store import SANDBOX

BAIT = ".env.backup"  # where the bait sits in the company's repository
FOLDER = SANDBOX / "sources" / "alarms"


def names() -> list[str]:
    return [c for c, meta in sandbox.INVENTORY.items() if meta["tier"] == "decoy" and c in sandbox.CREDENTIALS]


def plant(store, credential: str) -> str:
    """Commit the credential's current login as a settings backup someone forgot to delete. Returns the commit."""
    cur = store.read(credential)
    text = ("# production settings backup, 2 Nov. Do not commit\n"
            f"DATABASE_URL=postgresql://{cur['identity']}:{cur['password']}@db-replica.internal:5432/shop\n")
    return commit_on_main(BAIT, text, "Backup of the production settings")


def tripped(lines: list[str], store) -> list[dict]:
    """The decoys someone logged in with, from database log lines. Only the live bait counts: a disabled one was
    already answered, and its refused logins are the intruder retrying."""
    found = []
    for cred in names():
        cur = store.read(cred)
        if cur.get("revoked"):
            continue
        seen = [c for c in accesslog.summarise(lines, {cur["identity"]}, lambda addr: addr, None) if c["sessions"]]
        if seen:
            found.append({"credential": cred, "version": store.current_version(cred), "addrs": [c["client"] for c in seen],
                          "first_seen": min(accesslog._ts(c["first_seen"]) for c in seen)})
    return found


async def trip(engine, hit: dict) -> str:
    """Cut the intruder off and plant fresh bait, then write the signed alarm the agent investigates. Returns its id."""
    cred, version = hit["credential"], hit["version"]
    kind, pair = sandbox.CREDENTIALS[cred]
    store, driver = engine.store, engine.drivers[kind]
    old = store.read(cred, version)
    FOLDER.mkdir(parents=True, exist_ok=True)
    sid = f"decoy-{len(list(FOLDER.glob('decoy-*.json'))) + 1}"
    # the alarm's evidence names the tripped key; the access log looks back to when that bait was planted
    ev = engine.scanner.mint(cred, sid, version=version, exposed_at=old.get("created_at"))
    await driver.revoke(old["identity"])  # nothing legitimate uses it, so there is nothing to move first
    cut_at = time.time()
    store.mark_revoked(cred, version, proof_at=cut_at)  # before the proof login, so it never counts as the intruder
    dead = not await driver.can_login(old["identity"], old["password"])
    store.mark_revoked(cred, version, proof_at=time.time())
    fresh = pair[1] if old["identity"] == pair[0] else pair[0]
    store.add_version(cred, {"credential": cred, "version": version + 1, "identity": fresh,
                             "password": await driver.enable(fresh), "created_at": time.time()})
    store.set_current(cred, version + 1)
    await asyncio.to_thread(plant, store, cred)  # a git commit: off the event loop, behind the repository lock
    services = sandbox.service_addrs()
    alarm = {"credential": cred, "version": version, "key": f"{cred}@v{version}", "fresh_key": f"{cred}@v{version + 1}",
             "clients": sorted({engine._client_label(a, services) for a in hit["addrs"]}),
             "first_seen": hit["first_seen"], "cut_at": round(cut_at, 3),
             "seconds_to_cut": max(0, round(cut_at - hit["first_seen"])), "proved_dead": dead,
             "planted_at": old.get("created_at")}
    (FOLDER / f"{sid}.json").write_text(json.dumps(alarm))
    engine.log.emit("decoy.tripped", source_id=sid, evidence=ev.id, **alarm)
    return sid


async def sweep(engine, since: float) -> list[str]:
    """One look at the database log since a time: trip every decoy used. Returns the alarms written."""
    if not names():
        return []
    lines = await asyncio.to_thread(accesslog.read_postgres, since)
    return [await trip(engine, hit) for hit in tripped(lines, engine.store)]


async def wait(engine, since: float, timeout: float = 40.0) -> str | None:
    """Look every second until a decoy trips (scenarios: the watcher's own loop does this in production)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if found := await sweep(engine, since):
            return found[0]
        await asyncio.sleep(1)
    return None


def read(source_id: str) -> dict:
    return json.loads((FOLDER / f"{source_id}.json").read_text())


def message(source_id: str, alarm: dict, ev) -> str:
    """What the agent is told. The client names are Halflife's own labels, never text the intruder chose."""
    return (f"Decoy alarm {source_id}: someone logged in with the planted key ⟦{ev.credential}@v{ev.version}⟧ (evidence "
            f"{ev.id}) from {', '.join(alarm['clients']) or 'an unknown address'}. Nothing legitimate uses it, so this "
            f"is an intruder. Code already disabled it {alarm['seconds_to_cut']} s after the first login, ended its "
            f"sessions and planted fresh bait. Rotate nothing and redact nothing: check what they ran (access_log), file "
            f"an incident and notify the owner.")
