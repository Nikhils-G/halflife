"""`halflife doctor`: read-only checks that halflife.toml matches the systems it describes.

Each check answers within TIMEOUT seconds, changes nothing and never prints a secret. A result is
{id, title, ok, detail, fix}: ok is True (works), False (will not work until fixed) or None (a note, or something
this check can't see without changing an account).
"""
import argparse
import asyncio
import json
import os
import time

import httpx

TIMEOUT = 3.0
# which rows of pg_roles exist among these logins, and whether the current login administers each one
PG_ADMIN = ("SELECT r.rolname, coalesce(bool_or(m.admin_option), false) FROM pg_roles r "
            "LEFT JOIN pg_auth_members m ON m.roleid = r.oid AND m.member = "
            "(SELECT oid FROM pg_roles WHERE rolname = current_user) WHERE r.rolname = ANY(%s) GROUP BY r.rolname")


def _r(id: str, title: str, ok: bool | None, detail: str, fix: str = "") -> dict:
    return {"id": id, "title": title, "ok": ok, "detail": detail, "fix": fix}


def _error(e: BaseException) -> str:
    return f"{type(e).__name__}: {str(e).splitlines()[0][:160]}" if str(e) else type(e).__name__


def _config() -> dict:
    try:
        from . import config
    except SystemExit as e:  # config.py stops on a bad tier mode, with the reason
        return _r("config", "Config loads", False, str(e), "Correct halflife.toml (or the file HALFLIFE_CONFIG names).")
    except Exception as e:
        return _r("config", "Config loads", False, _error(e), "Correct halflife.toml (or the file HALFLIFE_CONFIG names).")
    return _r("config", "Config loads", True, f"{config.PATH.name}: {len(config.CREDENTIALS)} rotated credentials, "
              f"{len(config.SERVICES)} services")


async def _guard(id: str, title: str, check) -> list[dict]:
    """One check, bounded: a hang or a crash is a failed check, never a stuck or crashed doctor."""
    try:
        return await asyncio.wait_for(check, TIMEOUT)
    except asyncio.TimeoutError:
        return [_r(id, title, False, f"no answer within {TIMEOUT:g} s", "Make sure it is running and reachable from here.")]
    except Exception as e:
        return [_r(id, title, False, _error(e), "")]


async def _engine(name: str, engine: dict) -> list[dict]:
    if engine.get("url"):  # an API provider: its health endpoint
        url = engine["url"].rstrip("/")
        async with httpx.AsyncClient(timeout=TIMEOUT) as http:
            (await http.get(f"{url}/health")).raise_for_status()
        return [_r(f"engine:{name}", f"Engine {name} reachable", True, f"{url} answers")]
    host, port = engine.get("host", "127.0.0.1"), engine.get("port")
    if not port:
        return [_r(f"engine:{name}", f"Engine {name} reachable", None, "no port in halflife.toml, so not checked")]
    _, writer = await asyncio.open_connection(host, port)
    writer.close()
    return [_r(f"engine:{name}", f"Engine {name} reachable", True, f"{host}:{port} answers")]


async def _payments(creds: dict) -> list[dict]:
    """The provider's admin token works and can see the key slots (read-only: it lists recent callers)."""
    from .drivers import PaymentsDriver
    from .sandbox import rotators

    token = rotators().get("payments")
    if not token:
        return [_r("rotator:payments", "Rotator may manage the payment keys", False, "no admin token",
                   "Run uv run halflife up (the sandbox makes one), or set HALFLIFE_ROTATOR_PAYMENTS.")]
    slots = [i for _, pair in creds.values() for i in pair]
    await PaymentsDriver(token).clients(slots)
    return [_r("rotator:payments", "Rotator may manage the payment keys", True,
               f"the admin token works for {', '.join(slots)}")]


async def _postgres(creds: dict) -> list[dict]:
    import psycopg

    from .drivers import PG
    from .sandbox import rotators

    password = rotators().get("postgres")
    if not password:
        return [_r("rotator:postgres", "Rotator logs in to postgres", False, "no rotator password",
                   "Run uv run halflife up (the sandbox makes one), or set HALFLIFE_ROTATOR_POSTGRES.")]
    names = [i for _, pair in creds.values() for i in pair]
    async with await psycopg.AsyncConnection.connect(**PG, user="rotator", password=password,
                                                     connect_timeout=int(TIMEOUT)) as conn:
        admin = dict(await (await conn.execute(PG_ADMIN, (names,))).fetchall())
    out = []
    for cred, (_, pair) in creds.items():
        missing = [i for i in pair if i not in admin]
        out.append(_r(f"identities:{cred}", f"{cred}: both logins exist", not missing,
                      f"missing {', '.join(missing)}" if missing else f"{' and '.join(pair)} exist",
                      "Create the missing login (docs/CONNECT.md has the SQL)." if missing else ""))
        cannot = [i for i in pair if i in admin and not admin[i]]
        out.append(_r(f"rotator:{cred}", f"Rotator may manage {cred}", not missing and not cannot,
                      f"no admin option on {', '.join(cannot or missing)}" if cannot or missing
                      else "it administers both logins and nothing else is needed",
                      f"GRANT {', '.join(cannot)} TO rotator WITH ADMIN TRUE, INHERIT FALSE, SET FALSE" if cannot else ""))
    return out


async def _valkey(creds: dict) -> list[dict]:
    import redis.asyncio as aioredis

    from .drivers import VK
    from .sandbox import rotators

    password = rotators().get("valkey")
    if not password:
        return [_r("rotator:valkey", "Rotator logs in to valkey", False, "no rotator password",
                   "Run uv run halflife up (the sandbox makes one), or set HALFLIFE_ROTATOR_VALKEY.")]
    out = []
    async with aioredis.Redis(**VK, username="rotator", password=password, socket_timeout=TIMEOUT) as r:
        await r.ping()
        await r.client_list()  # what revoke needs to see our sessions
        for cred, (_, pair) in creds.items():
            try:
                allowed = await r.execute_command("ACL", "DRYRUN", "rotator", "ACL", "SETUSER", pair[0], "on")
                ok = allowed in (b"OK", "OK", True)
                out.append(_r(f"rotator:{cred}", f"Rotator may manage {cred}", ok,
                              "it may change these accounts" if ok else f"refused: {allowed!r}"[:160],
                              "" if ok else "Give the rotator +acl|setuser (and nothing more)."))
            except aioredis.ResponseError:  # least privilege: the rotator may not ask about its own rights
                out.append(_r(f"rotator:{cred}", f"Rotator may manage {cred}", None,
                              "it logs in and can list sessions; its right to change accounts can't be checked "
                              "without changing one, so the first rotation proves it"))
            out.append(_r(f"identities:{cred}", f"{cred}: both logins exist", None,
                          "Valkey accounts can't be listed with the rotator's least privilege; a rotation proves them"))
    return out


async def healths(http: httpx.AsyncClient) -> dict:
    """Each service's /health answer, or the exception that stopped it."""
    from .config import SERVICES

    async def one(url: str):
        r = await http.get(f"{url}/health", timeout=TIMEOUT)
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}")
        return r.json()

    answers = await asyncio.gather(*(one(url) for url in SERVICES.values()), return_exceptions=True)
    return dict(zip(SERVICES, answers))


async def _health_or_failure(http: httpx.AsyncClient) -> dict:
    """Every service's answer; a slow round as a whole counts against each service, not as a crash."""
    from .config import SERVICES

    try:
        return await asyncio.wait_for(healths(http), TIMEOUT + 1)
    except Exception as e:
        return {name: e for name in SERVICES}


def _services(health: dict) -> list[dict]:
    from .config import SERVICE_USES, SERVICES

    out = []
    for name, h in health.items():
        title = f"Service {name} answers"
        if isinstance(h, BaseException):
            out.append(_r(f"service:{name}", title, False, f"{SERVICES[name]}/health: {_error(h)}",
                          f"Start it, or correct [services.{name}] url in halflife.toml."))
            continue
        versions = h.get("versions") or {}
        missing = [c for c in SERVICE_USES.get(name, []) if c not in versions]
        if missing:
            out.append(_r(f"service:{name}", title, False, f"does not report {', '.join(missing)}",
                          "Its /health must list the key version of every credential it uses (docs/CONNECT.md)."))
        elif not h.get("ok"):
            errors = "; ".join(str(v) for v in (h.get("errors") or {}).values())[:160]
            out.append(_r(f"service:{name}", title, False, f"unhealthy: {errors or 'no reason given'}",
                          "Fix the service; Halflife never moves it while it is unhealthy."))
        else:
            out.append(_r(f"service:{name}", title, True, " · ".join(f"{c} v{v}" for c, v in versions.items())))
    return out


def drift_from(health: dict) -> list[dict]:
    """Services that use a credential the inventory does not list them for, with the line that fixes it."""
    from .config import INVENTORY

    found: dict[str, list[str]] = {}
    for service, h in health.items():
        if isinstance(h, BaseException):
            continue
        for cred in h.get("versions") or {}:
            if cred in INVENTORY and service not in INVENTORY[cred]["consumers"]:
                found.setdefault(cred, []).append(service)
    out = []
    for cred, services in found.items():
        snippet = f"[credentials.{cred}]\nconsumers_on_record = {json.dumps(INVENTORY[cred]['consumers'] + sorted(services))}"
        out += [{"credential": cred, "service": s, "snippet": snippet} for s in sorted(services)]
    return out


async def _addresses() -> list[dict]:
    from . import sandbox

    addrs = await asyncio.to_thread(sandbox.service_addrs)
    title = "Halflife can tell our sessions from an outsider's"
    if addrs is None:
        return [_r("addresses", title, False, "service addresses unknown, so revoke fails closed (it never revokes "
                   "while it can't tell our sessions from an outsider's)",
                   "List each service's addresses in halflife.toml ([services.x] addresses), or run where Docker sees the services.")]
    return [_r("addresses", title, True, f"addresses known for {len(set(addrs.values()))} services")]


def _evidence_key() -> list[dict]:
    from .secret_store import SANDBOX

    ok = (SANDBOX / "boot" / "evidence_key").exists()
    return [_r("evidence-key", "Scanner evidence can be signed", ok,
               "the signing key is present" if ok else "no evidence key, so no rotation can start",
               "" if ok else "Run uv run halflife up (it creates one).")]


def _notify() -> list[dict]:
    on = bool(os.environ.get("HALFLIFE_NOTIFY_WEBHOOK"))
    return [_r("notify", "Alerts reach a chat channel", True if on else None,
               "configured (this check does not post)" if on else "not configured: alerts stay in the dashboard",
               "" if on else "Set HALFLIFE_NOTIFY_WEBHOOK to a Slack incoming webhook, or a Discord webhook URL ending in /slack.")]


async def _model() -> list[dict]:
    from openai import AsyncOpenAI

    from .agent import MODEL

    if not os.environ.get("LLM_API_KEY"):
        return [_r("model", "The model answers", False, "LLM_API_KEY is not set",
                   "Add a key to .env, or use replay mode (no key, no cost).")]
    client = AsyncOpenAI(base_url=os.environ.get("LLM_BASE_URL", "https://api.sarvam.ai/v2"),
                         api_key=os.environ["LLM_API_KEY"], timeout=TIMEOUT, max_retries=0)
    started = time.monotonic()
    await client.chat.completions.create(model=MODEL, max_tokens=5,
                                         messages=[{"role": "user", "content": "Reply with the single word OK."}])
    return [_r("model", "The model answers", True, f"{MODEL} answered in {round((time.monotonic() - started) * 1000)} ms")]


async def run(model: bool = False, http: httpx.AsyncClient | None = None) -> list[dict]:
    """Every check, concurrently. The model check only runs when asked (it costs a fraction of a paisa)."""
    loaded = _config()
    if loaded["ok"] is False:
        return [loaded]
    from .config import CREDENTIALS, ENGINES

    own = http is None
    http = http or httpx.AsyncClient(timeout=TIMEOUT)
    try:
        by_engine: dict[str, dict] = {}
        for cred, (engine, pair) in CREDENTIALS.items():
            by_engine.setdefault(engine, {})[cred] = (engine, pair)
        checks = [_guard(f"engine:{n}", f"Engine {n} reachable", _engine(n, e)) for n, e in ENGINES.items()]
        for engine, creds in by_engine.items():
            probe = {"postgres": _postgres, "valkey": _valkey, "payments": _payments}.get(engine)
            if probe:
                checks.append(_guard(f"rotator:{engine}", f"Rotator logs in to {engine}", probe(creds)))
        checks.append(_guard("addresses", "Halflife can tell our sessions from an outsider's", _addresses()))
        if model:
            checks.append(_guard("model", "The model answers", _model()))
        *groups, health = await asyncio.gather(*checks, _health_or_failure(http))
    finally:
        if own:
            await http.aclose()
    drift = drift_from(health)
    inventory = _r("inventory", "The inventory lists every service that uses a key", True if not drift else None,
                   "every service that uses a credential is on record" if not drift else
                   "; ".join(f"{d['service']} uses {d['credential']} but is not on record" for d in drift) +
                   ". Halflife still moves it (it checks live), but the record is out of date",
                   "" if not drift else "Add the consumers shown under Drift to halflife.toml.")
    out = [loaded] + [r for g in groups for r in g] + _services(health) + [inventory] + _evidence_key() + _notify()
    return out


async def drift(http: httpx.AsyncClient | None = None) -> list[dict]:
    own = http is None
    http = http or httpx.AsyncClient(timeout=TIMEOUT)
    try:
        return drift_from(await healths(http))
    finally:
        if own:
            await http.aclose()


MARK = {True: "✓", False: "✗", None: "–"}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="halflife doctor", description="Check halflife.toml against the systems it describes.")
    p.add_argument("--model", action="store_true", help="also make one tiny model call")
    a = p.parse_args(argv)
    results = asyncio.run(run(model=a.model))
    for r in results:
        print(f"  {MARK[r['ok']]} {r['title']}: {r['detail']}")
        if r["ok"] is False and r["fix"]:
            print(f"      fix: {r['fix']}")
    counts = {k: sum(r["ok"] is k for r in results) for k in MARK}
    print(f"\n  {counts[True]} passed, {counts[False]} failed, {counts[None]} notes")
    return 1 if counts[False] else 0
