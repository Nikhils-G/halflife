"""Sandbox lifecycle: fresh credentials every reset, nothing secret in git."""
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import time

import psycopg
import redis
from psycopg import sql

from .drivers import PG, VK
from .secret_store import SANDBOX, SecretStore

# What Halflife manages comes from halflife.toml (the bundled one describes this sandbox company). There the cron
# job is missing from orders-db's consumers on purpose: inventories drift, and the agent has to find the forgotten
# consumer from live sessions. SERVICES maps each service to its base URL, SERVICE_USES to what it really uses.
from .config import CREDENTIALS, FIXED_ADDRS, INVENTORY, SERVICE_USES, SERVICES  # noqa: E402,F401


_addr_cache: tuple[float, dict[str, str] | None] = (0.0, None)


def service_addrs() -> dict[str, str] | None:
    """Network address -> service name for the running service containers, read from Docker.

    Who is "one of ours" is decided by address, never by the client's self-reported name (an intruder
    can call itself "worker"). None means it could not be determined; callers must then fail closed.
    """
    global _addr_cache
    if FIXED_ADDRS and set(FIXED_ADDRS.values()) >= set(SERVICES):  # a real fleet lists its addresses in the config
        return dict(FIXED_ADDRS)
    if time.monotonic() - _addr_cache[0] < 3:
        return _addr_cache[1]
    fmt = '{{index .Config.Labels "com.docker.compose.service"}} {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}'
    addrs: dict[str, str] | None = None
    try:
        ids = subprocess.run(["docker", "compose", "--profile", "apps", "ps", "-q", *SERVICES],
                             capture_output=True, text=True, timeout=10).stdout.split()
        if ids:
            out = subprocess.run(["docker", "inspect", "-f", fmt, *ids], capture_output=True, text=True,
                                 timeout=10).stdout
            found = {ip: name for name, *ips in (line.split() for line in out.splitlines() if line.strip())
                     for ip in ips}
            addrs = found if set(found.values()) >= set(SERVICES) else None  # all services or nothing
    except (OSError, subprocess.SubprocessError):
        addrs = None
    _addr_cache = (time.monotonic(), addrs)
    return addrs


def _pw() -> str:
    return secrets.token_urlsafe(24)


def _compose(*args: str) -> None:
    # consumers run as the host user, so reset can delete the files they write
    # Windows has no getuid; Docker Desktop maps bind-mount ownership there anyway
    uid, gid = getattr(os, "getuid", lambda: 1000)(), getattr(os, "getgid", lambda: 1000)()
    env = {**os.environ, "HALFLIFE_UID": str(uid), "HALFLIFE_GID": str(gid)}
    p = subprocess.run(["docker", "compose", "--profile", "apps", *args], capture_output=True, text=True, env=env)
    if p.returncode:
        raise RuntimeError(f"docker compose {' '.join(args)} failed:\n{p.stderr[-2000:]}")


def reset() -> dict:
    """Recreate the sandbox from scratch with fresh credentials; returns the rotator passwords."""
    _compose("down", "-v", "--remove-orphans")
    for d in ("boot", "secrets", "logs", "sources", "state", "inbox", "tracker", "chat", "oncall", "payments", "repo"):
        shutil.rmtree(SANDBOX / d, ignore_errors=True)
        (SANDBOX / d).mkdir(parents=True)
    boot = SANDBOX / "boot"
    super_pw = _pw()
    (boot / "postgres_super").write_text(super_pw)
    _compose("up", "-d", "--wait", "postgres", "valkey")

    rotators = {"postgres": _pw(), "valkey": _pw(), "payments": _pw()}
    first = {name: ("pay_live_" + _pw() if engine == "payments" else _pw()) for name, (engine, _) in CREDENTIALS.items()}
    _bootstrap_postgres(super_pw, rotators["postgres"], first["orders-db"], first.get("orders-db-decoy", _pw()))
    _bootstrap_valkey(rotators["valkey"], first["orders-cache"])
    _bootstrap_payments(rotators["payments"], {pair[0]: first[name] for name, (engine, pair) in CREDENTIALS.items()
                                               if engine == "payments"})
    store = SecretStore()
    for name, (_, pair) in CREDENTIALS.items():
        store.add_version(name, {"credential": name, "version": 1, "identity": pair[0], "password": first[name],
                                 "created_at": time.time()})
        store.set_current(name, 1)
    (boot / "rotators.json").write_text(json.dumps(rotators))
    (boot / "evidence_key").write_text(secrets.token_hex(32))
    _compose("up", "-d", "--wait", "--build", "payments", "storefront", "worker", "cron")
    from .fixes import ensure_repo  # the company's git repository, where Halflife proposes fixes
    shutil.rmtree(SANDBOX / "repo", ignore_errors=True)
    ensure_repo()
    from .decoys import names, plant  # the bait, where an attacker who gets the repository looks first
    for name in names():
        plant(store, name)
    return rotators


def rotators() -> dict:
    """The rotator logins' passwords: from the sandbox bootstrap, or HALFLIFE_ROTATOR_POSTGRES / _VALKEY."""
    path = SANDBOX / "boot" / "rotators.json"
    found = json.loads(path.read_text()) if path.exists() else {}
    return found | {k: os.environ[v] for k, v in (("postgres", "HALFLIFE_ROTATOR_POSTGRES"),
                                                  ("valkey", "HALFLIFE_ROTATOR_VALKEY"),
                                                  ("payments", "HALFLIFE_ROTATOR_PAYMENTS")) if os.environ.get(v)}


def _bootstrap_postgres(super_pw: str, rotator_pw: str, orders_pw: str, decoy_pw: str) -> None:
    with psycopg.connect(**PG, user="postgres", password=super_pw, autocommit=True) as conn:
        q = lambda s, **kw: conn.execute(sql.SQL(s).format(**kw))  # noqa: E731
        q("CREATE ROLE orders_app NOLOGIN")
        q("CREATE ROLE orders_a LOGIN PASSWORD {pw} IN ROLE orders_app", pw=sql.Literal(orders_pw))
        q("CREATE ROLE orders_b NOLOGIN IN ROLE orders_app")
        # least privilege: may only manage the two orders identities and end their sessions
        q("CREATE ROLE rotator LOGIN CREATEROLE PASSWORD {pw}", pw=sql.Literal(rotator_pw))
        # the decoy pair: real logins nothing legitimate uses, with no rights at all; any login is an alarm
        q("CREATE ROLE orders_replica_a LOGIN PASSWORD {pw}", pw=sql.Literal(decoy_pw))
        q("CREATE ROLE orders_replica_b NOLOGIN")
        q("GRANT orders_a, orders_b, orders_replica_a, orders_replica_b TO rotator WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
        q("GRANT pg_signal_backend TO rotator")
        # see who is connected and from where (needed once INHERIT is off), never the data
        q("GRANT pg_read_all_stats TO rotator")
        q("CREATE TABLE orders (id serial PRIMARY KEY, item text NOT NULL, created_at timestamptz DEFAULT now())")
        q("ALTER TABLE orders OWNER TO orders_app")
        q("ALTER ROLE orders_a SET log_statement = 'all'")  # what an intruder runs with a leaked key
        q("ALTER ROLE orders_b SET log_statement = 'all'")
        q("ALTER ROLE orders_replica_a SET log_statement = 'all'")  # what an intruder tries with the bait
        q("ALTER ROLE orders_replica_b SET log_statement = 'all'")


def _bootstrap_valkey(rotator_pw: str, cache_pw: str) -> None:
    r = redis.Redis(**VK)
    r.execute_command("ACL", "SETUSER", "rotator", "on", f">{rotator_pw}",
                      "+acl|setuser", "+client|list", "+client|kill", "+ping")
    r.execute_command("ACL", "SETUSER", "orders_cache_a", "on", f">{cache_pw}", "~orders:*", "+@read", "+@write", "+ping", "+client|setname", "+client|setinfo")
    r.execute_command("ACL", "SETUSER", "orders_cache_b", "off", "~orders:*", "+@read", "+@write", "+ping", "+client|setname", "+client|setinfo")
    r.execute_command("ACL", "SETUSER", "default", "off")
    r.close()


def _bootstrap_payments(admin_token: str, first_keys: dict[str, str]) -> None:
    """The provider's admin token, and the first key of each account's first slot (the provider keeps only hashes)."""
    folder = SANDBOX / "payments"
    (folder / "admin_token").write_text(admin_token)
    slots = {slot: {"hash": hashlib.sha256(key.encode()).hexdigest(), "enabled": True, "issued_at": time.time()}
             for slot, key in first_keys.items()}
    (folder / "keys.json").write_text(json.dumps({"slots": slots, "revoked": {}}))
