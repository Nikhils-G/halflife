"""Sandbox lifecycle: fresh credentials every reset, nothing secret in git."""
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

# credential -> (engine, identity pair)
CREDENTIALS = {
    "orders-db": ("postgres", ("orders_a", "orders_b")),
    "orders-cache": ("valkey", ("orders_cache_a", "orders_cache_b")),
}

# What the company *thinks* it has. The cron job is missing from orders-db on purpose: real
# inventories drift, and the agent has to find the forgotten consumer from live sessions.
INVENTORY = {
    "orders-db": {"tier": "app", "owner": "payments-team", "consumers": ["storefront", "worker"]},
    "orders-cache": {"tier": "app", "owner": "payments-team", "consumers": ["storefront", "worker"]},
    "postgres-superuser": {"tier": "superuser", "owner": "platform-team", "consumers": []},
}

# Ground truth for the sandbox: service -> host port, and which credentials each one really uses.
SERVICES = {"storefront": 18081, "worker": 18082, "cron": 18083}
SERVICE_USES = {"storefront": ["orders-db", "orders-cache"], "worker": ["orders-db", "orders-cache"],
                "cron": ["orders-db"]}


_addr_cache: tuple[float, dict[str, str] | None] = (0.0, None)


def service_addrs() -> dict[str, str] | None:
    """Network address -> service name for the running service containers, read from Docker.

    Who is "one of ours" is decided by address, never by the client's self-reported name (an intruder
    can call itself "worker"). None means it could not be determined; callers must then fail closed.
    """
    global _addr_cache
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
    for d in ("boot", "secrets", "logs", "sources", "state", "inbox", "tracker", "chat", "oncall"):
        shutil.rmtree(SANDBOX / d, ignore_errors=True)
        (SANDBOX / d).mkdir(parents=True)
    boot = SANDBOX / "boot"
    super_pw = _pw()
    (boot / "postgres_super").write_text(super_pw)
    _compose("up", "-d", "--wait", "postgres", "valkey")

    rotators = {"postgres": _pw(), "valkey": _pw()}
    first = {name: _pw() for name in CREDENTIALS}
    _bootstrap_postgres(super_pw, rotators["postgres"], first["orders-db"])
    _bootstrap_valkey(rotators["valkey"], first["orders-cache"])
    store = SecretStore()
    for name, (_, pair) in CREDENTIALS.items():
        store.add_version(name, {"credential": name, "version": 1, "identity": pair[0], "password": first[name]})
        store.set_current(name, 1)
    (boot / "rotators.json").write_text(json.dumps(rotators))
    (boot / "evidence_key").write_text(secrets.token_hex(32))
    _compose("up", "-d", "--wait", "--build", "storefront", "worker", "cron")
    return rotators


def rotators() -> dict:
    return json.loads((SANDBOX / "boot" / "rotators.json").read_text())


def _bootstrap_postgres(super_pw: str, rotator_pw: str, orders_pw: str) -> None:
    with psycopg.connect(**PG, user="postgres", password=super_pw, autocommit=True) as conn:
        q = lambda s, **kw: conn.execute(sql.SQL(s).format(**kw))  # noqa: E731
        q("CREATE ROLE orders_app NOLOGIN")
        q("CREATE ROLE orders_a LOGIN PASSWORD {pw} IN ROLE orders_app", pw=sql.Literal(orders_pw))
        q("CREATE ROLE orders_b NOLOGIN IN ROLE orders_app")
        # least privilege: may only manage the two orders identities and end their sessions
        q("CREATE ROLE rotator LOGIN CREATEROLE PASSWORD {pw}", pw=sql.Literal(rotator_pw))
        q("GRANT orders_a, orders_b TO rotator WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
        q("GRANT pg_signal_backend TO rotator")
        # see who is connected and from where (needed once INHERIT is off), never the data
        q("GRANT pg_read_all_stats TO rotator")
        q("CREATE TABLE orders (id serial PRIMARY KEY, item text NOT NULL, created_at timestamptz DEFAULT now())")
        q("ALTER TABLE orders OWNER TO orders_app")
        q("ALTER ROLE orders_a SET log_statement = 'all'")  # what an intruder runs with a leaked key
        q("ALTER ROLE orders_b SET log_statement = 'all'")


def _bootstrap_valkey(rotator_pw: str, cache_pw: str) -> None:
    r = redis.Redis(**VK)
    r.execute_command("ACL", "SETUSER", "rotator", "on", f">{rotator_pw}",
                      "+acl|setuser", "+client|list", "+client|kill", "+ping")
    r.execute_command("ACL", "SETUSER", "orders_cache_a", "on", f">{cache_pw}", "~orders:*", "+@read", "+@write", "+ping", "+client|setname", "+client|setinfo")
    r.execute_command("ACL", "SETUSER", "orders_cache_b", "off", "~orders:*", "+@read", "+@write", "+ping", "+client|setname", "+client|setinfo")
    r.execute_command("ACL", "SETUSER", "default", "off")
    r.close()
