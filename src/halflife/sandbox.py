"""Sandbox lifecycle: fresh credentials every reset, nothing secret in git."""
import json
import secrets
import subprocess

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


def _pw() -> str:
    return secrets.token_urlsafe(24)


def reset() -> dict:
    """Recreate the sandbox from scratch and return the rotator passwords."""
    boot = SANDBOX / "boot"
    boot.mkdir(parents=True, exist_ok=True)
    subprocess.run(["docker", "compose", "down", "-v", "--remove-orphans"], check=True, capture_output=True)
    super_pw = _pw()
    (boot / "postgres_super").write_text(super_pw)
    subprocess.run(["docker", "compose", "up", "-d", "--wait"], check=True, capture_output=True)

    rotators = {"postgres": _pw(), "valkey": _pw()}
    store = SecretStore()
    first = {name: _pw() for name in CREDENTIALS}
    _bootstrap_postgres(super_pw, rotators["postgres"], first["orders-db"])
    _bootstrap_valkey(rotators["valkey"], first["orders-cache"])
    for name, (_, pair) in CREDENTIALS.items():
        store.write(name, {"credential": name, "version": 1, "identity": pair[0], "password": first[name]})
    (boot / "rotators.json").write_text(json.dumps(rotators))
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
        q("GRANT orders_a, orders_b TO rotator WITH ADMIN OPTION")
        q("GRANT pg_signal_backend TO rotator")
        q("CREATE TABLE orders (id serial PRIMARY KEY, item text NOT NULL, created_at timestamptz DEFAULT now())")
        q("ALTER TABLE orders OWNER TO orders_app")


def _bootstrap_valkey(rotator_pw: str, cache_pw: str) -> None:
    r = redis.Redis(**VK)
    r.execute_command("ACL", "SETUSER", "rotator", "on", f">{rotator_pw}",
                      "+acl|setuser", "+client|list", "+client|kill", "+ping")
    r.execute_command("ACL", "SETUSER", "orders_cache_a", "on", f">{cache_pw}", "~orders:*", "+@read", "+@write", "+ping")
    r.execute_command("ACL", "SETUSER", "orders_cache_b", "off", "~orders:*", "+@read", "+@write", "+ping")
    r.execute_command("ACL", "SETUSER", "default", "off")
    r.close()
