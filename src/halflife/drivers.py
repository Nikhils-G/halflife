"""Rotation drivers: deterministic, no LLM. Each credential is a pair of alternating identities.

Rotating means enabling the idle identity with a fresh password, moving consumers onto it,
then revoking the old identity. Until revoke, both identities work, so any pause is safe.
"""
import secrets

import httpx
import psycopg
import redis.asyncio as aioredis
from psycopg import sql

from .config import ENGINES  # noqa: E402

_pg, _vk = ENGINES.get("postgres", {}), ENGINES.get("valkey", {})
PAYMENTS_URL = ENGINES.get("payments", {}).get("url", "http://127.0.0.1:18090").rstrip("/")
PG = dict(host=_pg.get("host", "127.0.0.1"), port=_pg.get("port", 15432), dbname=_pg.get("database", "shop"))
VK = dict(host=_vk.get("host", "127.0.0.1"), port=_vk.get("port", 16379))


def new_password() -> str:
    return secrets.token_urlsafe(24)


class PostgresDriver:
    kind = "postgres"

    def __init__(self, rotator_password: str):
        self.rotator_password = rotator_password

    async def _admin(self):
        return await psycopg.AsyncConnection.connect(
            **PG, user="rotator", password=self.rotator_password, autocommit=True, connect_timeout=5)

    async def enable(self, identity: str) -> str:
        password = new_password()
        async with await self._admin() as conn:
            await conn.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(identity), sql.Literal(password)))
        return password

    async def sessions(self, identity: str) -> int:
        async with await self._admin() as conn:
            cur = await conn.execute("SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (identity,))
            return (await cur.fetchone())[0]

    async def clients(self, identities: list[str]) -> list[dict]:
        """Live sessions on these identities, with the network address each one comes from."""
        async with await self._admin() as conn:
            cur = await conn.execute(
                "SELECT usename, host(client_addr), application_name, pid FROM pg_stat_activity "
                "WHERE usename = ANY(%s) ORDER BY backend_start", (identities,))
            return [{"identity": u, "addr": a, "app": app or "", "pid": pid} for u, a, app, pid in await cur.fetchall()]

    async def revoke(self, identity: str) -> None:
        # PASSWORD NULL matters: NOLOGIN alone keeps the leaked password for the next LOGIN
        async with await self._admin() as conn:
            await conn.execute(sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD NULL").format(sql.Identifier(identity)))
            await conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", (identity,))

    async def can_login(self, identity: str, password: str) -> bool:
        """False only when the server refuses the credential; a server that is down raises instead."""
        try:
            conn = await psycopg.AsyncConnection.connect(**PG, user=identity, password=password, connect_timeout=5)
        except psycopg.OperationalError as e:
            if any(m in str(e) for m in ("password authentication failed", "not permitted to log in")):
                return False
            raise
        await conn.close()
        return True


class ValkeyDriver:
    kind = "valkey"

    def __init__(self, rotator_password: str):
        self.rotator_password = rotator_password

    def _admin(self):
        return aioredis.Redis(**VK, username="rotator", password=self.rotator_password, socket_timeout=5)

    async def enable(self, identity: str) -> str:
        password = new_password()
        async with self._admin() as r:
            await r.execute_command("ACL", "SETUSER", identity, "on", "resetpass", f">{password}")
        return password

    async def sessions(self, identity: str) -> int:
        async with self._admin() as r:
            return sum(1 for c in await r.client_list() if c.get("user") == identity)

    async def clients(self, identities: list[str]) -> list[dict]:
        """Live connections on these identities, with the network address each one comes from."""
        async with self._admin() as r:
            return [{"identity": c["user"], "addr": c.get("addr", "").rsplit(":", 1)[0], "app": c.get("name") or "",
                     "pid": c.get("id")} for c in await r.client_list() if c.get("user") in identities]

    async def revoke(self, identity: str) -> None:
        # switching the user off doesn't drop existing connections, so kill them explicitly
        async with self._admin() as r:
            await r.execute_command("ACL", "SETUSER", identity, "off", "resetpass")
            await r.execute_command("CLIENT", "KILL", "USER", identity)

    async def can_login(self, identity: str, password: str) -> bool:
        """False only when the server refuses the credential; a server that is down raises instead."""
        try:
            async with aioredis.Redis(**VK, username=identity, password=password, socket_timeout=5) as r:
                await r.ping()
            return True
        except aioredis.AuthenticationError:
            return False
        except aioredis.ResponseError as e:
            if any(m in str(e) for m in ("WRONGPASS", "NOAUTH", "disabled")):
                return False
            raise


class PaymentsDriver:
    """An API key at a SaaS provider (the sandbox payment provider). Two key slots take turns, like the two logins of
    a database credential; the provider's admin API issues, lists and revokes them, and keeps a usage log."""
    kind = "payments"

    def __init__(self, admin_token: str, transport: httpx.AsyncBaseTransport | None = None):
        self.admin_token, self.transport = admin_token, transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=PAYMENTS_URL, headers={"X-Admin-Token": self.admin_token}, timeout=5,
                                 transport=self.transport)

    async def enable(self, identity: str) -> str:
        async with self._client() as c:
            r = await c.put(f"/admin/keys/{identity}")
            r.raise_for_status()
            return r.json()["key"]

    async def sessions(self, identity: str) -> int:
        return len(await self.clients([identity]))

    async def clients(self, identities: list[str]) -> list[dict]:
        """Who is calling with these keys right now: each address on the key of its latest call (last 5 s)."""
        async with self._client() as c:
            r = await c.get("/admin/clients", params={"slots": ",".join(identities), "window": 5})
            r.raise_for_status()
            return [{"identity": x["slot"], "addr": x["addr"], "app": x["ua"], "pid": None} for x in r.json()]

    async def revoke(self, identity: str) -> None:
        async with self._client() as c:
            (await c.delete(f"/admin/keys/{identity}")).raise_for_status()

    async def can_login(self, identity: str, password: str) -> bool:
        """False only when the provider refuses the key; a provider that is down raises instead."""
        async with httpx.AsyncClient(base_url=PAYMENTS_URL, timeout=5, transport=self.transport) as c:
            r = await c.get("/v1/charges", headers={"Authorization": f"Bearer {password}"})
        if r.status_code == 401:
            return False
        r.raise_for_status()
        return True

    async def usage(self, identities: list[str], since: float) -> list[dict]:
        """The provider's request log for these keys since a time: route templates, statuses, refund amounts."""
        async with self._client() as c:
            r = await c.get("/admin/usage", params={"slots": ",".join(identities), "since": since})
            r.raise_for_status()
            return r.json()
