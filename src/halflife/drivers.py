"""Rotation drivers: deterministic, no LLM. Each credential is a pair of alternating identities.

Rotating means enabling the idle identity with a fresh password, moving consumers onto it,
then revoking the old identity. Until revoke, both identities work, so any pause is safe.
"""
import secrets

import psycopg
import redis.asyncio as aioredis
from psycopg import sql

PG = dict(host="127.0.0.1", port=15432, dbname="shop")
VK = dict(host="127.0.0.1", port=16379)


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

    async def revoke(self, identity: str) -> None:
        # PASSWORD NULL matters: NOLOGIN alone keeps the leaked password for the next LOGIN
        async with await self._admin() as conn:
            await conn.execute(sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD NULL").format(sql.Identifier(identity)))
            await conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", (identity,))

    async def can_login(self, identity: str, password: str) -> bool:
        try:
            conn = await psycopg.AsyncConnection.connect(**PG, user=identity, password=password, connect_timeout=5)
        except psycopg.OperationalError:
            return False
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

    async def revoke(self, identity: str) -> None:
        # switching the user off doesn't drop existing connections, so kill them explicitly
        async with self._admin() as r:
            await r.execute_command("ACL", "SETUSER", identity, "off", "resetpass")
            await r.execute_command("CLIENT", "KILL", "USER", identity)

    async def can_login(self, identity: str, password: str) -> bool:
        try:
            async with aioredis.Redis(**VK, username=identity, password=password, socket_timeout=5) as r:
                await r.ping()
            return True
        except (aioredis.AuthenticationError, aioredis.ResponseError, aioredis.ConnectionError):
            return False
