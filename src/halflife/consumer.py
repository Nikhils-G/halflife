"""A sandbox service that really uses the credentials (runs in Docker: storefront, worker, cron).

GET  /health  runs a real query on every credential it uses and reports the version in use.
POST /reload  {credential, version}: connect with that version, swap it in, then close the old client.
POST /chaos   {credential, version}: inject a fault so that version fails health (failure-recovery demo).
A database or cache credential is a connection; an API key (payments-key) is an HTTP client for the payment provider.
"""
import asyncio
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import redis.asyncio as aioredis
from fastapi import FastAPI, HTTPException
from psycopg.conninfo import make_conninfo
from psycopg_pool import AsyncConnectionPool
from pydantic import BaseModel

from .secret_store import SecretStore

NAME = os.environ.get("CONSUMER_NAME", "storefront")
USES = os.environ.get("CONSUMER_USES", "orders-db").split(",")
PG_HOST, VK_HOST = os.environ.get("PG_HOST", "postgres"), os.environ.get("VK_HOST", "valkey")
PAY_URL = os.environ.get("PAY_URL", "http://payments:8000")  # inside the Docker network, so the provider sees our address
store = SecretStore(Path(os.environ.get("SECRETS_DIR", "/run/secrets/halflife")))
log_path = Path(os.environ.get("LOG_DIR", "/var/log/halflife")) / f"{NAME}.log"
log_path.parent.mkdir(parents=True, exist_ok=True)
logging.basicConfig(level=logging.INFO, format=f"%(asctime)s {NAME} %(message)s",
                    handlers=[logging.FileHandler(log_path), logging.StreamHandler()])
log = logging.getLogger(NAME)

clients: dict[str, tuple[int, object]] = {}  # credential -> (version, client)
broken: set[tuple[str, int]] = set()


async def connect(credential: str, version: int):
    s = store.read(credential, version)
    if credential == "orders-db":
        pool = AsyncConnectionPool(make_conninfo(host=PG_HOST, dbname="shop", user=s["identity"],
                                                 password=s["password"], application_name=NAME),
                                   min_size=1, max_size=3, open=False,
                                   check=AsyncConnectionPool.check_connection)  # survive a database restart
        await pool.open(wait=True, timeout=10)
        return pool
    if credential == "payments-key":
        client = httpx.AsyncClient(base_url=PAY_URL, timeout=3,
                                   headers={"Authorization": f"Bearer {s['password']}", "User-Agent": NAME})
        r = await client.get("/v1/charges")
        if r.status_code != 200:
            await client.aclose()
            raise RuntimeError(f"the payment provider refused the v{version} key (HTTP {r.status_code})")
        return client
    r = aioredis.Redis(host=VK_HOST, username=s["identity"], password=s["password"],
                       client_name=NAME, socket_timeout=3)
    await r.ping()
    return r


async def close(client) -> None:
    await (client.close() if isinstance(client, AsyncConnectionPool) else client.aclose())


async def probe(credential: str) -> None:
    version, client = clients[credential]
    if (credential, version) in broken:
        # fault injected by `halflife chaos`; worded like the real misconfiguration it simulates
        raise RuntimeError(f"auth rejected: {NAME} config pins an allowlist of {credential} users "
                           f"that does not include the v{version} identity")
    if credential == "orders-db":
        async with client.connection() as c:
            await c.execute("INSERT INTO orders (item) VALUES (%s)", (f"{NAME}-heartbeat",))
    elif credential == "payments-key":
        (await client.post("/v1/charges", json={"amount": 1.0})).raise_for_status()
    else:
        await client.incr(f"orders:{NAME}:hits")


@asynccontextmanager
async def lifespan(app):
    for cred in USES:
        v = store.current_version(cred)
        clients[cred] = (v, await connect(cred, v))
        log.info("started on %s v%s", cred, v)
    task = asyncio.create_task(heartbeat())
    yield
    task.cancel()


async def heartbeat():
    # background traffic, so the logs show real work and failures
    while True:
        for cred in USES:
            try:
                await probe(cred)
            except Exception as e:
                log.warning("%s error: %s", cred, e)
        await asyncio.sleep(2)


app = FastAPI(lifespan=lifespan)


@app.get("/health")
async def health():
    versions, errors = {}, {}
    for cred in USES:
        versions[cred] = clients[cred][0]
        try:
            await probe(cred)
        except Exception as e:
            errors[cred] = str(e)[:200]
    return {"service": NAME, "ok": not errors, "versions": versions, "errors": errors}


class Target(BaseModel):
    credential: str
    version: int


@app.post("/reload")
async def reload(t: Target):
    if t.credential not in USES:
        raise HTTPException(404, f"{NAME} does not use {t.credential}")
    new = await connect(t.credential, t.version)
    old = clients[t.credential][1]
    clients[t.credential] = (t.version, new)  # swap first, then drain the old client
    await close(old)
    log.info("reloaded %s v%s", t.credential, t.version)
    return await health()


@app.post("/chaos")
async def chaos(t: Target):
    broken.add((t.credential, t.version))
    return {"armed": [t.credential, t.version]}


@app.post("/chaos/clear")
async def chaos_clear():
    broken.clear()  # the operator fixed the service's config
    log.info("config fixed: credential allowlist updated")
    return {"cleared": True}
