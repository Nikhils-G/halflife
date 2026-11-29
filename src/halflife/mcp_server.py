"""Halflife over MCP: any MCP client (an IDE agent, a chat assistant) can report a leak, read the state and the
incidents, answer on-call and order a rotation.

`uv run halflife mcp` serves it over stdio. It talks to a running Halflife through its HTTP API: HALFLIFE_URL
(default http://127.0.0.1:8808) and, for operator actions, HALFLIFE_API_TOKEN. It holds no state and no secret of its
own; every rule still runs in Halflife, so a tool call here can do nothing the API would refuse.
"""
import os
from urllib.parse import quote

import httpx
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

INCIDENT_FIELDS = ("id", "title", "severity", "status", "credential", "leaked_key", "source", "time_to_revoke_s",
                   "proved_dead", "detected_at", "revoked_at", "scorecard")


def build(transport: httpx.AsyncBaseTransport | None = None) -> MCPServer:
    """The server with its tools. transport replaces the network (tests)."""
    server = MCPServer("halflife", instructions=(
        "Halflife responds to leaked credentials unattended: it rotates a leaked key with zero downtime, proves the "
        "old one dead and files the incident. Use report_leak for any text that may hold a key; read status, "
        "incidents and questions to follow it; answer a question when Halflife asked a human."))

    async def call(method: str, path: str, **kwargs):
        token = os.environ.get("HALFLIFE_API_TOKEN")
        headers = {"X-Halflife-Client": "mcp", **({"Authorization": f"Bearer {token}"} if token else {})}
        base = os.environ.get("HALFLIFE_URL", "http://127.0.0.1:8808")
        async with httpx.AsyncClient(base_url=base, headers=headers, timeout=15, transport=transport) as http:
            try:
                r = await http.request(method, path, **kwargs)
            except httpx.HTTPError as e:  # a failure the model can read, not a crash
                raise ToolError(f"Halflife is not answering at {base}: {type(e).__name__}") from e
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail")
            except ValueError:
                detail = r.text[:200]
            raise ToolError(f"Halflife answered {r.status_code}: {detail}")
        return r.json()

    @server.tool()
    async def report_leak(text: str, source: str | None = None, kind: str | None = None) -> dict:
        """Send text that may contain a leaked key (a CI log, a ticket, a chat message) to Halflife. Its own scanner
        decides whether it holds a live managed key; if it does, the agent rotates it unattended. kind is where it was
        seen: ci, tickets, chat, email, documents, web, scanner, pull-requests or transcripts."""
        body = {"text": text} | ({"source": source} if source else {}) | ({"kind": kind} if kind else {})
        return await call("POST", "/v1/findings", json=body)

    @server.tool()
    async def status() -> dict:
        """The state at a glance: incident counts, time to revoke, refusals, model spend, questions waiting, whether
        Stop was pressed, what this connection may do, and the totals since Halflife was launched."""
        return {"overview": await call("GET", "/v1/overview"), "session": await call("GET", "/v1/session"),
                "since_launch": (await call("GET", "/v1/ledger", params={"limit": 1}))["summary"]}

    @server.tool()
    async def incidents(limit: int = 10) -> list[dict]:
        """The newest incidents: severity, what became of the leaked key, when."""
        return await call("GET", "/v1/incidents", params={"limit": max(1, min(limit, 50))})

    @server.tool()
    async def incident(incident_id: str) -> dict:
        """One incident: what leaked, how fast the key died and the proof, who used it, its timeline and the run's
        scorecard (counted from the audit log)."""
        d = await call("GET", f"/v1/incidents/{quote(incident_id, safe='')}")
        return {k: d.get(k) for k in INCIDENT_FIELDS} | {
            "outsiders": sorted(d.get("outsiders") or []), "timeline": [t.get("what") for t in d.get("timeline") or []]}

    @server.tool()
    async def questions() -> list[dict]:
        """Questions Halflife asked a human and is waiting on (it froze that credential until someone answers)."""
        return [q for q in await call("GET", "/v1/escalations") if not q.get("answered") and not q.get("update")]

    @server.tool()
    async def answer(credential: str, note: str) -> dict:
        """Answer the open question about a credential; Halflife resumes the job from the answer. Needs the operator
        token unless Halflife runs locally without one."""
        return await call("POST", f"/v1/escalations/{quote(credential, safe='')}/answer", json={"note": note})

    @server.tool()
    async def rotate(credential: str) -> dict:
        """Order a zero-downtime rotation of a credential now (nothing needs to have leaked)."""
        return await call("POST", f"/v1/credentials/{quote(credential, safe='')}/rotate")

    return server


def main() -> None:
    build().run("stdio")
