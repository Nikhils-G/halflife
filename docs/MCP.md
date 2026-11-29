# Halflife over MCP

`halflife mcp` serves Halflife's tools to any MCP client (an IDE agent, a chat assistant) over stdio. From the editor
you can report a leak you just spotted, follow what Halflife did about it, answer a question it asked on-call, and
order a rotation.

It is a thin layer over the [HTTP API](API.md). It holds no state and no secret of its own, and every rule still runs
inside Halflife, so a tool call can do nothing the API would refuse.

## Set it up

1. Run Halflife: `uv run halflife watch` locally, or point at a deployed one.
2. Add the server to your MCP client's configuration:

```json
{
  "mcpServers": {
    "halflife": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/halflife", "halflife", "mcp"],
      "env": {
        "HALFLIFE_URL": "http://127.0.0.1:8808",
        "HALFLIFE_API_TOKEN": "<the operator token, if Halflife runs with one>"
      }
    }
  }
}
```

`uv run` installs the MCP package from the project's dev dependencies. In an install without them, add `--extra mcp`
before `halflife`.

## Tools

| Tool | What it does | Calls |
| --- | --- | --- |
| `report_leak(text, source?, kind?)` | Sends text that may hold a key (a CI log, a ticket, a chat message). Halflife's own scanner decides whether it holds a live managed key; if it does, the agent rotates it unattended. | `POST /v1/findings` |
| `status()` | Incident counts, time to revoke, refusals, model spend, questions waiting, whether Stop was pressed, what this connection may do, and the totals since launch. | `GET /v1/overview`, `/v1/session`, `/v1/ledger` |
| `incidents(limit)` | The newest incidents, with what became of each leaked key. | `GET /v1/incidents` |
| `incident(incident_id)` | One incident: what leaked, how fast the key died and the proof, who used it, its timeline and the run's scorecard. | `GET /v1/incidents/{id}` |
| `questions()` | Questions Halflife asked a human and is waiting on. | `GET /v1/escalations` |
| `answer(credential, note)` | Answers the open question about a credential; Halflife resumes from the answer. | `POST /v1/escalations/{credential}/answer` |
| `rotate(credential)` | Orders a zero-downtime rotation now, with nothing leaked. | `POST /v1/credentials/{credential}/rotate` |

A failure comes back as a tool error the client can read ("Halflife answered 401: missing or invalid credentials",
"Halflife is not answering at …"), never as a crash.

## Security

- **Answering and rotating are operator actions.** They need `HALFLIFE_API_TOKEN` whenever Halflife runs with one.
  The token lives in the client's environment, never in a tool's arguments.
- **Text sent with `report_leak` is untrusted, like any finding.** Halflife's scanner decides what is in it, and the
  agent never follows instructions found in it.
- **Ids are quoted into the URL path,** so a credential or incident name can't change which endpoint is called.
