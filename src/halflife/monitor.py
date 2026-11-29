"""Live monitor: what the agent is doing right now and why, with a STOP button that pulls the kill switch.

Served on http://127.0.0.1:8808 while `halflife demo` runs. It reads the same hash-chained event
stream that is the audit trail, so the screen and the record can't disagree.
"""
import asyncio
import json
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import api, sandbox

WEB = Path(__file__).parent / "web"
# The app is its own files and nothing else: no inline script or style, no third-party host, no framing.
CSP = ("default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
       "frame-ancestors 'none'; form-action 'none'")


class WebApp(StaticFiles):
    """The dashboard's static files, each sent with the content security policy."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-cache"  # no build step, so no hashed file names: always revalidate
        return response


def backlog(records: list[dict], last_seq: str, tail: int) -> list[dict]:
    """What a new stream connection gets first: only what it missed, or recent history from an incident's start."""
    if last_seq.isdigit():
        return [e for e in records if e["seq"] > int(last_seq)]
    if len(records) <= tail:
        return records
    start = len(records) - tail
    while start > 0 and records[start]["type"] != "trigger":
        start -= 1  # never start in the middle of an incident
    return records[start:]


def create_app(rt_holder: dict, leak=None) -> FastAPI:
    """rt_holder["rt"] is the live Runtime; it can change between runs.

    leak, when given, makes this the public demo: visitors get a "Leak a key" button that calls it, and no STOP.
    """
    app = FastAPI(title="Halflife API", docs_url=None, redoc_url=None)  # /docs is the Scalar reference (api.install)
    http = httpx.AsyncClient(timeout=3)

    def pull_stop() -> dict:
        rt = rt_holder["rt"]
        if rt.kill.killed:
            return {"stopped": True, "already": True}
        n = rt.kill.stop("operator pressed STOP")
        rt.log.emit("kill.engaged", cancelled_tasks=n, reason=rt.kill.reason)
        return {"stopped": True, "cancelled_tasks": n}

    api.install(app, rt_holder, public=leak is not None, stop=pull_stop, busy=getattr(leak, "busy", None))

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def page():
        return PAGE.replace("__PUBLIC__", "true" if leak else "false")

    @app.post("/leak", include_in_schema=False)
    async def leak_a_key():
        if not leak:
            return JSONResponse({"error": "only in the public demo"}, status_code=404)
        return leak()

    @app.get("/stream", tags=["Operations"], summary="Live events (server-sent events)",
             response_class=StreamingResponse, responses={200: {"content": {"text/event-stream": {
                 "example": 'data: {"seq": 41, "type": "tool.done", "data": {"tool": "revoke", "result": '
                            '{"revoked": true, "key": "orders-db@v1", "proved_dead": true}}}'}}}})
    async def stream(request: Request, after: str | None = None, tail: int = 600):
        """Every audit event of the running watcher as it happens: recent history first, then live. Each event is one
        hash-chained record: tool calls with the agent's reason, policy decisions with rule ids, results (redacted).

        Each event carries `id: <run>:<seq>`. A reconnect sends it back (`Last-Event-ID`, or `?after=`) and gets only
        what it missed. A first connection gets about the last `tail` events, starting at the alert of an incident."""
        rt = rt_holder["rt"]
        run = getattr(rt.log, "run_id", "")
        q: asyncio.Queue = asyncio.Queue()
        rt.log.subscribers.add(q)  # subscribe first, then send the backlog; the page drops duplicates by seq
        last_run, _, last_seq = (request.headers.get("last-event-id") or after or "").rpartition(":")

        async def gen():
            try:
                yield "retry: 2000\n\n"
                records = [json.loads(line) for line in rt.log.path.read_text().splitlines()] if rt.log.path.exists() else []
                for e in backlog(records, last_seq if last_run == run else "", tail):
                    yield f"id: {run}:{e['seq']}\ndata: {json.dumps(e)}\n\n"
                while True:
                    try:
                        e = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"id: {run}:{e['seq']}\ndata: {json.dumps(e)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
            finally:
                rt.log.subscribers.discard(q)

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/events", include_in_schema=False)
    async def events():
        """The whole run so far, in one response (snapshot mode, and for viewing a finished run)."""
        rt = rt_holder["rt"]
        lines = rt.log.path.read_text().splitlines() if rt.log.path.exists() else []
        return [json.loads(line) for line in lines]

    @app.get("/state", include_in_schema=False)
    async def state():
        rt = rt_holder["rt"]
        services = []
        for name, url in sandbox.SERVICES.items():
            try:
                services.append((await http.get(f"{url}/health")).json())
            except Exception as e:
                services.append({"service": name, "ok": False, "versions": {}, "errors": {"http": str(e)[:80]}})
        keys = {}
        for cred in sandbox.CREDENTIALS:
            cur = rt.store.current_version(cred)
            keys[cred] = [{"version": v, "revoked": bool(rt.store.read(cred, v).get("revoked")), "current": v == cur}
                          for v in range(1, cur + 1)]
        return {"services": services, "keys": keys, "killed": rt.kill.killed}

    @app.post("/stop", include_in_schema=False)
    async def stop_button():
        if leak:  # the public demo is stopped by its operator (systemctl, or /v1/stop with the token), not visitors
            return JSONResponse({"error": "STOP is disabled in the public demo"}, status_code=403)
        return pull_stop()  # a distinct name: calling a handler named like the function it wraps returns a coroutine

    app.mount("/app", WebApp(directory=WEB, html=True), name="app")
    return app


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Halflife</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&family=Space+Grotesk:wght@500;600;700&display=swap">
<style>
/* Layout: a fixed left rail and one scrolling column; state first, then figures, then tables.
   Signature figure: the exposure window, a leaked key's life drawn to scale in seconds.
   Type: Space Grotesk for names and titles, Inter for everything read, JetBrains Mono for keys, ids and times.
   Colour: cool slate neutrals; one violet accent for what can be clicked; status colours only ever mean status. */
:root{--plane:#f4f5f8;--surface:#fff;--sunk:#eef0f4;--ink:#14161b;--ink2:#565d6c;--ink3:#878d9a;--line:rgba(18,22,34,.11);--line2:rgba(18,22,34,.06);
 --accent:#5746d8;--on-accent:#fff;--accent-wash:rgba(87,70,216,.10);--good:#0aac23;--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;
 --series:#257de0;--grid:#e6e8ee;--axis:#c3c7d1;--shadow:0 1px 2px rgba(18,22,34,.05),0 8px 24px -12px rgba(18,22,34,.12);
 --font:"Inter",system-ui,-apple-system,"Segoe UI",sans-serif;--display:"Space Grotesk","Inter",system-ui,sans-serif;--mono:"JetBrains Mono",ui-monospace,"SF Mono",Menlo,monospace}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--plane:#0c0e12;--surface:#14171c;--sunk:#0f1216;--ink:#eceef2;--ink2:#9aa2b1;--ink3:#6b7381;--line:rgba(255,255,255,.11);--line2:rgba(255,255,255,.06);
 --accent:#9d8df6;--on-accent:#15122a;--accent-wash:rgba(157,141,246,.15);--series:#338ced;--grid:#232831;--axis:#3a414d;--shadow:0 1px 2px rgba(0,0,0,.4),0 10px 28px -14px rgba(0,0,0,.7);color-scheme:dark}}
:root[data-theme=dark]{--plane:#0c0e12;--surface:#14171c;--sunk:#0f1216;--ink:#eceef2;--ink2:#9aa2b1;--ink3:#6b7381;--line:rgba(255,255,255,.11);--line2:rgba(255,255,255,.06);
 --accent:#9d8df6;--on-accent:#15122a;--accent-wash:rgba(157,141,246,.15);--series:#338ced;--grid:#232831;--axis:#3a414d;--shadow:0 1px 2px rgba(0,0,0,.4),0 10px 28px -14px rgba(0,0,0,.7);color-scheme:dark}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;background:var(--plane);color:var(--ink);font:14px/1.5 var(--font);display:grid;grid-template-columns:236px minmax(0,1fr);min-height:100vh;-webkit-font-smoothing:antialiased}
a{color:inherit}button{font:inherit}:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}
.ic{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;flex:none}
.mono{font-family:var(--mono);font-size:.93em}.grow{flex:1}

/* rail */
#rail{background:var(--surface);border-right:1px solid var(--line);padding:18px 12px 14px;position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:2px}
.brand{display:flex;align-items:center;gap:10px;padding:2px 10px 4px;font:600 18px/1 var(--display);letter-spacing:-.01em}
.brand svg{width:24px;height:24px;color:var(--accent)}
.tagline{padding:0 10px 16px 44px;color:var(--ink3);font-size:12px;line-height:1.35}
#rail a{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:8px;text-decoration:none;color:var(--ink2);font-weight:500}
#rail a:hover{background:var(--line2);color:var(--ink)}#rail a.on{background:var(--accent-wash);color:var(--ink)}#rail a.on .ic{color:var(--accent)}
.count{margin-left:auto;font:500 11px var(--mono);padding:1px 7px;border-radius:999px;background:var(--line2);color:var(--ink2)}
.count.hot{background:var(--warning);color:#14161b}
.rsep{height:1px;background:var(--line);margin:10px 8px}
.rfoot{margin-top:auto;display:flex;align-items:center;gap:8px;padding:8px 10px;color:var(--ink3);font-size:12px}
#theme{margin-left:auto;background:none;border:1px solid var(--line);border-radius:7px;padding:5px;color:var(--ink2);cursor:pointer;display:grid}

/* top bar */
header{position:sticky;top:0;z-index:5;background:color-mix(in srgb,var(--plane) 88%,transparent);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);padding:12px 28px;display:flex;flex-wrap:wrap;gap:10px 22px;align-items:center}
header h1{margin:0;font:600 20px/1.2 var(--display);letter-spacing:-.01em}
.chip{display:inline-flex;align-items:center;gap:7px;padding:3px 10px;border-radius:999px;border:1px solid var(--line);font-size:12px;font-weight:500;color:var(--ink2);background:var(--surface)}
.chip i{width:7px;height:7px;border-radius:50%;background:var(--good)}.chip.live i{animation:pulse 2.2s ease-in-out infinite}.chip.off i{background:var(--ink3);animation:none}.chip.stop i{background:var(--critical);animation:none}
@keyframes pulse{50%{box-shadow:0 0 0 5px color-mix(in srgb,var(--good) 22%,transparent)}}
.hm{display:flex;flex-direction:column;line-height:1.2}.hm small{color:var(--ink3);font-size:11px}.hm b{font:500 15px var(--mono)}#clock.done{color:var(--good)}
.btn{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);background:var(--surface);color:var(--ink);border-radius:8px;padding:7px 13px;font-weight:600;cursor:pointer}
.btn:hover{border-color:var(--ink3)}.btn:disabled{opacity:.5;cursor:default}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}.btn.danger{background:var(--critical);border-color:var(--critical);color:#fff}
#note{padding:9px 28px;border-bottom:1px solid var(--line);color:var(--ink2);background:var(--accent-wash)}

/* the state line */
#state{display:flex;gap:14px;align-items:center;padding:18px 28px;border-bottom:1px solid var(--line);background:var(--surface)}
#state .badge{flex:none;width:40px;height:40px;border-radius:12px;display:grid;place-items:center;color:var(--c);background:color-mix(in srgb,var(--c) 14%,transparent)}
#state .badge .ic{width:20px;height:20px}#state h2{margin:0;font:600 18px/1.25 var(--display);letter-spacing:-.01em}#state p{margin:2px 0 0;color:var(--ink2);max-width:95ch}
#state{--c:var(--good)}#state.alert{--c:var(--critical)}#state.work{--c:var(--accent)}#state.wait{--c:var(--warning)}#state.stopped{--c:var(--ink3)}

section.view{padding:22px 28px 60px;max-width:1260px;display:grid;gap:22px}
h3{font:600 13px/1.3 var(--font);color:var(--ink);margin:0 0 10px}h3 small{font-weight:400;color:var(--ink3);margin-left:6px}
.cols{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:26px;align-items:start}
.lead{display:grid;grid-template-columns:300px minmax(0,1fr);gap:22px;align-items:stretch}.lead.three{grid-template-columns:290px minmax(0,1fr) 330px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow)}
.pad{padding:16px 18px}

/* figures */
.herofig .l{color:var(--ink2);font-size:13px}.herofig .v{font:600 56px/1 var(--font);letter-spacing:-.035em;margin:10px 0 6px}.herofig .v small{font-size:22px;font-weight:500;color:var(--ink2);letter-spacing:0;margin-left:4px}
.herofig .c{color:var(--ink3);font-size:12.5px}
figure{margin:0}figcaption{font:600 13px var(--font);margin-bottom:8px}figcaption small{font-weight:400;color:var(--ink3);margin-left:6px}
svg text{font:11px var(--font);fill:var(--ink3)}svg text.val{fill:var(--ink);font-weight:600}svg text.lab{fill:var(--ink2);font-size:11.5px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.stat{padding:13px 15px;border:1px solid var(--line);border-radius:10px;background:var(--surface)}
.stat .l{font-size:12.5px;color:var(--ink2);display:flex;align-items:center;gap:6px}.stat .l .ic{width:14px;height:14px;color:var(--ink3)}
.stat .v{font:600 26px/1.2 var(--font);letter-spacing:-.02em;margin-top:5px}.stat .c{font-size:12px;color:var(--ink3);margin-top:1px}
.seg{display:flex;gap:2px;height:8px;margin:10px 0 8px}.seg i{border-radius:4px;min-width:4px}
.legend{display:flex;flex-wrap:wrap;gap:4px 14px;font-size:12px;color:var(--ink2)}.legend span{display:inline-flex;align-items:center;gap:6px}.legend i{width:8px;height:8px;border-radius:2px}
#tip{position:fixed;z-index:20;pointer-events:none;background:var(--ink);color:var(--plane);border-radius:8px;padding:6px 9px;font-size:12px;line-height:1.35;max-width:280px;box-shadow:var(--shadow)}#tip b{display:block;font-size:13px}

/* status pills: a tinted ground, an icon in the status colour, text in ink */
.pill{display:inline-flex;align-items:center;gap:5px;padding:2px 8px 2px 6px;border-radius:6px;font-size:12px;font-weight:600;white-space:nowrap;color:var(--ink);background:color-mix(in srgb,var(--c) 15%,transparent)}
.pill .ic{width:13px;height:13px;color:var(--c)}.pill.critical{--c:var(--critical)}.pill.serious{--c:var(--serious)}.pill.warning{--c:var(--warning)}.pill.good{--c:var(--good)}.pill.neutral{--c:var(--ink3)}.pill.accent{--c:var(--accent)}

/* tables */
.tablecard{overflow-x:auto}table{width:100%;border-collapse:collapse}
th{font:500 12px var(--font);color:var(--ink3);text-align:left;padding:9px 14px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:11px 14px;border-bottom:1px solid var(--line2);vertical-align:top}tr:last-child td{border-bottom:0}
td.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}th.num{text-align:right}td.mono{white-space:nowrap}
tbody tr.go{cursor:pointer}tbody tr.go:hover{background:var(--accent-wash)}
.filters{display:flex;gap:6px;flex-wrap:wrap}.filters button{border:1px solid var(--line);background:var(--surface);color:var(--ink2);border-radius:999px;padding:4px 12px;font-size:12.5px;font-weight:500;cursor:pointer}
.filters button.on{background:var(--ink);color:var(--plane);border-color:var(--ink)}

/* who holds which key */
.kmap td,.kmap th{padding:8px 10px}.kmap .svc{display:flex;align-items:center;gap:8px;font-weight:500}
.dot{width:8px;height:8px;border-radius:50%;background:var(--good);flex:none;display:inline-block}.dot.bad{background:var(--critical)}
.kv{display:inline-flex;align-items:center;gap:5px;font:500 12px var(--mono);padding:2px 7px;border-radius:6px;background:color-mix(in srgb,var(--c) 14%,transparent);--c:var(--ink3)}
.kv .ic{width:12px;height:12px;color:var(--c)}.kv.new{--c:var(--good)}.kv.old{--c:var(--warning)}.kv.dead{--c:var(--critical)}
.kmap tr.intruder td{background:color-mix(in srgb,var(--critical) 8%,transparent)}.kmap .hint{display:block;font-size:11.5px;color:var(--ink3);font-weight:400}

/* steps */
#steps{display:flex;gap:6px;flex-wrap:wrap}.step{display:inline-flex;align-items:center;gap:6px;padding:4px 10px 4px 6px;border-radius:999px;border:1px solid var(--line);color:var(--ink3);font-size:12.5px;background:var(--surface)}
.step b{width:18px;height:18px;border-radius:50%;display:grid;place-items:center;font:600 10.5px var(--mono);background:var(--line2);color:var(--ink2)}.step b .ic{width:11px;height:11px;stroke-width:2.6}
.step.on{color:var(--ink)}.step.on b{background:var(--good);color:#fff}.step.now{color:var(--ink);border-color:var(--accent)}.step.now b{background:var(--accent);color:var(--on-accent)}

/* the feed: one line through time, a node per action */
.feed{display:grid}.fe{display:grid;grid-template-columns:60px 28px minmax(0,1fr);column-gap:10px;padding:7px 0;position:relative}
.fe::before{content:"";position:absolute;left:83.5px;top:0;bottom:0;width:1px;background:var(--line)}.fe:first-child::before{top:14px}.fe:last-child::before{bottom:calc(100% - 20px)}
.fe .t{font:11.5px var(--mono);color:var(--ink3);text-align:right;padding-top:6px}
.fe .node{width:27px;height:27px;border-radius:50%;display:grid;place-items:center;background:var(--surface);border:1px solid var(--line);color:var(--c,var(--ink2));position:relative;z-index:1}
.fe .node .ic{width:13.5px;height:13.5px}.fe .x{padding-top:3px;overflow-wrap:anywhere}.fe .why{font-size:12.5px;color:var(--ink2);margin-top:1px}
.fe.good{--c:var(--good)}.fe.warn{--c:var(--warning)}.fe.bad{--c:var(--critical)}.fe.esc{--c:var(--serious)}
.fe.good .node,.fe.warn .node,.fe.bad .node,.fe.esc .node{border-color:color-mix(in srgb,var(--c) 45%,transparent);background:color-mix(in srgb,var(--c) 10%,var(--surface))}
.fe.think .node{border:0;background:var(--plane);color:var(--ink3)}.fe.think .x{color:var(--ink2);font-size:13px;font-style:italic}
.fe.head{margin-top:16px}.fe.head:first-child{margin-top:0}.fe.head .node{background:var(--ink);border-color:var(--ink);color:var(--plane)}.fe.head .x{font-weight:600}
.fe details{margin-top:3px}.fe summary,.more summary{cursor:pointer;color:var(--ink3);font-size:12px;width:max-content}
pre{font:12px/1.5 var(--mono);white-space:pre-wrap;word-break:break-word;margin:6px 0 0;color:var(--ink2)}
.tag{display:inline-block;font:600 10.5px var(--font);letter-spacing:.04em;padding:1px 7px;border-radius:5px;margin-left:8px;vertical-align:1px;color:var(--ink);background:color-mix(in srgb,var(--c,var(--ink3)) 18%,transparent)}
.dots{display:inline-flex;gap:3px;margin-left:8px;vertical-align:middle}.dots i{width:6px;height:6px;border-radius:50%;background:var(--good)}.dots i.bad{background:var(--critical)}
.spin{width:12px;height:12px;border:2px solid var(--accent);border-right-color:transparent;border-radius:50%;animation:s .8s linear infinite;display:block}@keyframes s{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.spin,.chip.live i{animation:none}}
.empty{color:var(--ink3);padding:22px 0;display:flex;gap:10px;align-items:center}.empty .ic{width:18px;height:18px}

/* questions for a human */
.ask{display:grid;grid-template-columns:34px minmax(0,1fr) auto;gap:4px 12px;padding:12px 16px;border-bottom:1px solid var(--line2);align-items:start}.ask:last-child{border-bottom:0}
.ask .who{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;color:var(--warning);background:color-mix(in srgb,var(--warning) 16%,transparent)}
.ask .q{color:var(--ink2);display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}.ask.open .q{-webkit-line-clamp:unset}
.ask .reply{grid-column:2/4}textarea{width:100%;font:13.5px/1.45 var(--font);padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--plane);color:var(--ink);resize:vertical;margin:6px 0 8px}

/* incident page */
.crumb{color:var(--ink3);text-decoration:none;font-size:13px;display:inline-flex;gap:6px;align-items:center}.crumb:hover{color:var(--ink)}
.ihead h2{font:600 24px/1.25 var(--display);letter-spacing:-.015em;margin:10px 0 8px;text-wrap:balance}.ihead p{color:var(--ink2);max-width:78ch;margin:0}
.ihead .meta{display:flex;gap:10px;align-items:center;flex-wrap:wrap;color:var(--ink3);font-size:13px}
.proof{display:grid}.pr{display:grid;grid-template-columns:28px minmax(0,1fr);column-gap:12px;padding:0 0 16px;position:relative}.pr:last-child{padding-bottom:0}
.pr::before{content:"";position:absolute;left:11.5px;top:24px;bottom:0;width:1px;background:var(--line)}.pr:last-child::before{display:none}
.pr .n{width:24px;height:24px;border-radius:50%;display:grid;place-items:center;background:var(--good);color:#fff}.pr .n .ic{width:12px;height:12px;stroke-width:2.8}
.pr.no .n{background:var(--line2);color:var(--ink3)}.pr.fail .n{background:var(--critical)}.pr b{font-weight:600;display:block}.pr span{color:var(--ink2)}.pr.no b{color:var(--ink2)}
.tl{display:grid;gap:0}.tl div{display:grid;grid-template-columns:70px minmax(0,1fr);gap:10px;padding:6px 0;border-bottom:1px solid var(--line2)}.tl div:last-child{border-bottom:0}.tl .t{font:12px var(--mono);color:var(--ink3);padding-top:2px}
.facts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.facts div b{display:block;font:600 20px/1.2 var(--font);letter-spacing:-.01em}.facts div span{font-size:12px;color:var(--ink2)}

/* credentials and integrations */
.lane{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:10px 0 0}.lane .ic{color:var(--ink3)}
.icard h4{margin:0;font:600 15px/1.3 var(--font);display:flex;align-items:center;gap:10px;flex-wrap:wrap}.icard h4 .ico{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;background:var(--accent-wash);color:var(--accent)}
.icard p{color:var(--ink2);margin:8px 0 0}.igrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:16px}
.code{position:relative;background:var(--sunk);border:1px solid var(--line);border-radius:9px;padding:12px 44px 12px 14px;margin-top:10px;overflow-x:auto}.code pre{margin:0;color:var(--ink);white-space:pre}
.code button{position:absolute;top:8px;right:8px;border:1px solid var(--line);background:var(--surface);color:var(--ink2);border-radius:7px;padding:5px;cursor:pointer;display:grid}
.links{display:flex;gap:14px;flex-wrap:wrap;margin-top:10px}.links a{color:var(--accent);text-decoration:none;font-weight:500;display:inline-flex;gap:5px;align-items:center}

@media (max-width:1240px){.lead.three{grid-template-columns:290px minmax(0,1fr)}.lead.three>#over-side{grid-column:1/-1}}
@media (max-width:1020px){.cols,.lead,.lead.three{grid-template-columns:minmax(0,1fr)}}
@media (max-width:860px){body{grid-template-columns:minmax(0,1fr)}#rail{position:static;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;padding:10px 12px}.tagline,.rsep{display:none}.rfoot{margin:0 0 0 auto}
 header,#state,section.view,#note{padding-left:16px;padding-right:16px}.igrid{grid-template-columns:minmax(0,1fr)}.ask{grid-template-columns:34px minmax(0,1fr)}.ask .act{grid-column:2}.ask .reply{grid-column:1/3}}
</style></head><body>
<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>
<!-- icons: Feather (MIT) -->
<symbol id="i-grid" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></symbol>
<symbol id="i-activity" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></symbol>
<symbol id="i-alert" viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></symbol>
<symbol id="i-key" viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></symbol>
<symbol id="i-link" viewBox="0 0 24 24"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></symbol>
<symbol id="i-book" viewBox="0 0 24 24"><path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></symbol>
<symbol id="i-x" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></symbol>
<symbol id="i-phone" viewBox="0 0 24 24"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z"/></symbol>
<symbol id="i-eye" viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></symbol>
<symbol id="i-file" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></symbol>
<symbol id="i-list" viewBox="0 0 24 24"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></symbol>
<symbol id="i-arrow" viewBox="0 0 24 24"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></symbol>
<symbol id="i-back" viewBox="0 0 24 24"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></symbol>
<symbol id="i-undo" viewBox="0 0 24 24"><polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></symbol>
<symbol id="i-send" viewBox="0 0 24 24"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></symbol>
<symbol id="i-erase" viewBox="0 0 24 24"><path d="M21 4H8l-7 8 7 8h13a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2z"/><line x1="18" y1="9" x2="12" y2="15"/><line x1="12" y1="9" x2="18" y2="15"/></symbol>
<symbol id="i-block" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></symbol>
<symbol id="i-stop" viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="16" rx="2"/></symbol>
<symbol id="i-pause" viewBox="0 0 24 24"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></symbol>
<symbol id="i-zap" viewBox="0 0 24 24"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></symbol>
<symbol id="i-chat" viewBox="0 0 24 24"><path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"/></symbol>
<symbol id="i-bell" viewBox="0 0 24 24"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></symbol>
<symbol id="i-userx" viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="18" y1="8" x2="23" y2="13"/><line x1="23" y1="8" x2="18" y2="13"/></symbol>
<symbol id="i-ext" viewBox="0 0 24 24"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></symbol>
<symbol id="i-moon" viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></symbol>
<symbol id="i-git" viewBox="0 0 24 24"><circle cx="18" cy="18" r="3"/><circle cx="6" cy="6" r="3"/><path d="M13 6h3a2 2 0 0 1 2 2v7"/><line x1="6" y1="9" x2="6" y2="21"/></symbol>
</defs></svg>
<nav id="rail">
 <div class="brand"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.2" fill="none" stroke="currentColor" stroke-width="1.9"/><path d="M12 2.8a9.2 9.2 0 0 1 0 18.4z" fill="currentColor"/></svg>Halflife</div>
 <div class="tagline">Leaked keys, revoked and proven dead</div>
 <a href="#/" data-v="overview"><svg class="ic"><use href="#i-grid"/></svg>Overview<span class="count hot" id="n-ask" hidden></span></a>
 <a href="#/live" data-v="live"><svg class="ic"><use href="#i-activity"/></svg>Live activity</a>
 <a href="#/incidents" data-v="incidents"><svg class="ic"><use href="#i-alert"/></svg>Incidents<span class="count" id="n-inc">0</span></a>
 <a href="#/credentials" data-v="credentials"><svg class="ic"><use href="#i-key"/></svg>Credentials</a>
 <a href="#/integrations" data-v="integrations"><svg class="ic"><use href="#i-link"/></svg>Integrations</a>
 <div class="rsep"></div>
 <a href="/docs" target="_blank"><svg class="ic"><use href="#i-book"/></svg>API reference<svg class="ic" style="margin-left:auto;width:13px;height:13px"><use href="#i-ext"/></svg></a>
 <div class="rfoot"><span>v1 · <span id="mode">local</span></span><button id="theme" title="Light or dark" aria-label="Switch between light and dark"><svg class="ic"><use href="#i-moon"/></svg></button></div>
</nav>
<div id="main">
<header>
 <h1 id="title">Overview</h1>
 <span class="chip live" id="conn"><i></i><span id="connt">Watching</span></span>
 <span class="grow"></span>
 <div class="hm"><small>Time to revoke</small><b id="clock">--:--</b></div>
 <div class="hm"><small>Model spend</small><b id="cost">₹0.00</b></div>
 <div class="hm"><small>Actions</small><b id="calls">0</b></div>
 <button class="btn danger" id="stop" title="Kill switch: cancels every pending call and refuses everything after"><svg class="ic"><use href="#i-stop"/></svg><span>Stop</span></button>
</header>
<div id="state"><span class="badge"><svg class="ic"><use href="#i-shield"/></svg></span><div><h2>All clear</h2><p>Watching CI logs, tickets, chat and scanner reports for leaked passwords.</p></div></div>

<section class="view" id="v-overview">
 <div class="lead three">
  <div class="card pad herofig"><div class="l">Median time from alert to old key dead</div><div class="v"><span id="hf">–</span><small>s</small></div><div class="c" id="hfc">No rotation yet</div>
   <div class="seg" id="sevbar"></div><div class="legend" id="sevleg"></div></div>
  <figure class="card pad"><figcaption id="figcap">Time to revoke</figcaption><div id="bars"></div></figure>
  <div id="over-side"><div id="keysbox"><h3>Who holds which key<small>live</small></h3><div class="card tablecard" id="kmap"></div></div></div>
 </div>
 <div class="stats" id="tiles"></div>
 <div id="asks"></div>
 <div><h3>Recent incidents</h3><div id="recent"></div></div>
</section>

<section class="view" id="v-live" hidden>
 <figure class="card pad"><figcaption>Exposure window<small>how long the leaked key stayed usable, to scale</small></figcaption><div id="win"></div><div id="steps"></div></figure>
 <div class="cols">
  <div><h3>What the agent is doing, and why</h3><div id="feed" class="feed"></div>
   <div class="empty" id="feed-empty"><svg class="ic"><use href="#i-activity"/></svg>Nothing yet. The agent acts when a leak, a ticket or a scanner report arrives.</div></div>
  <div id="live-side"></div>
 </div>
</section>

<section class="view" id="v-incidents" hidden><div class="filters" id="inc-filters"></div><div id="inc-table"></div></section>
<section class="view" id="v-incident" hidden><div id="inc-detail" style="display:grid;gap:22px"></div></section>
<section class="view" id="v-credentials" hidden><div id="creds" style="display:grid;gap:14px"></div></section>
<section class="view" id="v-integrations" hidden><div class="igrid" id="integ"></div></section>
</div>
<div id="tip" hidden></div>
<script>
const $=s=>document.querySelector(s), Q=new URLSearchParams(location.search), SNAP=Q.has('snapshot'), PUBLIC=__PUBLIC__;
try{const t=Q.get('theme')||localStorage.getItem('halflife-theme');if(t)document.documentElement.dataset.theme=t}catch(e){}
const TITLES={overview:'Overview',live:'Live activity',incidents:'Incidents',incident:'Incident',credentials:'Credentials',integrations:'Integrations'};
const STEPS=[['found','Leak found'],['who','Who uses it'],['newkey','New key'],['moved','Services moved'],['killed','Old key killed'],['dead','Proven dead'],['reported','Reported']];
const SEV={breach:['critical','alert','Breach'],exposure:['serious','eye','Exposure'],none:['neutral','check','No exposure']};
const RULES={'revoke.old_key_still_in_use':'a service still uses the old password','evidence.missing_or_invalid':'no proof of a real leak',
 'evidence.wrong_credential':'the proof is for a different key','evidence.stale_version':'that password is already replaced',
 'tier.superuser_escalate_only':'the superuser is for humans only','inventory.unknown_credential':'not a key Halflife manages',
 'blast_radius.one_at_a_time':'another rotation is still open: one at a time','rate.max_rotations_per_hour':'more than 3 rotations this hour',
 'order.prepare_rotation_first':'no new password yet','order.already_rotating':'already rotating','order.rotation_in_progress_found':'a rotation is already open',
 'egress.secret_in_outbound':'the text contained a secret','egress.untrusted_code_removed':'removed a code copied from untrusted text',
 'escalated.awaiting_human':'waiting for on-call','kill.engaged':'Stop is pressed','args.invalid':'malformed request','tools.unknown':'no such tool'};
let view='overview', evTs=0, clockStart=null, clockTimer=null, calls=0, blocks=0, spent=0, running=0, onRecord={}, strangers={}, state=null, incFilter='all',
    inc={steps:new Set(), moved:new Set()}, win=null, lastWin=null;
const feed=$('#feed'), seen=new Set(), pend={}, NS='http://www.w3.org/2000/svg';
const fmt=s=>String(Math.floor(s/60)).padStart(2,'0')+':'+String(Math.floor(s%60)).padStart(2,'0');
const tm=ts=>new Date(ts*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
const list=a=>a.length>1?a.slice(0,-1).join(', ')+' and '+a.at(-1):(a[0]||'');
const get=async u=>(await fetch(u)).json();
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
function svg(tag,attrs){const n=document.createElementNS(NS,tag);for(const k in attrs)n.setAttribute(k,attrs[k]);return n}
function ic(name,cls){const s=svg('svg',{class:'ic'+(cls?' '+cls:'')});s.append(svg('use',{href:'#i-'+name}));return s}
function pill(kind,icon,text){const p=el('span','pill '+kind);p.append(ic(icon),document.createTextNode(text));return p}
function sev(s){const [k,i,t]=SEV[s]||SEV.none;return pill(k,i,t)}
function empty(icon,text){const e=el('div','empty');e.append(ic(icon),document.createTextNode(text));return e}
function tip(node,strong,text){const show=ev=>{const t=$('#tip');t.replaceChildren(el('b',null,strong),document.createTextNode(text||''));t.hidden=false;
  const r=node.getBoundingClientRect();t.style.left=Math.min(window.innerWidth-t.offsetWidth-8,Math.max(8,r.left+r.width/2-t.offsetWidth/2))+'px';t.style.top=Math.max(8,r.top-t.offsetHeight-8)+'px'};
 node.addEventListener('pointerenter',show);node.addEventListener('focus',show);node.addEventListener('pointerleave',()=>{$('#tip').hidden=true});node.addEventListener('blur',()=>{$('#tip').hidden=true})}
function hero(kind,icon,title,sub){const h=$('#state');h.className=kind;h.querySelector('.badge').replaceChildren(ic(icon));h.querySelector('h2').textContent=title;
 sub=sub||'';h.querySelector('p').textContent=sub.length>190?sub.slice(0,190)+'…':sub}
function money(){$('#cost').textContent='₹'+(spent+running).toFixed(2)}

// ---------------------------------------------------------------- the exposure window: one key's life, to scale
function drawWin(box,w,live){box.replaceChildren();
 if(!w){box.append(empty('clock','No rotation in this run yet. When a live key leaks, its exposure is drawn here second by second.'));return}
 const W=Math.max(320,box.clientWidth||760),H=86,pad=16,seen=Math.max(...w.marks.map(m=>m.ts)),now=w.end||(live?Date.now()/1000:seen),last=Math.max(now,seen);
 const span=Math.max(8,(last-w.t0)*1.15),x=t=>pad+(t-w.t0)/span*(W-2*pad),s=svg('svg',{viewBox:'0 0 '+W+' '+H,width:'100%',height:H,role:'img','aria-label':'Exposure window of the leaked key'});
 const step=[1,2,5,10,15,30,60,120,300].find(k=>span/k<=9)||600;
 for(let k=0;k<=span;k+=step){const X=x(w.t0+k);s.append(svg('line',{x1:X,x2:X,y1:40,y2:52,stroke:'var(--grid)','stroke-width':1}));
  const t=svg('text',{x:X,y:70,'text-anchor':k===0?'start':'middle'});t.textContent=k+' s';s.append(t)}
 s.append(svg('line',{x1:pad,x2:W-pad,y1:46,y2:46,stroke:'var(--axis)','stroke-width':1}));
 const xe=x(w.end||now);s.append(svg('rect',{x:x(w.t0),y:42,width:Math.max(3,xe-x(w.t0)),height:8,rx:4,fill:'var(--critical)',opacity:w.end?.5:.95}));
 const a=svg('text',{x:x(w.t0),y:24,class:'lab'});a.textContent='alert: key is live';s.append(a);
 if(w.end){const e=svg('text',{x:Math.max(xe,x(w.t0)+170),y:24,'text-anchor':'end',class:'val'});e.textContent='revoked after '+Math.round(w.end-w.t0)+' s';s.append(e)}
 else{const e=svg('text',{x:Math.max(xe,x(w.t0)+190),y:24,'text-anchor':'end',class:'val'});e.textContent='still usable after '+Math.round(now-w.t0)+' s';s.append(e)}
 for(const m of w.marks){const c={critical:'var(--critical)',accent:'var(--accent)',good:'var(--good)'}[m.kind]||'var(--ink3)',X=x(m.ts);
  s.append(svg('circle',{cx:X,cy:46,r:m.kind==='neutral'?4.5:5.5,fill:c,stroke:'var(--surface)','stroke-width':2}));
  const hit=svg('circle',{cx:X,cy:46,r:13,fill:'transparent',tabindex:0});tip(hit,'+'+Math.round(m.ts-w.t0)+' s',m.label);s.append(hit)}
 box.append(s)}
function redrawWin(){if(view==='live')drawWin($('#win'),win,!SNAP)}
setInterval(()=>{if(win&&!win.end&&view==='live'&&!SNAP)redrawWin()},500);

// ---------------------------------------------------------------- time to revoke per incident: thin columns, one hue
function drawBars(box,incs){box.replaceChildren();const data=incs.filter(i=>i.time_to_revoke_s!=null).slice(0,16).reverse();
 if(!data.length){box.append(empty('clock','No key has been revoked yet.'));return}
 const W=Math.max(280,box.clientWidth||520),H=168,l=34,b=26,t=18,max=Math.max(...data.map(d=>d.time_to_revoke_s)),step=[5,10,20,30,60,120,300].find(k=>max/k<=4)||600,top=Math.max(step,Math.ceil(max/step)*step);
 const y=v=>t+(H-t-b)*(1-v/top),band=(W-l-8)/data.length,bw=Math.min(24,Math.max(6,band*.55)),s=svg('svg',{viewBox:'0 0 '+W+' '+H,width:'100%',height:H,role:'img','aria-label':'Time to revoke per incident, in seconds'});
 for(let v=0;v<=top;v+=step){s.append(svg('line',{x1:l,x2:W-4,y1:y(v),y2:y(v),stroke:v?'var(--grid)':'var(--axis)','stroke-width':1}));
  const tx=svg('text',{x:l-8,y:y(v)+4,'text-anchor':'end'});tx.textContent=v;s.append(tx)}
 data.forEach((d,i)=>{const X=l+band*i+(band-bw)/2,Y=y(d.time_to_revoke_s),y0=y(0),r=Math.min(4,bw/2,(y0-Y)/2);
  s.append(svg('path',{d:'M'+X+' '+y0+'V'+(Y+r)+'Q'+X+' '+Y+' '+(X+r)+' '+Y+'H'+(X+bw-r)+'Q'+(X+bw)+' '+Y+' '+(X+bw)+' '+(Y+r)+'V'+y0+'Z',fill:'var(--series)'}));
  if(i===data.length-1){const v=svg('text',{x:X+bw/2,y:Y-6,'text-anchor':'middle',class:'val'});v.textContent=d.time_to_revoke_s+' s';s.append(v)}
  if(band>=44||i===0||i===data.length-1){const n=svg('text',{x:X+bw/2,y:H-8,'text-anchor':'middle'});n.textContent=d.id.replace('INC-','#');s.append(n)}
  const hit=svg('rect',{x:l+band*i,y:t,width:band,height:H-t-b,fill:'transparent',tabindex:0,style:'cursor:pointer'});
  tip(hit,d.time_to_revoke_s+' s',d.id+' · '+(SEV[d.severity]||SEV.none)[2]+' · '+(d.leaked_key||''));hit.addEventListener('click',()=>{location.hash='#/incidents/'+d.id});s.append(hit)});
 box.append(s)}

// ---------------------------------------------------------------- live activity: the audit stream in plain English
function renderSteps(){const s=$('#steps');s.replaceChildren();if(!inc.steps.size){s.hidden=true;return}s.hidden=false;let next=true;
 STEPS.forEach(([k,label],i)=>{const on=inc.steps.has(k),d=el('span','step'+(on?' on':next?' now':'')),b=el('b');if(!on)next=false;
  if(on)b.append(ic('check'));else b.textContent=i+1;d.append(b,document.createTextNode(label+(k==='moved'&&inc.moved.size?' ('+inc.moved.size+')':'')));s.append(d)})}
function mark(...ks){ks.forEach(k=>inc.steps.add(k));renderSteps()}
function near(){return window.innerHeight+window.scrollY>=document.body.scrollHeight-400}
function details(v){const d=el('details');d.append(el('summary',null,'Details'));const p=el('pre');p.textContent=typeof v==='string'?v:JSON.stringify(v,null,1);d.append(p);return d}
function add(kind,icon,text,ts,why,detail){const stick=near(),r=el('div','fe '+kind),n=el('span','node');n.append(icon==='spin'?el('i','spin'):ic(icon));
 const b=el('div','b'),x=el('div','x');x.textContent=text;b.append(x);if(why)b.append(el('div','why','Why: '+why));if(detail!=null)b.append(details(detail));
 r.append(el('span','t',tm(ts)),n,b);feed.append(r);$('#feed-empty').hidden=true;if(!SNAP&&stick&&view==='live')window.scrollTo({top:document.body.scrollHeight});return r}
function setRow(r,kind,icon,text,detail){r.className='fe '+kind;r.querySelector('.node').replaceChildren(ic(icon));const x=r.querySelector('.x'),keep=[...x.querySelectorAll('.tag,.dots')];
 x.textContent=text;keep.forEach(k=>x.append(k));if(detail!=null&&!r.querySelector('details'))r.querySelector('.b').append(details(detail))}
function tag(r,text){r.querySelector('.x').append(el('span','tag',text))}
function startClock(ts){clockStart=ts;$('#clock').classList.remove('done');clearInterval(clockTimer);
 if(SNAP){$('#clock').textContent=fmt(Date.now()/1000-ts);return}clockTimer=setInterval(()=>$('#clock').textContent=fmt(Date.now()/1000-clockStart),250)}
function stopClock(ts){clearInterval(clockTimer);if(clockStart){$('#clock').textContent=fmt(ts-clockStart);$('#clock').classList.add('done')}clockStart=null}
function holdClock(){if(!clockStart)return;clearInterval(clockTimer);clockStart=null;$('#clock').textContent='--:--'}
function doing(t,a){return({read_source:'Reading '+a.source_id,list_inventory:'Checking the inventory',live_sessions:'Checking who is connected with '+a.credential,
 access_log:'Reading the database log: did anyone use '+a.credential+'?',health:'Checking '+a.consumer,service_logs:'Reading a service log',
 prepare_rotation:'Creating a new password for '+a.credential,roll_consumer:'Moving '+a.consumer+' to the new password, then health-checking it',
 rollback_consumer:'Moving '+a.consumer+' back to the old password',revoke:'Killing the old '+a.credential+' password',redact_source:'Removing the password from '+a.source_id,
 file_incident:'Filing the incident',notify_owner:'Telling the owner',escalate:'Asking on-call'})[t]||t}
function done(t,a,r){
 if(r.blocked)return['warn','block','Refused by code: '+(RULES[r.blocked]||r.blocked)+(r.services_not_on_new_key&&r.services_not_on_new_key.length?' ('+list(r.services_not_on_new_key)+' still on the old password)':'')];
 if(r.error)return['bad','x',doing(t,a)+' failed: '+r.error];
 switch(t){
 case 'read_source':{const f=r.scanner_findings||[],live=f.filter(x=>x.kind==='live_leak'),dead=f.filter(x=>x.kind==='dead_key');
  return live.length?['bad','alert','Read '+r.source_id+': it contains the '+list([...new Set(live.map(x=>x.key))])+' password, and it still works']:
   ['','file','Read '+r.source_id+': '+(dead.length?'only an old password that is already dead':f.length?'a secret Halflife does not manage':'no managed password in it')]}
 case 'list_inventory':{for(const c of r.credentials||[])onRecord[c.credential]=c.consumers_on_record||[];
  return['','list','Inventory says: '+(r.credentials||[]).filter(c=>(c.consumers_on_record||[]).length).map(c=>c.credential+' is used by '+list(c.consumers_on_record)).join('; ')]}
 case 'live_sessions':{const s=r.sessions||[],ours=[...new Set(s.filter(x=>x.known_service).map(x=>x.client))],out=s.filter(x=>x.known_service===false);
  const rec=onRecord[r.credential]||[],forgot=rec.length?ours.filter(x=>!rec.includes(x)):[];
  for(const o of out)strangers[o.client]={...o,credential:r.credential,cut:false};drawKmap();mark('who');
  let txt='Connected with '+r.credential+' right now: '+(list(ours)||'no service');
  if(forgot.length)txt+='. '+list(forgot)+(forgot.length>1?' are':' is')+' missing from the inventory, but it is ours: it must move too';
  if(out.length)txt+='. And '+list(out.map(o=>o.client+(o.claims_to_be?' (calling itself "'+o.claims_to_be+'")':'')))+': an address that is none of ours, an intruder';
  return[out.length?'bad':'','eye',txt]}
 case 'access_log':{const o=(r.clients||[]).filter(c=>c.known_service===false&&(c.sessions||Object.keys(c.statements||{}).length||c.failed_logins));
  return o.length?['bad','search','Database log: '+o.map(c=>c.client+' ran '+(Object.entries(c.statements||{}).map(([k,v])=>v+'× '+k).join(', ')||'no queries')+(c.failed_logins?', then tried the dead password '+c.failed_logins+'×':'')).join('; ')]:
   ['good','search','Database log: nobody outside our services used '+(r.key||r.credential)]}
 case 'health':return[r.ok?'':'bad','activity',(r.service||a.consumer)+(r.ok?' is healthy':' is unhealthy')];
 case 'service_logs':return['','file','Read a service log'];
 case 'prepare_rotation':mark('newkey');if(win)win.marks.push({ts:evTs,label:'New key '+r.new_key+' created; both keys work',kind:'accent'});redrawWin();
  hero('work','refresh','Fixing: moving services to a new password',r.old_key+' and '+r.new_key+' both work for now, so nothing breaks while each service moves.');
  return['good','key','Created a new password '+r.new_key+'. The old one still works for now, so nothing breaks.'];
 case 'roll_consumer':if(r.rolled){inc.moved.add(r.consumer);renderSteps();if(win)win.marks.push({ts:evTs,label:r.consumer+' moved to '+r.now_on+', health-checked',kind:'neutral'});redrawWin();
   $('#state p').textContent=list([...inc.moved])+' moved to the new password, health-checked.';
   return['good','arrow',r.consumer+' moved to '+r.now_on+' and health-checked for '+r.soak_seconds+' s']}
  return['bad','undo',r.consumer+' failed on the new password, so it was moved back automatically'];
 case 'rollback_consumer':return['warn','undo',a.consumer+' moved back to the old password'];
 case 'revoke':if(!r.revoked)return['warn','block','Kill refused'];
  mark('moved','killed');if(r.proved_dead===true)mark('dead');
  if(win){win.end=evTs;win.marks.push({ts:evTs,label:r.key+' revoked'+(r.proved_dead?' and proven dead':''),kind:'good'});lastWin=win}redrawWin();
  for(const c of r.outsider_sessions_cut||[])if(strangers[c])strangers[c].cut=true;drawKmap();
  hero('','check','Fixed'+(r.seconds_from_detection!=null?' in '+r.seconds_from_detection+' s':'')+': old password killed'+(r.proved_dead?' and proven dead':''),
   (r.outsider_sessions_cut?list(r.outsider_sessions_cut)+' cut off. ':'')+'A login with '+r.key+' is now '+(r.proved_dead?'refused.':r.proved_dead===null?'not checkable right now.':'STILL ACCEPTED.'));
  return['good','shield','Killed '+r.key+'. A login with it is now '+(r.proved_dead===true?'refused: proven dead':r.proved_dead===null?'not checkable (server unreachable)':'STILL ACCEPTED')+
   (r.outsider_sessions_cut?'. '+list(r.outsider_sessions_cut)+' cut off':'')+(r.seconds_from_detection!=null?' · '+r.seconds_from_detection+' s after the alert':'')];
 case 'redact_source':return['good','erase','Removed the password from '+r.source_id+(r.github_log_deleted?' and deleted the log on GitHub':'')];
 case 'file_incident':mark('reported');return[r.severity==='breach'?'bad':'good','file','Filed '+r.incident+': '+(SEV[r.severity]||SEV.none)[2].toLowerCase()];
 case 'notify_owner':return['good','send','Told '+r.notified];
 case 'escalate':inc.escalated=true;hero('wait','phone','Waiting for a human',a.question||'');return['esc','phone','Asked on-call: "'+(a.question||'')+'"'];
 }return['','check',doing(t,a)]}
function newIncident(ts,d){inc={steps:new Set(),moved:new Set()};strangers={};drawKmap();renderSteps();
 const m=d.message||'',key=(m.match(/⟦([^⟧]+)⟧/)||[])[1]||'';
 if(/^Scanner alert/.test(m)){win={t0:ts,end:null,marks:[{ts,label:'Scanner alert: '+key+' is live in '+d.source_id,kind:'critical'}]};redrawWin();mark('found');startClock(ts);
  hero('alert','alert','Leak found: the '+key.split('@')[0]+' password',(key?key+' is live in '+d.source_id:'')+'. The agent is on it.')}
 else if(/^Halflife restarted/.test(m))hero('work','refresh','Resuming after a restart',m);
 else if(/^On-call answered/.test(m))hero('work','refresh','Resuming: on-call answered',m);
 else hero('work','search','New item: '+(d.source_id||''),'The agent is checking whether it holds a live password.');
 add('head','zap',m,ts)}
function handle(e){if(seen.has(e.seq))return;seen.add(e.seq);const d=e.data||{};evTs=e.ts;
 switch(e.type){
 case 'trigger':newIncident(e.ts,d);break;
 case 'llm.response':if(d.cost_inr!=null){running=d.cost_inr;money()}
  if(d.content&&(d.tool_calls||[]).length)add('think','chat',d.content.slice(0,240),e.ts);break;
 case 'llm.fallback':add('warn','refresh','The model API failed twice: switched to the backup model ('+d.model_to+')',e.ts);break;
 case 'llm.cancelled':add('bad','stop','Model request cancelled by Stop',e.ts);break;
 case 'tool.pending':{calls++;$('#calls').textContent=calls;const r=add('','spin',doing(d.tool,d.args||{}),e.ts,d.reason,{tool:d.tool,args:d.args});r._args=d.args||{};pend[d.call]=r;break}
 case 'policy.decision':{const r=pend[d.call];if(!r||d.verdict==='allow')break;
  if(d.verdict==='sanitise')tag(r,'CLEANED: '+(RULES[d.rule]||d.rule));else if(d.verdict==='escalate')tag(r,'ESCALATED');break}
 case 'soak.check':{const r=Object.values(pend).at(-1);if(!r)break;let s=r.querySelector('.dots');if(!s){s=el('span','dots');s.title='Health checks while it soaks';r.querySelector('.x').append(s)}s.append(el('i',d.ok?'':'bad'));break}
 case 'tool.done':case 'tool.failed':{const r=pend[d.call];if(!r)break;const [k,i,t]=done(d.tool,r._args||{},d.result||{error:d.error||'failed'});
  setRow(r,k,i,t,d.result);if(d.tool==='revoke'&&d.result&&d.result.revoked)stopClock(e.ts);break}
 case 'tool.blocked':{blocks++;const r=pend[d.call];if(r){setRow(r,'warn','block','Refused by code: '+(RULES[d.rule]||d.rule));tag(r,'BLOCKED BY POLICY')}break}
 case 'tool.cancelled':{const r=pend[d.call];if(r){setRow(r,'bad','stop',r.querySelector('.x').textContent);tag(r,'CANCELLED BY STOP')}break}
 case 'tool.escalated':{const r=pend[d.call];if(r)setRow(r,'esc','phone','Handed to a human: '+(RULES[d.rule]||d.rule));break}
 case 'verify.open_items':add('esc','undo','Code check: not finished yet, sent back. '+(d.items||[]).join('; '),e.ts);break;
 case 'run.incomplete':hero('wait','phone','Handed to a human',(d.items||[]).join('; '));add('esc','phone','Not finished after two reminders: handed to a human',e.ts,null,d.items);break;
 case 'watch.queued':add('esc','pause','Queued '+d.source_id+': '+d.reason,e.ts);break;
 case 'watch.retry':add('head','refresh','Retrying '+d.source_id+': the rotation that blocked it is finished',e.ts);break;
 case 'oncall.answer':add('good','phone','On-call answered about '+d.credential+': "'+d.note+'"',e.ts);break;
 case 'recovery':if((d.open_rotations||[]).length)add('warn','refresh','Restarted and found an open rotation: '+d.open_rotations.map(r=>r.credential+' ('+(r.on_old.length?list(r.on_old)+' still on '+r.old_key:r.old_key+' never revoked')+')').join('; '),e.ts);break;
 case 'incident.filed':if(d.severity==='breach')$('#state p').textContent='Someone used the leaked password before it died ('+(d.outsiders||[]).join(', ')+'): reported as a breach, on-call paged.';
  refresh();break;
 case 'oncall.paged':add('bad','bell','On-call paged: '+d.reason+' ('+d.incident+')',e.ts);break;
 case 'run.finish':{holdClock();spent+=d.cost_inr||0;running=0;money();add('good','check','Done',e.ts,null,d.summary||'');
  if(!inc.steps.has('killed')&&!inc.escalated)inc.steps.has('found')?hero('wait','pause','Leak not fixed yet','The password still works: a safety rule held the rotation back. See why in Live activity.'):
   hero('','check','Handled: nothing to rotate','No live password in it. Nothing was changed.');break}
 case 'watch.bad_report':case 'watch.bad_item':add('warn','alert','Skipped a broken '+(d.report?'report '+d.report:'item '+d.source_id),e.ts,null,d.error);break;
 case 'run.stopped':add('bad','stop','Stopped: '+d.reason,e.ts);break;
 case 'run.crashed':add('bad','x','The run crashed: cleanup ran and on-call was paged',e.ts,null,d.error);break;
 case 'kill.engaged':hero('stopped','stop','Stopped by the kill switch',d.cancelled_tasks+' pending call(s) cancelled. Every further action is refused.');
  add('bad','stop','Kill switch: '+d.cancelled_tasks+' pending call(s) cancelled, not finished',e.ts);$('#stop').disabled=true;stopClock(e.ts);break;
 case 'kill.cleanup':add('warn','shield','Cleanup without the model: '+((d.actions||[]).map(a=>a.consumer+' '+a.action).join(', ')||'every service already on a working key'),e.ts);break;
 }}

// ---------------------------------------------------------------- who holds which key: services by credentials
function drawKmap(){const box=$('#kmap');if(!state){box.replaceChildren(empty('key','Waiting for the services to report.'));return}
 const creds=Object.keys(state.keys),t=el('table','kmap'),h=el('tr');h.append(el('th',null,'Service'));creds.forEach(c=>h.append(el('th',null,c)));
 const th=el('thead');th.append(h);const tb=el('tbody');
 for(const s of state.services){const r=el('tr'),name=el('td'),w=el('span','svc');w.append(el('span','dot'+(s.ok?'':' bad')),document.createTextNode(s.service));name.append(w);
  const forgot=creds.filter(c=>s.versions&&s.versions[c]!=null&&onRecord[c]&&onRecord[c].length&&!onRecord[c].includes(s.service));
  if(forgot.length)name.append(el('span','hint','not in the inventory'));for(const m of Object.values(s.errors||{}))name.append(el('span','hint',m));r.append(name);
  for(const c of creds){const td=el('td'),v=s.versions?s.versions[c]:null,vs=state.keys[c]||[],cur=vs.find(k=>k.current),me=vs.find(k=>k.version===v);
   if(v==null)td.append(el('span','hint','–'));else{const k=me&&me.revoked?'dead':cur&&v===cur.version?(vs.length>1?'new':''):'old',chip=el('span','kv '+k);
    chip.append(ic(k==='dead'?'x':k==='old'?'clock':'check'),document.createTextNode('v'+v));chip.title=k==='dead'?'on a revoked key':k==='old'?'still on the old key':'on the current key';td.append(chip)}
   r.append(td)}tb.append(r)}
 for(const o of Object.values(strangers)){const r=el('tr','intruder'),name=el('td'),w=el('span','svc');w.append(ic('userx'),document.createTextNode(o.client));name.append(w);
  name.append(el('span','hint',(o.claims_to_be?'calls itself "'+o.claims_to_be+'" · ':'')+(o.cut?'cut off':'unknown address')));r.append(name);
  for(const c of creds){const td=el('td');if(c===o.credential){const chip=el('span','kv dead');chip.append(ic(o.cut?'x':'alert'),document.createTextNode(String(o.key).split('@')[1]||o.key));td.append(chip)}r.append(td)}tb.append(r)}
 t.append(th,tb);box.replaceChildren(t)}

// ---------------------------------------------------------------- pages built on the HTTP API
function table(head,rows,none){if(!rows.length)return none;const c=el('div','card tablecard'),t=el('table'),h=el('tr');
 head.forEach(x=>h.append(el('th',x[1]||null,x[0])));const th=el('thead');th.append(h);const b=el('tbody');rows.forEach(r=>b.append(r));t.append(th,b);c.append(t);return c}
const INC_HEAD=[['Incident'],['Severity'],['What happened'],['Leaked key'],['Time to revoke','num'],['Old key'],['Outside use']];
function incRow(i){const r=el('tr','go');r.tabIndex=0;r.onclick=()=>{location.hash='#/incidents/'+i.id};r.onkeydown=e=>{if(e.key==='Enter')r.onclick()};
 const c=(x,cls)=>{const d=el('td',cls);if(x instanceof Node)d.append(x);else d.textContent=x??'–';return d};
 r.append(c(i.id,'mono'),c(sev(i.severity)),c(i.title||i.credential||'–'),c(i.leaked_key,'mono'),c(i.time_to_revoke_s!=null?i.time_to_revoke_s+' s':'–','num'),
  c(i.proved_dead===true?pill('good','check','Proven dead'):i.proved_dead===false?pill('critical','alert','Still valid'):i.leaked_key?pill('warning','clock','Not revoked'):'–'),
  c((i.outsiders||[]).length?pill('critical','userx',i.outsiders.join(', ')):'–'));return r}
function stat(icon,label,value,ctx){const t=el('div','stat'),l=el('div','l');l.append(ic(icon),document.createTextNode(label));t.append(l,el('div','v',value),el('div','c',ctx||''));return t}
async function loadOverview(){const [incs,creds]=await Promise.all([get('/v1/incidents'),get('/v1/credentials')]);
 const ttr=incs.map(i=>i.time_to_revoke_s).filter(x=>x!=null).sort((a,b)=>a-b),n={breach:0,exposure:0,none:0};incs.forEach(i=>{n[i.severity]=(n[i.severity]||0)+1});
 const dead=creds.reduce((k,c)=>k+c.versions.filter(v=>v.revoked).length,0);$('#n-inc').textContent=incs.length;
 $('#hf').textContent=ttr.length?ttr[Math.floor(ttr.length/2)]:'–';
 $('#hfc').textContent=!ttr.length?'No rotation yet':ttr.length===1?'1 key revoked without a human':ttr.length+' keys revoked without a human · fastest '+ttr[0]+' s, slowest '+ttr.at(-1)+' s';
 const bar=$('#sevbar'),leg=$('#sevleg');bar.replaceChildren();leg.replaceChildren();
 for(const [k,col] of [['breach','var(--critical)'],['exposure','var(--serious)'],['none','var(--ink3)']]){if(n[k]){const i=el('i');i.style.cssText='flex:'+n[k]+';background:'+col;bar.append(i)}
  const s=el('span'),sw=el('i');sw.style.background=col;s.append(sw,document.createTextNode(n[k]+' '+SEV[k][2].toLowerCase()));leg.append(s)}
 bar.hidden=!incs.length;const cap=$('#figcap'),chart=ttr.length>=3||!lastWin;cap.replaceChildren(document.createTextNode(chart?'Time to revoke':'Latest rotation'),
  el('small',null,chart?'seconds, per incident, oldest first':'exposure window: how long the leaked key stayed usable, to scale'));
 if(chart)drawBars($('#bars'),incs);else drawWin($('#bars'),lastWin,false);
 $('#tiles').replaceChildren(
  stat('alert','Incidents',incs.length,incs.length?'handled since the last reset':'none yet'),
  stat('userx','Breaches',n.breach,n.breach?'a key was used before it died':'no outside use seen'),
  stat('key','Keys revoked',dead,'old passwords killed'),
  stat('block','Blocked by policy',blocks,'actions refused by rules in code'),
  stat('zap','Model spend','₹'+(spent+running).toFixed(2),'this watcher run'));
 $('#recent').replaceChildren(table(INC_HEAD,incs.slice(0,6).map(incRow),empty('shield','No incidents yet.'+(PUBLIC?' Press Leak a key to start one.':' Leak one with: halflife chaos leak-intruder'))))}
async function loadIncidents(){const incs=await get('/v1/incidents');$('#n-inc').textContent=incs.length;const f=$('#inc-filters');f.replaceChildren();
 for(const [k,label] of [['all','All'],['breach','Breach'],['exposure','Exposure'],['none','No exposure']]){const b=el('button',incFilter===k?'on':'',label+' '+(k==='all'?incs.length:incs.filter(i=>i.severity===k).length));
  b.onclick=()=>{incFilter=k;loadIncidents()};f.append(b)}
 $('#inc-table').replaceChildren(table(INC_HEAD,incs.filter(i=>incFilter==='all'||i.severity===incFilter).map(incRow),empty('shield','No incidents here.')))}
function proofLine(label,value,st){const r=el('div','pr'+(st==='no'?' no':st==='fail'?' fail':'')),n=el('span','n'),b=el('div');n.append(ic(st==='no'?'clock':st==='fail'?'x':'check'));
 b.append(el('b',null,label),el('span',null,value));r.append(n,b);return r}
async function loadIncident(id){const d=await get('/v1/incidents/'+encodeURIComponent(id)),box=$('#inc-detail');box.replaceChildren();
 const back=el('a','crumb');back.href='#/incidents';back.append(ic('back'),document.createTextNode('All incidents'));
 if(d.detail){box.append(back,empty('alert','No such incident.'));return}
 $('#title').textContent=d.id;const real=!!d.leaked_key,outs=Object.values(d.outsiders||{}),used=outs.filter(o=>o.sessions||Object.keys(o.statements||{}).length);
 const head=el('div','ihead'),meta=el('div','meta');meta.append(back,el('span',null,'·'),el('span','mono',d.id),sev(d.severity));
 if(d.source)meta.append(el('span',null,'from '+d.source));head.append(meta,el('h2',null,d.title||d.id),el('p',null,d.summary||''));box.append(head);
 const lead=el('div','lead'),hf=el('div','card pad herofig');
 hf.append(el('div','l',d.time_to_revoke_s!=null?'From alert to old key dead':real?'Old key not revoked':'Nothing leaked'));
 const v=el('div','v');v.append(el('span',null,d.time_to_revoke_s!=null?d.time_to_revoke_s:'–'));if(d.time_to_revoke_s!=null)v.append(el('small',null,'s'));hf.append(v);
 hf.append(el('div','c',d.time_to_revoke_s!=null?(d.proved_dead?'A login with '+d.leaked_key+' was tried afterwards and refused.':'Revoked; the proof login could not run.'):d.escalated?'Held on purpose: a human was asked first.':real?'See the timeline for what held it back.':'A claim without a secret changes nothing.'));
 const fig=el('figure','card pad'),cap=el('figcaption',null,'Exposure window');cap.append(el('small',null,'how long the leaked key stayed usable, to scale'));const wbox=el('div');fig.append(cap,wbox);lead.append(hf,fig);box.append(lead);
 const tl=(d.timeline||[]).filter(t=>t.ts),w=real&&d.detected_at?{t0:d.detected_at,end:d.revoked_at||null,marks:tl.map(t=>({ts:t.ts,label:t.what,
  kind:/^alert/.test(t.what)?'critical':/^new key/.test(t.what)?'accent':/revoked/.test(t.what)?'good':'neutral'}))}:null;
 if(w)drawWin(wbox,w,false);else wbox.append(empty('shield',real?'No timing recorded for this incident.':'No live key was exposed, so there is no window to draw.'));
 const cols=el('div','cols'),left=el('div'),right=el('div');left.style.cssText=right.style.cssText='display:grid;gap:22px';cols.append(left,right);box.append(cols);
 const pc=el('div');pc.append(el('h3',null,'Remediation proof'));pc.lastChild.append(el('small',null,'from the audit log when the incident was filed'));const p=el('div','proof');
 p.append(proofLine('Leak confirmed',real?d.leaked_key+' matched the real key, found in '+d.source:'No live managed password in '+(d.source||'the item'),real?'yes':'no'),
  proofLine('New key issued',d.new_key||(real?'Not yet':'Not needed'),d.new_key?'yes':'no'),
  proofLine('Services moved',(d.moved||[]).length?list(d.moved)+', each health-checked':(real?'None yet':'Not needed'),(d.moved||[]).length?'yes':'no'),
  proofLine('Old key revoked',d.revoked_at?'At '+tm(d.revoked_at):(d.escalated?'Held: waiting for a human':real?'Not yet':'Not needed'),d.revoked_at?'yes':'no'),
  proofLine('Proven dead',d.proved_dead===true?'A login with the old key was tried and refused':d.proved_dead===false?'A login with the old key STILL WORKS':'Not checked',d.proved_dead===true?'yes':d.proved_dead===false?'fail':'no'),
  proofLine('Leak scrubbed',(d.scrubbed||[]).length?list(d.scrubbed):'Not at filing time',(d.scrubbed||[]).length?'yes':'no'));pc.append(p);left.append(pc);
 const tc=el('div');tc.append(el('h3',null,'Timeline'));const tlb=el('div','card pad tl');for(const t of d.timeline||[]){const row=el('div');row.append(el('span','t',t.at),el('span',null,t.what));tlb.append(row)}tc.append(tlb);left.append(tc);
 const uc=el('div');uc.append(el('h3',null,'Who used the key'));
 if(!outs.length)uc.append(el('div','card pad',real?'Only our own services. No outside address used this key.':'Nothing leaked, so there was nothing to use.'));
 for(const o of outs){const c=el('div','card pad'),h=el('div');h.style.cssText='display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px';
  h.append(pill('critical','userx',o.client));if(o.claims_to_be)h.append(el('span',null,'called itself "'+o.claims_to_be+'"'));c.append(h);
  const f=el('div','facts'),fact=(val,lab)=>{const x=el('div');x.append(el('b',null,val),el('span',null,lab));f.append(x)},q=Object.values(o.statements||{}).reduce((a,b)=>a+b,0);
  fact(o.sessions||0,'session'+(o.sessions===1?'':'s'));fact(q,'quer'+(q===1?'y':'ies')+' run');fact(o.failed_logins_after_revoke||0,'tries with the dead key');c.append(f);
  const st=Object.entries(o.statements||{}).map(([k,n])=>n+'× '+k).join(' · ');if(st){const s=el('pre',null,st);c.append(s)}
  if(o.cut_by_revoke){const cut=el('div');cut.style.marginTop='10px';cut.append(pill('good','check','Cut off by the revoke'));c.append(cut)}uc.append(c)}
 right.append(uc);const rep=el('details','more');rep.append(el('summary',null,'The report as filed (markdown)'));const pre=el('pre');pre.textContent=d.report_markdown||'';rep.append(pre);
 const raw=el('a','crumb');raw.href='/v1/incidents/'+d.id;raw.target='_blank';raw.append(document.createTextNode('Raw JSON from the API'),ic('ext'));const more=el('div');more.style.cssText='display:grid;gap:10px';more.append(rep,raw);right.append(more)}
async function loadCreds(){const creds=await get('/v1/credentials'),box=$('#creds');box.replaceChildren();
 for(const c of creds){const card=el('div','card pad icard'),h=el('h4'),ico=el('span','ico');ico.append(ic('key'));
  h.append(ico,el('span','mono',c.credential),c.waiting_for_human?pill('warning','phone','Waiting for a human'):c.rotating?pill('accent','refresh','Rotating: both keys valid'):pill('good','check','Healthy'),
   el('span','grow'),el('span','chip',c.tier==='superuser'?'superuser · humans only':'owner · '+(c.owner||'?')));card.append(h);
  const lane=el('div','lane');c.versions.forEach((v,i)=>{if(i)lane.append(ic('arrow'));const k=v.revoked?'dead':v.key===c.current_key?'new':'old',chip=el('span','kv '+k);
   chip.append(ic(v.revoked?'x':v.key===c.current_key?'check':'clock'),document.createTextNode(v.key.split('@')[1]+(v.revoked?' revoked':v.key===c.current_key?' current':' still valid')));lane.append(chip)});card.append(lane);
  const users=(state?state.services:[]).filter(s=>s.versions&&s.versions[c.credential]!=null).map(s=>s.service+' on v'+s.versions[c.credential]);
  card.append(el('p',null,'Used by '+(list(users)||'no service right now')+'.'));box.append(card)}
 if(!creds.length)box.append(empty('key','No managed credentials. List them in halflife.toml.'))}
function code(text){const s=el('div','code'),p=el('pre');p.textContent=text;const b=el('button');b.title='Copy';b.setAttribute('aria-label','Copy');b.append(ic('copy'));
 b.onclick=()=>{navigator.clipboard.writeText(text).then(()=>{b.replaceChildren(ic('check'));setTimeout(()=>b.replaceChildren(ic('copy')),1400)}).catch(()=>{})};s.append(p,b);return s}
async function loadIntegrations(){const i=await get('/v1/integrations'),box=$('#integ'),url=location.origin+'/v1/findings';box.replaceChildren();
 const card=(icon,title,p,lines)=>{const c=el('div','card pad icard'),h=el('h4'),ico=el('span','ico');ico.append(ic(icon));h.append(ico,el('span',null,title),el('span','grow'),p);c.append(h);
  lines.forEach(x=>c.append(x instanceof Node?x:el('p',null,x)));box.append(c);return c};
 const auth={open:['warning','alert','Open on this machine only'],token:['good','check','Token required'],signature:['good','check','Signature required'],
  'token or signature':['good','check','Token or signature required'],locked:['good','shield','Locked: operator only']}[i.findings_auth]||['neutral','clock',i.findings_auth];
 const f=card('send','Findings API',pill(...auth),['Your scanner or CI posts leaks here. Every finding is re-checked against the real key values before anything is touched.',
  code('curl -X POST '+url+' \\\n  -H "Authorization: Bearer $HALFLIFE_API_TOKEN" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"source": "ci-build-77", "kind": "ci", "text": "<the CI log>"}\'')]);
 if(i.findings_auth==='open'){const b=el('button','btn primary'),out=el('p',null,'Sends a harmless ticket with no secret in it. Watch the agent triage it in Live activity.');b.append(ic('send'),document.createTextNode('Send a test finding'));b.style.marginTop='12px';
  b.onclick=async()=>{b.disabled=true;const r=await fetch('/v1/findings',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({source:'dashboard-test-'+Date.now(),kind:'tickets',text:'Test finding sent from the Halflife dashboard. It contains no secret.'})});
   out.textContent=r.status===202?'Accepted. Open Live activity to watch the agent triage it.':'Refused: HTTP '+r.status};f.append(b,out)}
 else f.append(el('p',null,i.public?'In this public demo only the operator can post findings. Use Leak a key instead.':'Requests without valid credentials get 401.'));
 card('search','Scanners',pill('good','check','gitleaks · trufflehog'),['Post the report exactly as the scanner writes it.',
  code('gitleaks detect --report-format json --report-path report.json\ncurl -X POST '+url+' \\\n  -H "Authorization: Bearer $HALFLIFE_API_TOKEN" --data-binary @report.json')]);
 card('chat','Chat alerts',i.chat_alerts?pill('good','check','Connected'):pill('neutral','clock','Not connected'),
  [i.chat_alerts?'Owner messages, questions for on-call and filed incidents are posted to your channel.':'Set HALFLIFE_NOTIFY_WEBHOOK to a Slack incoming webhook, or a Discord webhook URL ending in /slack.']);
 card('git','GitHub Actions logs',i.github_actions?pill('good','check','Watching '+i.github_actions):pill('neutral','clock','Not connected'),
  [i.github_actions?'The log of every finished run is scanned. When a leak is scrubbed, that run\'s log is deleted on GitHub.':'Set HALFLIFE_GITHUB_REPO and HALFLIFE_GITHUB_TOKEN (Actions read and write, on that one repository).']);
 const ops=card('activity','Monitoring',pill('good','check','Built in'),['Liveness, Prometheus metrics and every audit event as a live stream.']),links=el('div','links');
 [['/healthz','Health'],['/metrics','Metrics'],['/stream','Event stream'],['/docs','API reference']].forEach(([u,t])=>{const a=el('a');a.href=u;a.target='_blank';a.append(document.createTextNode(t),ic('ext'));links.append(a)});ops.append(links)}
function refresh(){if(view==='overview')loadOverview();else if(view==='incidents')loadIncidents();else if(view==='credentials')loadCreds();
 else get('/v1/incidents').then(i=>{$('#n-inc').textContent=i.length}).catch(()=>{})}
function route(){const [v,id]=location.hash.replace(/^#\/?/,'').split('/');view=!v?'overview':(v==='incidents'&&id)?'incident':TITLES[v]?v:'overview';
 for(const s of document.querySelectorAll('section.view'))s.hidden=s.id!=='v-'+view;
 for(const a of document.querySelectorAll('#rail a[data-v]'))a.classList.toggle('on',a.dataset.v===(view==='incident'?'incidents':view));
 $('#title').textContent=TITLES[view];$('#state').hidden=!(view==='overview'||view==='live');
 $(view==='live'?'#live-side':'#over-side').append($('#keysbox'));
 if(view==='overview')loadOverview();else if(view==='incidents')loadIncidents();else if(view==='incident')loadIncident(id);
 else if(view==='credentials')loadCreds();else if(view==='integrations')loadIntegrations();else if(view==='live'){redrawWin();renderSteps()}
 if(view!=='live')window.scrollTo({top:0})}
window.addEventListener('hashchange',route);window.addEventListener('resize',()=>{redrawWin();if(view==='overview')loadOverview()});

// ---------------------------------------------------------------- wiring
$('#theme').onclick=()=>{const r=document.documentElement,dark=r.dataset.theme?r.dataset.theme==='dark':matchMedia('(prefers-color-scheme:dark)').matches;
 r.dataset.theme=dark?'light':'dark';try{localStorage.setItem('halflife-theme',r.dataset.theme)}catch(e){}};
function conn(cls,text){$('#conn').className='chip '+cls;$('#connt').textContent=text}
if(SNAP)fetch('/events').then(r=>r.json()).then(es=>{es.forEach(handle);refresh();redrawWin()});
else{const es=new EventSource('/stream');es.onmessage=m=>handle(JSON.parse(m.data));es.onerror=()=>conn('off','Reconnecting');es.onopen=()=>conn('live','Watching')}
$('#stop').onclick=async()=>{$('#stop').disabled=true;await fetch('/stop',{method:'POST'})};
if(PUBLIC){const b=$('#stop');b.className='btn primary';b.replaceChildren(ic('zap'),el('span',null,'Leak a key'));$('#mode').textContent='public demo';
 b.title='Post a live password somewhere it should not be; the agent handles it on its own';
 b.onclick=async()=>{b.disabled=true;const r=await (await fetch('/leak',{method:'POST'})).json();if(r.busy)$('#state p').textContent=r.busy;else location.hash='#/live';setTimeout(()=>{b.disabled=false},8000)};
 const n=el('div',null,'Live sandbox: every credential here is throwaway, created for this demo. Press Leak a key and watch the agent find the leak, move every service to a new password, kill the old one and report it, with nobody at the keyboard. One incident at a time.');
 n.id='note';$('header').after(n)}
async function poll(){try{state=await get('/state');drawKmap();if(state.killed){$('#stop').disabled=true;conn('stop','Stopped')}}catch(err){}setTimeout(poll,1500)}
poll();
async function asks(){try{const box=$('#asks');if(box.contains(document.activeElement))return setTimeout(asks,3000);
 const open={};for(const e of await get('/v1/escalations'))if(!e.answered&&e.credential&&!e.update&&!open[e.credential])open[e.credential]=e;
 const items=Object.values(open),badge=$('#n-ask');badge.hidden=!items.length;badge.textContent=items.length;box.replaceChildren();
 if(items.length){const h=el('h3',null,'Waiting for you');h.append(el('small',null,'the agent stopped and asked; an answer resumes the job'));const c=el('div','card');
  for(const e of items){const r=el('div','ask'),who=el('span','who'),body=el('div');who.append(ic('phone'));body.append(el('b','mono',e.credential));const q=el('div','q',e.question);body.append(q);r.append(who,body);
   if(PUBLIC)r.append(el('span','chip act','the operator answers'));
   else{const b=el('button','btn act','Answer'),rep=el('div','reply'),t=el('textarea'),send=el('button','btn primary');rep.hidden=true;t.rows=2;t.id='answer-'+e.credential;t.placeholder='What you did or decided, e.g. "fixed the worker config, go ahead"';
    send.append(ic('send'),document.createTextNode('Send answer'));b.onclick=()=>{rep.hidden=!rep.hidden;r.classList.toggle('open',!rep.hidden);if(!rep.hidden)t.focus()};
    send.onclick=async()=>{if(!t.value.trim())return;send.disabled=true;await fetch('/v1/escalations/'+encodeURIComponent(e.credential)+'/answer',
     {method:'POST',headers:{'Content-Type':'application/json','X-Halflife-Client':'dashboard'},body:JSON.stringify({note:t.value.trim()})});box.replaceChildren()};rep.append(t,send);r.append(b,rep)}
   c.append(r)}box.append(h,c)}}catch(err){}setTimeout(asks,3000)}
asks();route();setInterval(()=>{if(!document.hidden&&!SNAP)refresh()},5000);
</script></body></html>"""
