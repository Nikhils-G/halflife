"""Live monitor: what the agent is doing right now and why, with a STOP button that pulls the kill switch.

Served on http://127.0.0.1:8808 while `halflife demo` runs. It reads the same hash-chained event
stream that is the audit trail, so the screen and the record can't disagree.
"""
import asyncio
import json

import httpx
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from . import sandbox


def create_app(rt_holder: dict, leak=None) -> FastAPI:
    """rt_holder["rt"] is the live Runtime; it can change between runs.

    leak, when given, makes this the public demo: visitors get a "Leak a key" button that calls it, and no STOP.
    """
    app = FastAPI()
    http = httpx.AsyncClient(timeout=3)

    @app.get("/", response_class=HTMLResponse)
    async def page():
        return PAGE.replace("__PUBLIC__", "true" if leak else "false")

    @app.post("/leak")
    async def leak_a_key():
        if not leak:
            return JSONResponse({"error": "only in the public demo"}, status_code=404)
        return leak()

    @app.get("/stream")
    async def stream():
        rt = rt_holder["rt"]
        q: asyncio.Queue = asyncio.Queue()
        rt.log.subscribers.add(q)  # subscribe first, then send the backlog; the page drops duplicates by seq

        async def gen():
            try:
                if rt.log.path.exists():
                    for line in rt.log.path.read_text().splitlines():
                        yield f"data: {line}\n\n"
                while True:
                    try:
                        e = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"data: {json.dumps(e)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
            finally:
                rt.log.subscribers.discard(q)

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/events")
    async def events():
        """The whole run so far, in one response (snapshot mode, and for viewing a finished run)."""
        rt = rt_holder["rt"]
        lines = rt.log.path.read_text().splitlines() if rt.log.path.exists() else []
        return [json.loads(line) for line in lines]

    @app.get("/state")
    async def state():
        rt = rt_holder["rt"]
        services = []
        for name, port in sandbox.SERVICES.items():
            try:
                services.append((await http.get(f"http://127.0.0.1:{port}/health")).json())
            except Exception as e:
                services.append({"service": name, "ok": False, "versions": {}, "errors": {"http": str(e)[:80]}})
        keys = {}
        for cred in sandbox.CREDENTIALS:
            cur = rt.store.current_version(cred)
            keys[cred] = [{"version": v, "revoked": bool(rt.store.read(cred, v).get("revoked")), "current": v == cur}
                          for v in range(1, cur + 1)]
        return {"services": services, "keys": keys, "killed": rt.kill.killed}

    @app.post("/stop")
    async def stop():
        if leak:  # the public demo is stopped by its operator (systemctl), not by visitors
            return JSONResponse({"error": "STOP is disabled in the public demo"}, status_code=403)
        rt = rt_holder["rt"]
        if rt.kill.killed:
            return {"stopped": True, "already": True}
        n = rt.kill.stop("operator pressed STOP")
        rt.log.emit("kill.engaged", cancelled_tasks=n, reason=rt.kill.reason)
        return {"stopped": True, "cancelled_tasks": n}

    return app


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Halflife Monitor</title><style>
:root{--bg:#f6f5f2;--fg:#191917;--mut:#6d6a63;--line:#dedbd3;--panel:#fff;--ok:#1f8a4c;--old:#b7791f;--bad:#c53030;--dead:#9a968c;--accent:#2b5bd7;--esc:#a35d00}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#121211;--fg:#ecebe7;--mut:#a3a097;--line:#2e2d2a;--panel:#1b1b19;--dead:#5f5c55}}
:root[data-theme=dark]{--bg:#121211;--fg:#ecebe7;--mut:#a3a097;--line:#2e2d2a;--panel:#1b1b19;--dead:#5f5c55}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 ui-sans-serif,system-ui,-apple-system,sans-serif}
header{position:sticky;top:0;z-index:2;background:var(--bg);border-bottom:1px solid var(--line);padding:12px 16px;display:flex;flex-wrap:wrap;gap:12px 24px;align-items:center}
.brand b{font-size:17px;letter-spacing:.02em}.brand span{color:var(--mut);margin-left:8px}
.metric{display:flex;flex-direction:column}.metric small{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
.metric strong{font-variant-numeric:tabular-nums;font-size:20px}#clock.done{color:var(--ok)}
#status{padding:2px 10px;border-radius:999px;border:1px solid var(--line);font-size:12px}
#stop{margin-left:auto;background:var(--bad);color:#fff;border:0;border-radius:8px;padding:10px 22px;font-weight:700;font-size:15px;cursor:pointer;letter-spacing:.04em}
#stop:disabled{background:var(--dead);cursor:default}
main{display:grid;grid-template-columns:300px 1fr;gap:16px;padding:16px;max-width:1300px;margin:auto}
@media (max-width:820px){main{grid-template-columns:1fr}}
h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut);margin:0 0 8px}
.svc{border-top:1px solid var(--line);padding:8px 0}.svc .n{display:flex;align-items:center;gap:8px;font-weight:600}
.dot{width:9px;height:9px;border-radius:50%;background:var(--ok)}.dot.bad{background:var(--bad)}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}.chip{font:12px ui-monospace,monospace;padding:2px 8px;border-radius:6px;border:1px solid var(--line)}
.k-new{border-color:var(--ok);color:var(--ok)}.k-old{border-color:var(--old);color:var(--old)}.k-dead{color:var(--dead);text-decoration:line-through}
.err{color:var(--bad);font-size:12px;margin-top:4px}
#tape{display:flex;flex-direction:column;gap:6px}
.row{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:8px;padding:8px 12px}
.row .h{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}.row .t{color:var(--mut);font-variant-numeric:tabular-nums;font-size:12px}
.row code{font:13px ui-monospace,monospace}.why{color:var(--mut);margin-top:2px}.res{font:12px ui-monospace,monospace;color:var(--mut);margin-top:4px;white-space:pre-wrap;word-break:break-word}
.pending{border-left-color:var(--accent)}.done{border-left-color:var(--ok)}.failed{border-left-color:var(--bad)}
.blocked{border-left-color:var(--bad);background:color-mix(in srgb,var(--bad) 7%,var(--panel))}.cancelled{border-left-color:var(--dead)}
.escalated{border-left-color:var(--esc)}.badge{font-size:11px;font-weight:700;padding:1px 7px;border-radius:999px;color:#fff;background:var(--bad)}
.badge.esc{background:var(--esc)}.badge.can{background:var(--dead)}
.trigger{border-left-color:var(--old)}.trigger .h b{color:var(--old)}.finish{border-left-color:var(--ok)}.stopbox{border-left-color:var(--bad)}
.agent{border-left-color:transparent;background:transparent;border-style:dashed}.soak{display:inline-flex;gap:3px;margin-left:6px}
.soak i{width:7px;height:7px;border-radius:50%;background:var(--ok);display:inline-block}.soak i.bad{background:var(--bad)}
.spin{display:inline-block;width:10px;height:10px;border:2px solid var(--accent);border-right-color:transparent;border-radius:50%;animation:s 0.8s linear infinite}
@keyframes s{to{transform:rotate(360deg)}}
</style></head><body>
<header>
 <div class="brand"><b>Halflife</b><span>leaked credential → revoked, unattended</span></div>
 <span id="status">watching</span>
 <div class="metric"><small>time to revoke</small><strong id="clock">--:--</strong></div>
 <div class="metric"><small>model cost</small><strong id="cost">₹0.000</strong></div>
 <div class="metric"><small>tool calls</small><strong id="calls">0</strong></div>
 <button id="stop" title="Kill switch: cancels every pending call and denies all further actions">STOP</button>
</header>
<main>
 <section><h2>Services &amp; keys</h2><div id="svcs"></div><h2 style="margin-top:16px">Key versions</h2><div id="keys"></div></section>
 <section><h2>Incident tape</h2><div id="tape"></div></section>
</main>
<script>
const $=s=>document.querySelector(s), tape=$('#tape'), seen=new Set(), rows={};
const SNAP=new URLSearchParams(location.search).has('snapshot');
let clockStart=null, clockTimer=null, calls=0, lastRevoke='';
const fmt=s=>String(Math.floor(s/60)).padStart(2,'0')+':'+String(Math.floor(s%60)).padStart(2,'0');
const tm=ts=>new Date(ts*1000).toLocaleTimeString();
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
function row(cls,ts){const r=el('div','row '+cls);const h=el('div','h');h.append(el('span','t',tm(ts)));r.append(h);tape.append(r);
 if(!SNAP)window.scrollTo({top:document.body.scrollHeight,behavior:'smooth'});return r}
function args(a){return Object.entries(a||{}).map(([k,v])=>k+'='+(String(v).length>60?String(v).slice(0,60)+'…':v)).join(', ')}
function startClock(ts){clockStart=ts;$('#clock').classList.remove('done');clearInterval(clockTimer);if(SNAP){$('#clock').textContent=fmt(Date.now()/1000-ts);return}
 clockTimer=setInterval(()=>$('#clock').textContent=fmt(Date.now()/1000-clockStart),250)}
function stopClock(ts){clearInterval(clockTimer);if(clockStart){lastRevoke=fmt(ts-clockStart);$('#clock').textContent=lastRevoke;$('#clock').classList.add('done')}clockStart=null}
function heldClock(){if(!clockStart)return;clearInterval(clockTimer);clockStart=null;$('#clock').textContent=lastRevoke||'held';if(lastRevoke)$('#clock').classList.add('done')}
function handle(e){if(seen.has(e.seq))return;seen.add(e.seq);const d=e.data;
 switch(e.type){
 case 'trigger':{const r=row('trigger',e.ts);r.querySelector('.h').append(el('b',null,'⚡ trigger'),el('span',null,d.message));
   $('#status').textContent='responding'; if(/Scanner alert/.test(d.message))startClock(e.ts);break}
 case 'llm.response':{if(d.content&&!(d.tool_calls||[]).length)break; if(d.content){const r=row('agent',e.ts);r.querySelector('.h').append(el('span','why','agent: '+d.content.slice(0,300)))}
   if(d.cost_inr!=null)$('#cost').textContent='₹'+d.cost_inr.toFixed(3);break}
 case 'tool.pending':{calls++;$('#calls').textContent=calls;const r=row('pending',e.ts);const h=r.querySelector('.h');
   const c=el('code');c.textContent='→ '+d.tool+'('+args(d.args)+')';h.append(el('span','spin'),c);
   if(d.reason)r.append(el('div','why','why: '+d.reason));rows[d.call]=r;break}
 case 'policy.decision':{if(d.verdict==='allow'||!rows[d.call])break;const r=rows[d.call];
   r.querySelector('.h').append(el('span','badge'+(d.verdict==='escalate'?' esc':''),d.verdict.toUpperCase()+' '+d.rule));
   if(d.detail)r.append(el('div','res',d.detail));break}
 case 'soak.check':{const r=Object.values(rows).at(-1);if(!r)break;let s=r.querySelector('.soak');if(!s){s=el('span','soak');r.querySelector('.h').append(s)}
   s.append(el('i',d.ok?'':'bad'));break}
 case 'tool.done':case 'tool.failed':case 'tool.blocked':case 'tool.cancelled':case 'tool.escalated':{const r=rows[d.call];if(!r)break;
   r.querySelector('.spin')?.remove();const st={'tool.done':'done','tool.failed':'failed','tool.blocked':'blocked','tool.cancelled':'cancelled','tool.escalated':'escalated'}[e.type];
   r.classList.remove('pending');r.classList.add(st);
   if(e.type==='tool.cancelled')r.querySelector('.h').append(el('span','badge can','CANCELLED'));
   if(d.result)r.append(el('div','res',JSON.stringify(d.result).slice(0,400)));
   if(d.tool==='live_sessions'&&d.result&&d.result.sessions)for(const x of d.result.sessions)if(x.known_service===false)r.querySelector('.h').append(el('span','badge','INTRUDER '+x.client+(x.claims_to_be?' (claims "'+x.claims_to_be+'")':'')));
   if(d.tool==='revoke'&&d.result&&d.result.revoked)stopClock(e.ts);break}
 case 'llm.cancelled':{const r=row('stopbox',e.ts);r.querySelector('.h').append(el('span','badge can','CANCELLED'),el('span',null,'model request (step '+d.step+')'));break}
 case 'verify.open_items':{const r=row('escalated',e.ts);r.querySelector('.h').append(el('span','badge esc','COMPLETION CHECK'),el('span',null,'sent back to finish (attempt '+d.attempt+')'));r.append(el('div','res',d.items.join('\n')));break}
 case 'run.incomplete':{const r=row('stopbox',e.ts);r.querySelector('.h').append(el('b',null,'■ incomplete, handed to a human'));r.append(el('div','res',d.items.join('\n')));break}
 case 'watch.queued':{const r=row('escalated',e.ts);r.querySelector('.h').append(el('span','badge esc','QUEUED'),el('span',null,d.source_id+': '+d.reason));break}
 case 'watch.retry':{const r=row('trigger',e.ts);r.querySelector('.h').append(el('b',null,'↻ retry'),el('span',null,d.source_id+': the blocking rotation is finished'));break}
 case 'oncall.answer':{const r=row('trigger',e.ts);r.querySelector('.h').append(el('b',null,'☎ on-call answered'),el('span',null,d.credential+': "'+d.note+'"'));break}
 case 'incident.filed':{const r=row(d.severity==='breach'?'stopbox':'finish',e.ts);r.querySelector('.h').append(el('span','badge'+(d.severity==='breach'?'':' esc'),d.severity.toUpperCase()),el('b',null,d.incident+' filed'),el('span',null,(d.time_to_revoke_s!=null?' time to revoke '+d.time_to_revoke_s+' s':'')+(d.outsiders&&d.outsiders.length?' · outsiders: '+d.outsiders.join(', '):'')));break}
 case 'oncall.paged':{const r=row('escalated',e.ts);r.querySelector('.h').append(el('span','badge esc','PAGED'),el('span',null,'on-call paged: '+d.reason+' ('+d.incident+')'));break}
 case 'run.finish':{heldClock();const r=row('finish',e.ts);r.querySelector('.h').append(el('b',null,'✓ done'));r.append(el('div',null,d.summary||''));
   $('#status').textContent='watching';break}
 case 'run.stopped':{const r=row('stopbox',e.ts);r.querySelector('.h').append(el('b',null,'■ stopped: '+d.reason));break}
 case 'kill.engaged':{const r=row('stopbox',e.ts);r.querySelector('.h').append(el('b',null,'■ KILL SWITCH: '+d.cancelled_tasks+' pending call(s) cancelled'));
   $('#status').textContent='stopped';$('#stop').disabled=true;stopClock(e.ts);break}
 case 'kill.cleanup':{const r=row('stopbox',e.ts);r.querySelector('.h').append(el('b',null,'cleanup (no model): '));
   r.append(el('div','res',d.actions.map(a=>a.consumer+': '+a.action).join('\n')));break}
 }}
// ?snapshot loads the run once instead of streaming (a finished run, or a screenshot)
if(SNAP)fetch('/events').then(r=>r.json()).then(es=>es.forEach(handle));
else{const es=new EventSource('/stream');es.onmessage=m=>handle(JSON.parse(m.data))}
$('#stop').onclick=async()=>{$('#stop').disabled=true;await fetch('/stop',{method:'POST'})};
if(__PUBLIC__){  // public demo: a leak button instead of STOP, and a word on what this is
 const b=$('#stop');b.textContent='LEAK A KEY';b.title='Post a live password somewhere it should not be; the agent handles it on its own';
 b.style.background='var(--accent)';b.onclick=async()=>{b.disabled=true;
  const r=await (await fetch('/leak',{method:'POST'})).json();$('#status').textContent=r.injected?'leaked: '+r.injected:r.busy;
  setTimeout(()=>{b.disabled=false},8000)};
 const n=el('div',null,'Live sandbox: every credential here is throwaway, created for this demo. Press LEAK A KEY and watch the agent find, rotate, revoke and report it with nobody at the keyboard. One incident at a time.');
 n.style.cssText='padding:8px 16px;border-bottom:1px solid var(--line);color:var(--mut)';document.querySelector('header').after(n)}
async function poll(){try{const s=await (await fetch('/state')).json();const sv=$('#svcs');sv.replaceChildren();
 const latest={};for(const [c,vs] of Object.entries(s.keys))latest[c]=vs;
 for(const x of s.services){const d=el('div','svc');const n=el('div','n');n.append(el('span','dot'+(x.ok?'':' bad')),el('span',null,x.service));d.append(n);
  const ch=el('div','chips');for(const [c,v] of Object.entries(x.versions||{})){const cur=(latest[c]||[]).find(k=>k.current);
   ch.append(el('span','chip '+(cur&&v===cur.version?'k-new':'k-old'),c+' v'+v))}d.append(ch);
  for(const m of Object.values(x.errors||{}))d.append(el('div','err',m));sv.append(d)}
 const ks=$('#keys');ks.replaceChildren();for(const [c,vs] of Object.entries(s.keys)){const d=el('div','svc');d.append(el('div','n',c));const ch=el('div','chips');
  for(const k of vs)ch.append(el('span','chip '+(k.revoked?'k-dead':k.current?'k-new':'k-old'),'v'+k.version+(k.revoked?' revoked':k.current?' current':' valid')));d.append(ch);ks.append(d)}
 if(s.killed){$('#stop').disabled=true;$('#status').textContent='stopped'}}catch(e){} setTimeout(poll,1500)}
poll();
</script></body></html>"""
