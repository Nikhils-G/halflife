"""Live monitor: what the agent is doing right now and why, with a STOP button that pulls the kill switch.

Served on http://127.0.0.1:8808 while `halflife demo` runs. It reads the same hash-chained event
stream that is the audit trail, so the screen and the record can't disagree.
"""
import asyncio
import json

import httpx
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from . import api, sandbox


def create_app(rt_holder: dict, leak=None) -> FastAPI:
    """rt_holder["rt"] is the live Runtime; it can change between runs.

    leak, when given, makes this the public demo: visitors get a "Leak a key" button that calls it, and no STOP.
    """
    app = FastAPI(title="Halflife", version="1.0",
                  description="A leaked credential, from found to revoked and proven dead, unattended. The /v1 API lets "
                              "scanners and CI send findings in, and lets other tools read incidents and key status, "
                              "answer an escalation or pull the kill switch.")
    http = httpx.AsyncClient(timeout=3)

    def stop() -> dict:
        rt = rt_holder["rt"]
        if rt.kill.killed:
            return {"stopped": True, "already": True}
        n = rt.kill.stop("operator pressed STOP")
        rt.log.emit("kill.engaged", cancelled_tasks=n, reason=rt.kill.reason)
        return {"stopped": True, "cancelled_tasks": n}

    for r in api.routers(rt_holder, public=leak is not None, stop=stop):
        app.include_router(r)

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

    @app.post("/stop")
    async def stop():
        if leak:  # the public demo is stopped by its operator (systemctl, or /v1/stop with the token), not visitors
            return JSONResponse({"error": "STOP is disabled in the public demo"}, status_code=403)
        return stop()

    return app


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Halflife Monitor</title><style>
:root{--bg:#f6f5f2;--fg:#191917;--mut:#6d6a63;--line:#dedbd3;--panel:#fff;--ok:#1f8a4c;--old:#b7791f;--bad:#c53030;--dead:#9a968c;--accent:#2b5bd7;--esc:#a35d00}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#121211;--fg:#ecebe7;--mut:#a3a097;--line:#2e2d2a;--panel:#1b1b19;--dead:#5f5c55}}
:root[data-theme=dark]{--bg:#121211;--fg:#ecebe7;--mut:#a3a097;--line:#2e2d2a;--panel:#1b1b19;--dead:#5f5c55}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 ui-sans-serif,system-ui,-apple-system,sans-serif}
header{position:sticky;top:0;z-index:3;background:var(--bg);border-bottom:1px solid var(--line);padding:10px 16px;display:flex;flex-wrap:wrap;gap:10px 22px;align-items:center}
.brand b{font-size:17px;letter-spacing:.02em}.brand span{color:var(--mut);margin-left:8px}
.metric{display:flex;flex-direction:column}.metric small{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
.metric strong{font-variant-numeric:tabular-nums;font-size:19px}#clock.done{color:var(--ok)}
#stop{margin-left:auto;background:var(--bad);color:#fff;border:0;border-radius:8px;padding:10px 22px;font-weight:700;font-size:15px;cursor:pointer;letter-spacing:.04em}
#stop:disabled{background:var(--dead);cursor:default}
#note{padding:8px 16px;border-bottom:1px solid var(--line);color:var(--mut)}
#hero{display:flex;gap:14px;align-items:center;padding:16px;border-bottom:1px solid var(--line);background:var(--panel)}
#hero .icon{flex:none;width:46px;height:46px;border-radius:50%;display:grid;place-items:center;font-size:22px;font-weight:800;color:#fff;background:var(--ok)}
#hero h1{margin:0;font-size:22px;line-height:1.2}#hero p{margin:3px 0 0;color:var(--mut)}
#hero.alert .icon{background:var(--bad)}#hero.alert h1{color:var(--bad)}
#hero.work .icon{background:var(--old)}#hero.wait .icon{background:var(--esc)}#hero.wait h1{color:var(--esc)}
#hero.fixed h1{color:var(--ok)}#hero.stopped .icon{background:var(--dead)}
#steps{display:flex;gap:6px;padding:10px 16px;border-bottom:1px solid var(--line);overflow-x:auto}
.step{flex:1 0 108px;padding:6px 9px;border-radius:8px;border:1px solid var(--line);color:var(--mut);font-size:12.5px;white-space:nowrap}
.step i{font-style:normal;font-weight:700;margin-right:5px}
.step.on{border-color:var(--ok);color:var(--ok);background:color-mix(in srgb,var(--ok) 9%,var(--panel))}
.step.now{border-color:var(--old);color:var(--old);background:color-mix(in srgb,var(--old) 9%,var(--panel))}
.idle .step{opacity:.45}
main{display:grid;grid-template-columns:320px 1fr;gap:16px;padding:16px;max-width:1300px;margin:auto}
@media (max-width:860px){main{grid-template-columns:1fr}}
aside{align-self:start;position:sticky;top:70px}@media (max-width:860px){aside{position:static}}
h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut);margin:14px 0 8px}h2:first-child{margin-top:0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:9px 12px;margin-bottom:8px}
.card .n{display:flex;align-items:center;gap:8px;font-weight:600}.card .sub{color:var(--mut);font-size:12.5px;margin-top:3px}
.card.intruder{border-color:var(--bad);background:color-mix(in srgb,var(--bad) 8%,var(--panel))}.card.intruder .n{color:var(--bad)}
.dot{width:9px;height:9px;border-radius:50%;background:var(--ok);flex:none}.dot.bad{background:var(--bad)}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}.chip{font:12px ui-monospace,monospace;padding:2px 8px;border-radius:6px;border:1px solid var(--line)}
.k-new{border-color:var(--ok);color:var(--ok)}.k-old{border-color:var(--old);color:var(--old)}.k-dead{color:var(--dead);text-decoration:line-through}
.ev{display:grid;grid-template-columns:62px 22px 1fr;gap:6px 8px;background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:6px}
.ev .t{color:var(--mut);font-size:12px;font-variant-numeric:tabular-nums;padding-top:1px}.ev .i{text-align:center}
.ev .why{color:var(--mut);font-size:12.5px;margin-top:2px}
.ev details{margin-top:3px}.ev summary{cursor:pointer;color:var(--mut);font-size:12px;width:max-content}
.ev pre{font:12px ui-monospace,monospace;white-space:pre-wrap;word-break:break-word;margin:4px 0 0;color:var(--mut)}
.ev.good{border-left-color:var(--ok)}.ev.warn{border-left-color:var(--old)}.ev.bad{border-left-color:var(--bad)}.ev.esc{border-left-color:var(--esc)}
.ev.head{background:transparent;border-style:dashed;border-left:4px solid var(--old)}.ev.head .x{font-weight:600}
.ev.think{background:transparent;border-color:transparent;padding-top:2px;padding-bottom:2px}.ev.think .x{color:var(--mut);font-style:italic}
.tag{font-size:11px;font-weight:700;padding:1px 7px;border-radius:999px;color:#fff;background:var(--bad);margin-left:6px;white-space:nowrap}
.tag.ok{background:var(--ok)}.tag.esc{background:var(--esc)}.tag.mut{background:var(--dead)}
.dots{display:inline-flex;gap:3px;margin-left:6px;vertical-align:middle}.dots i{width:7px;height:7px;border-radius:50%;background:var(--ok);display:inline-block}.dots i.bad{background:var(--bad)}
.spin{display:inline-block;width:10px;height:10px;border:2px solid var(--accent);border-right-color:transparent;border-radius:50%;animation:s .8s linear infinite}
@keyframes s{to{transform:rotate(360deg)}}
.empty{color:var(--mut);font-size:13px}
#apilink{color:var(--mut);font-size:12px;text-decoration:none;border:1px solid var(--line);border-radius:6px;padding:2px 8px;margin-left:8px}
.ask{border-color:var(--esc);background:color-mix(in srgb,var(--esc) 8%,var(--panel))}.ask .n{color:var(--esc)}
.ask textarea{width:100%;margin-top:6px;font:13px ui-sans-serif,system-ui,sans-serif;padding:6px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
.ask button{margin-top:6px;background:var(--esc);color:#fff;border:0;border-radius:6px;padding:6px 12px;font-weight:600;cursor:pointer}
</style></head><body>
<header>
 <div class="brand"><b>Halflife</b><span>leaked password → revoked, unattended</span><a id="apilink" href="/docs" target="_blank" title="The HTTP API: send findings, read incidents, answer escalations">API</a></div>
 <div class="metric"><small>time to revoke</small><strong id="clock">--:--</strong></div>
 <div class="metric"><small>model cost</small><strong id="cost">₹0.00</strong></div>
 <div class="metric"><small>actions</small><strong id="calls">0</strong></div>
 <button id="stop" title="Kill switch: cancels every pending call and denies all further actions">STOP</button>
</header>
<div id="hero"><div class="icon">✓</div><div><h1>All clear</h1><p>Watching CI logs, tickets, chat and scanner reports for leaked passwords.</p></div></div>
<div id="steps" class="idle"></div>
<main>
 <aside>
  <div id="asks"></div>
  <h2>Who uses the keys</h2><div id="svcs"></div><div id="strangers"></div>
  <h2>Key versions</h2><div id="keys"></div>
  <h2>Incidents</h2><div id="incs"><div class="empty">None yet.</div></div>
 </aside>
 <section><h2>What the agent is doing, and why</h2><div id="feed"></div></section>
</main>
<script>
const $=s=>document.querySelector(s), feed=$('#feed'), seen=new Set(), pend={};
const SNAP=new URLSearchParams(location.search).has('snapshot'), PUBLIC=__PUBLIC__;
const STEPS=[['found','Leak found'],['who','Who uses it'],['newkey','New password'],['moved','Services moved'],['killed','Old one killed'],['dead','Proven dead'],['reported','Reported']];
const RULES={'revoke.old_key_still_in_use':'a service still uses the old password','evidence.missing_or_invalid':'no proof of a real leak',
 'evidence.wrong_credential':'the proof is for a different key','evidence.stale_version':'that password is already replaced',
 'tier.superuser_escalate_only':'the superuser is for humans only','inventory.unknown_credential':'not a key Halflife manages',
 'blast_radius.one_at_a_time':'another rotation is still open: one at a time','rate.max_rotations_per_hour':'more than 3 rotations this hour',
 'order.prepare_rotation_first':'no new password yet','order.already_rotating':'already rotating','order.rotation_in_progress_found':'a rotation is already open',
 'egress.secret_in_outbound':'the text contained a secret','egress.untrusted_code_removed':'removed a code copied from untrusted text',
 'escalated.awaiting_human':'waiting for on-call','kill.engaged':'STOP is pressed','args.invalid':'malformed request','tools.unknown':'no such tool'};
let clockStart=null, clockTimer=null, lastClock='', calls=0, onRecord={}, strangers={}, inc={steps:new Set(), moved:new Set()};
const fmt=s=>String(Math.floor(s/60)).padStart(2,'0')+':'+String(Math.floor(s%60)).padStart(2,'0');
const tm=ts=>new Date(ts*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit'});
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
function hero(kind,icon,title,sub){const h=$('#hero');h.className=kind;h.querySelector('.icon').textContent=icon;h.querySelector('h1').textContent=title;h.querySelector('p').textContent=sub||''}
function renderSteps(){const s=$('#steps');s.replaceChildren();let next=true;
 STEPS.forEach(([k,label],i)=>{const on=inc.steps.has(k),d=el('div','step'+(on?' on':(next&&inc.steps.size?' now':'')));if(!on&&inc.steps.size)next=false;
  d.append(el('i',null,on?'✓':String(i+1)),label+(k==='moved'&&inc.moved.size?' ('+inc.moved.size+')':''));s.append(d)})}
function mark(...ks){ks.forEach(k=>inc.steps.add(k));$('#steps').classList.remove('idle');renderSteps()}
function near(){return window.innerHeight+window.scrollY>=document.body.scrollHeight-400}
function add(kind,icon,text,ts,why,detail){const stick=near(),r=el('div','ev '+kind);r.append(el('span','t',tm(ts)),el('span','i',icon));
 const b=el('div','b'),x=el('div','x');x.textContent=text;b.append(x);if(why)b.append(el('div','why','Why: '+why));
 if(detail!=null){const d=el('details');d.append(el('summary',null,'details'));const p=el('pre');p.textContent=typeof detail==='string'?detail:JSON.stringify(detail,null,1);d.append(p);b.append(d)}
 r.append(b);feed.append(r);if(!SNAP&&stick)window.scrollTo({top:document.body.scrollHeight});return r}
function setRow(r,kind,icon,text,detail){r.className='ev '+kind;r.querySelector('.i').textContent=icon;const x=r.querySelector('.x'),keep=[...x.querySelectorAll('.tag,.dots')];x.textContent=text;keep.forEach(k=>x.append(k));
 if(detail!=null&&!r.querySelector('details')){const d=el('details');d.append(el('summary',null,'details'));const p=el('pre');p.textContent=JSON.stringify(detail,null,1);d.append(p);r.querySelector('.b').append(d)}}
function tag(r,cls,text){r.querySelector('.x').append(el('span','tag '+cls,text))}
function startClock(ts){clockStart=ts;$('#clock').classList.remove('done');clearInterval(clockTimer);
 if(SNAP){$('#clock').textContent=fmt(Date.now()/1000-ts);return}clockTimer=setInterval(()=>$('#clock').textContent=fmt(Date.now()/1000-clockStart),250)}
function stopClock(ts){clearInterval(clockTimer);if(clockStart){lastClock=fmt(ts-clockStart);$('#clock').textContent=lastClock;$('#clock').classList.add('done')}clockStart=null}
function holdClock(){if(!clockStart)return;clearInterval(clockTimer);clockStart=null;$('#clock').textContent='--:--'}
const list=a=>a.length>1?a.slice(0,-1).join(', ')+' and '+a.at(-1):(a[0]||'');
function doing(t,a){return({read_source:'Reading '+a.source_id+'…',list_inventory:'Checking the inventory…',live_sessions:'Checking who is connected with '+a.credential+'…',
 access_log:'Reading the database log: did anyone use '+a.credential+'?',health:'Checking '+a.consumer+'…',service_logs:'Reading a service log…',
 prepare_rotation:'Creating a new password for '+a.credential+'…',roll_consumer:'Moving '+a.consumer+' to the new password, then health-checking it',
 rollback_consumer:'Moving '+a.consumer+' back to the old password…',revoke:'Killing the old '+a.credential+' password…',redact_source:'Removing the password from '+a.source_id+'…',
 file_incident:'Filing the incident…',notify_owner:'Telling the owner…',escalate:'Asking on-call…'})[t]||t+'…'}
function done(t,a,r){
 if(r.blocked)return['warn','⛔','Refused by code: '+(RULES[r.blocked]||r.blocked)+(r.services_not_on_new_key&&r.services_not_on_new_key.length?' ('+list(r.services_not_on_new_key)+' still on the old password)':'')];
 if(r.error)return['bad','✗',t+' failed: '+r.error];
 switch(t){
 case 'read_source':{const f=r.scanner_findings||[],live=f.filter(x=>x.kind==='live_leak'),dead=f.filter(x=>x.kind==='dead_key');
  return live.length?['bad','!','Read '+r.source_id+': it contains the '+list([...new Set(live.map(x=>x.key))])+' password, and it still works']:
   ['','📄','Read '+r.source_id+': '+(dead.length?'only an old password that is already dead':f.length?'a secret Halflife does not manage':'no managed password in it')]}
 case 'list_inventory':{for(const c of r.credentials||[])onRecord[c.credential]=c.consumers_on_record||[];
  return['','📋','Inventory says: '+(r.credentials||[]).filter(c=>(c.consumers_on_record||[]).length).map(c=>c.credential+' is used by '+list(c.consumers_on_record)).join('; ')]}
 case 'live_sessions':{const s=r.sessions||[],ours=[...new Set(s.filter(x=>x.known_service).map(x=>x.client))],out=s.filter(x=>x.known_service===false);
  const rec=onRecord[r.credential]||[],forgot=rec.length?ours.filter(x=>!rec.includes(x)):[];
  for(const o of out)strangers[o.client]={...o,credential:r.credential,cut:false};drawStrangers();mark('who');
  let txt='Connected with '+r.credential+' right now: '+(list(ours)||'no service');
  if(forgot.length)txt+='. '+list(forgot)+(forgot.length>1?' are':' is')+' missing from the inventory, but it is ours: it must move too';
  if(out.length)txt+='. And '+list(out.map(o=>o.client+(o.claims_to_be?' (calling itself "'+o.claims_to_be+'")':'')))+': an address that is none of ours, an intruder';
  return[out.length?'bad':'','👁',txt]}
 case 'access_log':{const o=(r.clients||[]).filter(c=>c.known_service===false&&(c.sessions||Object.keys(c.statements||{}).length||c.failed_logins));
  return o.length?['bad','🕵','Database log: '+o.map(c=>c.client+' ran '+(Object.entries(c.statements||{}).map(([k,v])=>v+'× '+k).join(', ')||'no queries')+(c.failed_logins?', then tried the dead password '+c.failed_logins+'×':'')).join('; ')]:
   ['good','🕵','Database log: nobody outside our services used '+r.credential]}
 case 'health':return[r.ok?'':'bad','🩺',(r.service||a.consumer)+(r.ok?' is healthy':' is unhealthy')];
 case 'service_logs':return['','📄','Read a service log'];
 case 'prepare_rotation':mark('newkey');hero('work','↻','FIXING: moving services to a new password',r.old_key+' and '+r.new_key+' both work for now, so nothing breaks while each service moves');
  return['good','🔑','Created a new password '+r.new_key+'. The old one still works for now, so nothing breaks.'];
 case 'roll_consumer':if(r.rolled){inc.moved.add(r.consumer);renderSteps();$('#hero p').textContent=list([...inc.moved])+' moved to the new password, health-checked';
  return['good','→',r.consumer+' moved to '+r.now_on+' and health-checked for '+r.soak_seconds+' s ✓']}
  return['bad','↩',r.consumer+' failed on the new password, so it was moved back automatically'];
 case 'rollback_consumer':return['warn','↩',a.consumer+' moved back to the old password'];
 case 'revoke':if(!r.revoked)return['warn','⛔','Kill refused'];
  mark('moved','killed');if(r.proved_dead===true)mark('dead');inc.revoked=r.seconds_from_detection;
  for(const c of r.outsider_sessions_cut||[])if(strangers[c])strangers[c].cut=true;drawStrangers();
  hero('fixed','✓','FIXED'+(r.seconds_from_detection!=null?' in '+r.seconds_from_detection+' s':'')+': old password killed'+(r.proved_dead?' and proven dead':''),
   (r.outsider_sessions_cut?list(r.outsider_sessions_cut)+' cut off. ':'')+'A login with '+r.key+' is now '+(r.proved_dead?'refused.':r.proved_dead===null?'not checkable right now.':'STILL ACCEPTED.'));
  return['good','✓','Killed '+r.key+'. A login with it is now '+(r.proved_dead===true?'refused: proven dead':r.proved_dead===null?'not checkable (server unreachable)':'STILL ACCEPTED')+
   (r.outsider_sessions_cut?'. '+list(r.outsider_sessions_cut)+' cut off':'')+(r.seconds_from_detection!=null?' · '+r.seconds_from_detection+' s after the alert':'')];
 case 'redact_source':return['good','🧽','Removed the password from '+r.source_id];
 case 'file_incident':mark('reported');return[r.severity==='breach'?'bad':'good','📝','Filed '+r.incident+': severity '+String(r.severity).toUpperCase()];
 case 'notify_owner':return['good','✉','Told '+r.notified];
 case 'escalate':inc.escalated=true;hero('wait','?','WAITING FOR A HUMAN',a.question||'');return['esc','☎','Asked on-call: "'+(a.question||'')+'"'];
 }return['','•',t+' done']}
function drawStrangers(){const s=$('#strangers');s.replaceChildren();for(const o of Object.values(strangers)){const c=el('div','card intruder'),n=el('div','n');
 n.append(el('span','dot bad'),el('span',null,o.client+' · INTRUDER'));c.append(n);
 c.append(el('div','sub',(o.claims_to_be?'calls itself "'+o.claims_to_be+'" · ':'')+'used '+o.key+(o.cut?' · cut off by the revoke':'')));s.append(c)}}
function newIncident(ts,d){inc={steps:new Set(),moved:new Set()};strangers={};drawStrangers();renderSteps();$('#steps').classList.add('idle');
 const m=d.message||'',key=(m.match(/⟦([^⟧]+)⟧/)||[])[1]||'';
 if(/^Scanner alert/.test(m)){mark('found');startClock(ts);hero('alert','!','LEAK FOUND: the '+key.split('@')[0]+' password',(key?key+' is live in '+d.source_id:'')+'. The agent is on it.')}
 else if(/^Halflife restarted/.test(m)){hero('work','↻','RESUMING after a restart',m)}
 else if(/^On-call answered/.test(m)){hero('work','↻','RESUMING: on-call answered',m)}
 else hero('work','…','NEW ITEM: '+(d.source_id||''),'The agent is checking whether it holds a live password.');
 add('head','⚡',m,ts)}
function handle(e){if(seen.has(e.seq))return;seen.add(e.seq);const d=e.data||{};
 switch(e.type){
 case 'trigger':newIncident(e.ts,d);break;
 case 'llm.response':if(d.cost_inr!=null)$('#cost').textContent='₹'+d.cost_inr.toFixed(2);
  if(d.content&&(d.tool_calls||[]).length)add('think','💭',d.content.slice(0,240),e.ts);break;
 case 'llm.fallback':add('warn','⇄','The model API failed twice: switched to the backup model ('+d.model_to+')',e.ts);break;
 case 'llm.cancelled':add('bad','■','Model request cancelled by STOP',e.ts);break;
 case 'tool.pending':{calls++;$('#calls').textContent=calls;const r=add('',' ',doing(d.tool,d.args||{}),e.ts,d.reason,{tool:d.tool,args:d.args});
  r.querySelector('.i').replaceChildren(el('span','spin'));r._args=d.args||{};pend[d.call]=r;break}
 case 'policy.decision':{const r=pend[d.call];if(!r||d.verdict==='allow')break;
  if(d.verdict==='sanitise')tag(r,'mut','CLEANED: '+(RULES[d.rule]||d.rule));else if(d.verdict==='escalate')tag(r,'esc','ESCALATED');break}
 case 'soak.check':{const r=Object.values(pend).at(-1);if(!r)break;let s=r.querySelector('.dots');if(!s){s=el('span','dots');r.querySelector('.x').append(s)}s.append(el('i',d.ok?'':'bad'));break}
 case 'tool.done':case 'tool.failed':{const r=pend[d.call];if(!r)break;const [k,i,t]=done(d.tool,r._args||{},d.result||{error:d.error||'failed'});
  setRow(r,k,i,t,d.result);if(d.tool==='revoke'&&d.result&&d.result.revoked)stopClock(e.ts);break}
 case 'tool.blocked':{const r=pend[d.call];if(r){setRow(r,'warn','⛔','Refused by code: '+(RULES[d.rule]||d.rule));tag(r,'','BLOCKED BY CODE')}break}
 case 'tool.cancelled':{const r=pend[d.call];if(r){setRow(r,'bad','■',r.querySelector('.x').textContent);tag(r,'mut','CANCELLED BY STOP')}break}
 case 'tool.escalated':{const r=pend[d.call];if(r)setRow(r,'esc','☎','Handed to a human: '+(RULES[d.rule]||d.rule));break}
 case 'verify.open_items':add('esc','↺','Code check: not finished yet, sent back. '+(d.items||[]).join('; '),e.ts);break;
 case 'run.incomplete':hero('wait','!','HANDED TO A HUMAN',(d.items||[]).join('; '));add('esc','!','Not finished after two reminders: handed to a human',e.ts,null,d.items);break;
 case 'watch.queued':add('esc','⏸','Queued '+d.source_id+': '+d.reason,e.ts);break;
 case 'watch.retry':add('head','↻','Retrying '+d.source_id+': the rotation that blocked it is finished',e.ts);break;
 case 'oncall.answer':add('good','☎','On-call answered about '+d.credential+': "'+d.note+'"',e.ts);break;
 case 'recovery':if((d.open_rotations||[]).length)add('warn','↻','Restarted and found an open rotation: '+d.open_rotations.map(r=>r.credential+' ('+(r.on_old.length?list(r.on_old)+' still on '+r.old_key:r.old_key+' never revoked')+')').join('; '),e.ts);break;
 case 'incident.filed':{const box=$('#incs');if(box.querySelector('.empty'))box.replaceChildren();const c=el('div','card'),n=el('div','n');
  n.append(el('span','dot'+(d.severity==='breach'?' bad':'')),el('span',null,d.incident+' · '+String(d.severity).toUpperCase()));c.append(n);
  c.append(el('div','sub',[d.credential,d.time_to_revoke_s!=null?'revoked in '+d.time_to_revoke_s+' s':null,(d.outsiders||[]).length?'outsiders: '+d.outsiders.join(', '):null].filter(Boolean).join(' · ')));box.prepend(c);
  if(d.severity==='breach')$('#hero p').textContent='Someone used the leaked password before it died ('+(d.outsiders||[]).join(', ')+'): reported as a BREACH, on-call paged.';break}
 case 'oncall.paged':add('bad','📟','On-call paged: '+d.reason+' ('+d.incident+')',e.ts);break;
 case 'run.finish':{holdClock();add('good','✓','Done.',e.ts,null,d.summary||'');
  if(!inc.steps.has('killed')&&!inc.escalated)inc.steps.has('found')?hero('wait','⏸','LEAK NOT FIXED YET','The password still works: a safety rule held the rotation back. See why below.'):
   hero('fixed','✓','HANDLED: nothing to rotate','No live password in it. Nothing was changed.');break}
 case 'watch.bad_report':case 'watch.bad_item':add('warn','⚠','Skipped a broken '+(d.report?'report '+d.report:'item '+d.source_id),e.ts,null,d.error);break;
 case 'run.stopped':add('bad','■','Stopped: '+d.reason,e.ts);break;
 case 'run.crashed':add('bad','✗','The run crashed: cleanup ran and on-call was paged',e.ts,null,d.error);break;
 case 'kill.engaged':hero('stopped','■','STOPPED by the kill switch',d.cancelled_tasks+' pending call(s) cancelled. Every further action is refused.');
  add('bad','■','KILL SWITCH: '+d.cancelled_tasks+' pending call(s) cancelled, not finished',e.ts);$('#stop').disabled=true;stopClock(e.ts);break;
 case 'kill.cleanup':add('warn','🧹','Cleanup without the model: '+((d.actions||[]).map(a=>a.consumer+' '+a.action).join(', ')||'every service already on a working key'),e.ts);break;
 }}
if(SNAP)fetch('/events').then(r=>r.json()).then(es=>es.forEach(handle));
else{const es=new EventSource('/stream');es.onmessage=m=>handle(JSON.parse(m.data))}
$('#stop').onclick=async()=>{$('#stop').disabled=true;await fetch('/stop',{method:'POST'})};
if(PUBLIC){const b=$('#stop');b.textContent='LEAK A KEY';b.title='Post a live password somewhere it should not be; the agent handles it on its own';
 b.style.background='var(--accent)';b.onclick=async()=>{b.disabled=true;const r=await (await fetch('/leak',{method:'POST'})).json();
  if(r.busy)$('#hero p').textContent=r.busy;setTimeout(()=>{b.disabled=false},8000)};
 const n=el('div',null,'Live sandbox: every credential here is throwaway, created for this demo. Press LEAK A KEY and watch the agent find the leak, move every service to a new password, kill the old one and report it, with nobody at the keyboard. One incident at a time.');
 n.id='note';$('header').after(n)}
renderSteps();
async function poll(){try{const s=await (await fetch('/state')).json(),sv=$('#svcs');sv.replaceChildren();
 for(const x of s.services){const c=el('div','card'),n=el('div','n');n.append(el('span','dot'+(x.ok?'':' bad')),el('span',null,x.service));c.append(n);
  const ch=el('div','chips');for(const [cred,v] of Object.entries(x.versions||{})){const cur=(s.keys[cred]||[]).find(k=>k.current),isNew=cur&&v===cur.version&&(s.keys[cred]||[]).length>1;
   const rec=onRecord[cred];ch.append(el('span','chip '+(isNew?'k-new':cur&&v!==cur.version?'k-old':''),cred+' v'+v+(isNew?' new':cur&&v!==cur.version?' old':'')+(rec&&rec.length&&!rec.includes(x.service)?' · not in inventory':'')))}
  c.append(ch);for(const m of Object.values(x.errors||{}))c.append(el('div','sub',m));sv.append(c)}
 const ks=$('#keys');ks.replaceChildren();for(const [cred,vs] of Object.entries(s.keys)){const c=el('div','card');c.append(el('div','n',cred));const ch=el('div','chips');
  for(const k of vs)ch.append(el('span','chip '+(k.revoked?'k-dead':k.current?'k-new':'k-old'),'v'+k.version+(k.revoked?' revoked':k.current?' current':' still valid')));c.append(ch);ks.append(c)}
 if(s.killed){$('#stop').disabled=true}}catch(err){}setTimeout(poll,1500)}
poll();
async function asks(){try{const box=$('#asks');if(box.contains(document.activeElement))return setTimeout(asks,3000);
 const open={};for(const e of await (await fetch('/v1/escalations')).json())if(!e.answered&&e.credential&&!e.update&&!open[e.credential])open[e.credential]=e;
 box.replaceChildren();const list=Object.values(open);if(list.length)box.append(el('h2',null,'Waiting for you'));
 for(const e of list){const c=el('div','card ask'),n=el('div','n');n.append(el('span',null,'☎ '+e.credential));c.append(n,el('div','sub',e.question));
  if(PUBLIC)c.append(el('div','sub','The operator answers these in the public demo.'));
  else{const t=el('textarea');t.rows=2;t.placeholder='Your answer, e.g. "fixed the worker config, go ahead"';const b=el('button',null,'Send answer');
   b.onclick=async()=>{if(!t.value.trim())return;b.disabled=true;await fetch('/v1/escalations/'+encodeURIComponent(e.credential)+'/answer',
    {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({note:t.value.trim()})});box.replaceChildren()};c.append(t,b)}
  box.append(c)}}catch(err){}setTimeout(asks,3000)}
asks();
</script></body></html>"""
