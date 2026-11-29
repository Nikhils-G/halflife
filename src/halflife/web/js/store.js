// The live model: a reducer over audit events. No DOM and no network here, so tests/web/store.test.js can run it
// over the committed real traces. Views read the model and re-render when it changes.

import { doing, done, ruleText } from './phrases.js';
import { list, readable } from './format.js';

/** @typedef {import('./types.js').AuditEvent} AuditEvent */
/** @typedef {import('./types.js').Group} Group */
/** @typedef {import('./types.js').Row} Row */
/** @typedef {import('./types.js').Headline} Headline */

export const STEPS = /** @type {const} */ ([
  ['found', 'Leak found'], ['who', 'Who uses it'], ['newkey', 'New key'], ['moved', 'Services moved'],
  ['revoked', 'Old key revoked'], ['dead', 'Proven dead'], ['reported', 'Reported'],
]);
const MAX_GROUPS = 40; // the feed is windowed: older incidents are one click away on the Incidents page
const MAX_RAW = 3000; // raw records kept for the views that show every record (Agent, Audit log)

/** @returns {Headline} */
const CLEAR = () => ({ tone: 'good', icon: 'shield', title: 'All clear', sub: 'Watching CI logs, tickets, chat and scanner reports for leaked keys.' });

export function initial() {
  return {
    /** @type {Set<string>} */ seen: new Set(),
    /** @type {Group[]} */ groups: [],
    /** @type {Headline} */ headline: CLEAR(),
    /** the latest rotation's exposure window, kept after it ends @type {import('./types.js').Window|null} */ lastWindow: null,
    /** @type {Record<string, import('./types.js').Stranger>} */ strangers: {},
    /** @type {Record<string, string[]>} */ onRecord: {},
    /** @type {Record<string, Row>} */ pending: {},
    actions: 0,
    killed: false,
    /** id of the newest event, for resuming the stream */ lastId: '',
    /** the newest audit records as they arrived, oldest first @type {AuditEvent[]} */ raw: [],
  };
}
/** @typedef {ReturnType<typeof initial>} Model */

/** @param {Model} m @returns {Group|undefined} */
const current = (m) => m.groups[m.groups.length - 1];

/** @param {Model} m @param {AuditEvent} e @param {Partial<Row>} row */
function push(m, e, row) {
  let g = current(m);
  if (!g) { // an event before any alert (a restart notice, say) still needs a home
    g = { id: 'start', startedAt: e.ts, source: null, title: 'Start-up', rows: [], steps: [], moved: [], window: null, open: true };
    m.groups.push(g);
  }
  /** @type {Row} */
  const full = { key: `${e.run}:${e.seq}`, ts: e.ts, tone: 'neutral', icon: 'check', text: '', tags: [], soak: [], pending: false, kind: 'note', ...row };
  g.rows.push(full);
  return full;
}

/** @param {Group|undefined} g @param {...string} steps */
function mark(g, ...steps) {
  if (g) for (const s of steps) if (!g.steps.includes(s)) g.steps.push(s);
}

/**
 * Apply one audit event. Returns true when the model changed.
 * @param {Model} m @param {AuditEvent} e
 */
export function reduce(m, e) {
  const id = `${e.run}:${e.seq}`;
  if (m.seen.has(id)) return false; // a reconnect may replay: every event counts once
  m.seen.add(id);
  m.lastId = id;
  m.raw.push(e);
  if (m.raw.length > MAX_RAW) m.raw.splice(0, m.raw.length - MAX_RAW);
  const d = e.data || {};
  const g = current(m);

  switch (e.type) {
    case 'decoy.tripped': { // code answered before any model: the intruder is cut off, fresh bait is planted
      /** @type {Group} */
      const group = { id, startedAt: e.ts, source: d.source_id || null, title: `Decoy ${d.key} tripped`, rows: [], steps: [], moved: [], window: null, open: true };
      for (const old of m.groups) old.open = false;
      m.groups.push(group);
      if (m.groups.length > MAX_GROUPS) m.groups.shift();
      const who = list(d.clients || []) || 'someone';
      m.strangers = Object.fromEntries((d.clients || []).map((/** @type {string} */ c) => [c, { client: c, credential: d.credential, key: d.key, cut: true }]));
      push(m, e, { tone: 'critical', icon: 'userx', text: `${who} logged in with the decoy ${d.key}, planted bait that nothing legitimate uses` });
      push(m, e, { tone: 'good', icon: 'check', text: `Code disabled it ${d.seconds_to_cut} s after the first login, ended its sessions` +
        (d.proved_dead ? ' and proved a login with it is refused' : '') + `. Fresh bait ${d.fresh_key} planted` });
      m.headline = { tone: 'critical', icon: 'userx', title: `Intruder caught by a decoy: cut off in ${d.seconds_to_cut} s`,
        sub: `${who} used ${d.key}, which nothing legitimate uses. Code disabled it before any model was asked; the agent investigates next.` };
      return true;
    }
    case 'trigger': {
      const msg = String(d.message || '');
      const key = (msg.match(/⟦([^⟧]+)⟧/) || [])[1] || '';
      const last = current(m);
      if (msg.startsWith('Decoy alarm') && last && last.source === d.source_id) { // the same story the cut began
        last.open = true;
        m.headline = { tone: 'accent', icon: 'search', title: `Investigating the decoy alarm on ${key.split('@')[0]}`, sub: 'What did the intruder run? Then the incident and the owner. Nothing is rotated: code already cut it off.' };
        return true;
      }
      /** @type {Group} */
      const group = { id, startedAt: e.ts, source: d.source_id || null, title: msg, rows: [], steps: [], moved: [], window: null, open: true };
      for (const old of m.groups) old.open = false;
      m.groups.push(group);
      if (m.groups.length > MAX_GROUPS) m.groups.shift();
      m.strangers = {};
      if (msg.startsWith('Scanner alert')) {
        group.window = { t0: e.ts, end: null, marks: [{ ts: e.ts, label: `Alert: ${key} is live in ${d.source_id}`, tone: 'critical' }] };
        group.title = `${key} leaked in ${d.source_id}`;
        mark(group, 'found');
        m.headline = { tone: 'critical', icon: 'alert', title: `Leak found: ${key}`, sub: `Live in ${d.source_id}. The agent is on it.` };
      } else if (msg.startsWith('Decoy alarm')) { // its cut was before this page opened, or off the record
        group.title = `Decoy alarm: ${key}`;
        m.headline = { tone: 'accent', icon: 'search', title: `Investigating the decoy alarm on ${key.split('@')[0]}`, sub: 'Code already cut the intruder off. Nothing is rotated.' };
      } else if (msg.startsWith('Rotation order')) { // planned maintenance: no leak, no exposure window
        const who = ((msg.match(/\(([^)]*)\)/) || [])[1] || 'requested').replace(/^retry, /, '');
        group.title = `Rotation of ${key} ${who}`;
        m.headline = { tone: 'accent', icon: 'refresh', title: `Rotating ${key.split('@')[0]}`, sub: `Planned maintenance (${who}): a new key, every service moved, the old key revoked and proven dead. Nothing leaked.` };
      } else if (msg.startsWith('Halflife restarted')) {
        group.title = 'Resuming after a restart';
        m.headline = { tone: 'accent', icon: 'refresh', title: 'Resuming after a restart', sub: msg };
      } else if (msg.startsWith('On-call answered')) {
        group.title = 'Resuming: on-call answered';
        m.headline = { tone: 'accent', icon: 'refresh', title: 'Resuming: on-call answered', sub: msg };
      } else {
        group.title = `New item ${d.source_id || ''}`.trim();
        m.headline = { tone: 'accent', icon: 'search', title: `Checking ${d.source_id || 'a new item'}`, sub: 'Does it hold a live key?' };
      }
      return true;
    }
    case 'llm.response':
      if (String(d.content || '').trim() && (d.tool_calls || []).length) push(m, e, { kind: 'thought', icon: 'minus', text: readable(String(d.content).trim()).slice(0, 260) });
      return true;
    case 'llm.fallback':
      push(m, e, { tone: 'warning', icon: 'refresh', text: `Model API failed twice: switched to the backup model (${d.model_to})` });
      return true;
    case 'llm.cancelled':
      push(m, e, { tone: 'critical', icon: 'stop', text: 'Model request cancelled by Stop' });
      return true;
    case 'tool.pending': {
      m.actions += 1;
      const row = push(m, e, { kind: 'action', pending: true, icon: 'clock', text: doing(d.tool, d.args || {}), why: d.reason, detail: { tool: d.tool, args: d.args } });
      m.pending[d.call] = row;
      return true;
    }
    case 'policy.decision': {
      const row = m.pending[d.call];
      if (!row || d.verdict === 'allow') return false;
      if (d.verdict === 'sanitise') row.tags.push('cleaned: ' + ruleText(d.rule));
      else if (d.verdict === 'escalate') row.tags.push('escalated');
      return true;
    }
    case 'soak.check': {
      const rows = g?.rows.filter((r) => r.pending) || [];
      rows[rows.length - 1]?.soak.push(Boolean(d.ok));
      return rows.length > 0;
    }
    case 'tool.done':
    case 'tool.failed': {
      const row = m.pending[d.call];
      if (!row) return false;
      const args = /** @type {any} */ (row.detail)?.args || {};
      const r = d.result || { error: d.error || 'failed' };
      Object.assign(row, done(d.tool, args, r, m.onRecord), { pending: false, detail: { tool: d.tool, args, result: r } });
      effects(m, g, e, d.tool, args, r);
      return true;
    }
    case 'tool.blocked': {
      const row = m.pending[d.call];
      if (row) Object.assign(row, { pending: false, tone: 'warning', icon: 'block', text: `Refused by policy: ${ruleText(d.rule)}` });
      return Boolean(row);
    }
    case 'tool.cancelled': {
      const row = m.pending[d.call];
      if (row) { Object.assign(row, { pending: false, tone: 'critical', icon: 'stop' }); row.tags.push('cancelled by Stop'); }
      return Boolean(row);
    }
    case 'tool.escalated': {
      const row = m.pending[d.call];
      if (row) Object.assign(row, { pending: false, tone: 'warning', icon: 'phone', text: `Handed to a human: ${ruleText(d.rule)}` });
      return Boolean(row);
    }
    case 'verify.open_items':
      push(m, e, { tone: 'warning', icon: 'undo', text: `Not finished, sent back: ${(d.items || []).join('; ')}` });
      return true;
    case 'run.incomplete':
      m.headline = { tone: 'warning', icon: 'phone', title: 'Handed to a human', sub: (d.items || []).join('; ') };
      push(m, e, { tone: 'warning', icon: 'phone', text: 'Still unfinished after two reminders: handed to a human', detail: d.items });
      return true;
    case 'watch.queued':
      push(m, e, { tone: 'warning', icon: 'pause', text: `${d.source_id} queued: ${d.reason}` });
      return true;
    case 'watch.retry':
      push(m, e, { icon: 'refresh', text: `Retrying ${d.source_id}: the rotation that held it is finished` });
      return true;
    case 'recheck.done': { // the second proof, minutes after a revoke
      const fine = d.still_dead === true && d.services_ok;
      const when = `${d.minutes_after_revoke} min after the revoke` + (d.incident ? ` (${d.incident})` : '');
      push(m, e, fine ? { tone: 'good', icon: 'check', text: `${d.key} still dead: re-checked ${when}, every service healthy on the new key` }
        : { tone: 'critical', icon: 'alert', text: `Re-check of ${d.key} failed ${when}: ` + (d.still_dead === false ? 'a login with it WORKS AGAIN'
          : d.still_dead == null ? 'it could not be tried' : `not healthy on the new key: ${list(d.services_not_ok || [])}`) + '. On-call paged', detail: d });
      return true;
    }
    case 'events_webhook.failed':
      push(m, e, { tone: 'warning', icon: 'send', text: `An event (${d.event}) did not reach your event webhook: ${d.error}` });
      return true;
    case 'oncall.answer':
      push(m, e, { tone: 'good', icon: 'phone', text: `On-call answered about ${d.credential}` });
      return true;
    case 'recovery': {
      /** @type {any[]} */
      const open = d.open_rotations || [];
      if (!open.length) return false;
      push(m, e, { tone: 'warning', icon: 'refresh', text: 'Found an open rotation after a restart: ' + open.map((r) =>
        `${r.credential} (${r.on_old.length ? list(r.on_old) + ' still on ' + r.old_key : r.old_key + ' never revoked'})`).join('; ') });
      return true;
    }
    case 'incident.filed':
      if (d.severity === 'breach') m.headline = { ...m.headline, sub: `${(d.outsiders || []).join(', ')} used the key before it was revoked: filed as a breach, on-call paged.` };
      return true;
    case 'oncall.paged':
      push(m, e, { tone: 'critical', icon: 'bell', text: `On-call paged: ${d.reason} (${d.incident})` });
      return true;
    case 'run.finish': {
      push(m, e, { tone: 'good', icon: 'check', text: 'Done', detail: d.summary || undefined });
      const fixed = g?.steps.includes('revoked');
      const asked = g?.rows.some((r) => r.icon === 'phone');
      if (!fixed && !asked) {
        m.headline = String(g?.source || '').startsWith('decoy-') // code already cut the intruder off before the agent ran
          ? { tone: 'good', icon: 'check', title: 'Intruder cut off by a decoy', sub: 'Code disabled the key and planted fresh bait before any model was asked. The agent filed the breach and told the owner.' }
          : String(g?.source || '').startsWith('order-')
          ? { tone: 'warning', icon: 'pause', title: 'Rotation not done', sub: 'A safety rule held it back, and the current key still works. Open Activity to see why.' }
          : g?.steps.includes('found')
          ? { tone: 'warning', icon: 'pause', title: 'Leak not fixed yet', sub: 'The key still works: a safety rule held the rotation back. Open Activity to see why.' }
          : { tone: 'good', icon: 'check', title: 'Nothing to rotate', sub: 'The last item held no live key. Nothing was changed.' };
      }
      return true;
    }
    case 'run.stopped':
      push(m, e, { tone: 'critical', icon: 'stop', text: `Stopped: ${d.reason}` });
      return true;
    case 'run.crashed':
      push(m, e, { tone: 'critical', icon: 'x', text: 'The run crashed: cleanup ran and on-call was paged' });
      return true;
    case 'watch.bad_report':
    case 'watch.bad_item':
      push(m, e, { tone: 'warning', icon: 'alert', text: `Skipped an unreadable ${d.report ? 'report ' + d.report : 'item ' + d.source_id}` });
      return true;
    case 'kill.engaged':
      m.killed = true;
      m.headline = { tone: 'neutral', icon: 'stop', title: 'Stopped', sub: `${d.cancelled_tasks} pending call(s) cancelled. Every further action is refused until Halflife is restarted.` };
      push(m, e, { tone: 'critical', icon: 'stop', text: `Stop pressed: ${d.cancelled_tasks} pending call(s) cancelled, not finished` });
      return true;
    case 'kill.cleanup':
      push(m, e, { tone: 'warning', icon: 'shield', text: 'Cleanup without the model: ' + ((d.actions || []).map((/** @type {any} */ a) => `${a.consumer} ${a.action}`).join(', ') || 'every service already on a working key') });
      return true;
  }
  return false;
}

/** What a finished call changes beyond its own row. @param {Model} m @param {Group|undefined} g @param {AuditEvent} e @param {string} tool @param {Record<string, any>} a @param {Record<string, any>} r */
function effects(m, g, e, tool, a, r) {
  if (r.blocked || r.error) return;
  switch (tool) {
    case 'list_inventory':
      for (const c of r.credentials || []) m.onRecord[c.credential] = c.consumers_on_record || [];
      break;
    case 'live_sessions':
      mark(g, 'who');
      for (const o of r.sessions || []) if (o.known_service === false) m.strangers[o.client] = { client: o.client, credential: r.credential, key: o.key, claims_to_be: o.claims_to_be, cut: false };
      break;
    case 'prepare_rotation':
      mark(g, 'newkey');
      g?.window?.marks.push({ ts: e.ts, label: `New key ${r.new_key} created; both keys work`, tone: 'accent' });
      m.headline = { tone: 'accent', icon: 'refresh', title: `Fixing ${String(r.old_key).split('@')[0]}`, sub: `${r.old_key} and ${r.new_key} both work, so nothing breaks while services move.` };
      break;
    case 'roll_consumer':
      if (!r.rolled || !g) break;
      g.moved.push(r.consumer);
      g.window?.marks.push({ ts: e.ts, label: `${r.consumer} moved to ${r.now_on}`, tone: 'neutral' });
      m.headline = { ...m.headline, sub: `${list(g.moved)} moved to the new key and healthy.` };
      break;
    case 'revoke':
      if (!r.revoked) break;
      mark(g, 'moved', 'revoked');
      if (r.proved_dead === true) mark(g, 'dead');
      if (g?.window) {
        g.window.end = e.ts;
        g.window.marks.push({ ts: e.ts, label: `${r.key} revoked` + (r.proved_dead ? ' and proven dead' : ''), tone: 'good' });
        m.lastWindow = g.window;
      }
      for (const c of r.outsider_sessions_cut || []) if (m.strangers[c]) m.strangers[c].cut = true;
      m.headline = String(g?.source || '').startsWith('order-') ? {
        tone: 'good', icon: 'check', title: `Rotated: ${r.key} revoked` + (r.proved_dead ? ' and proven dead' : ''),
        sub: 'Every service moved to the new key with no downtime. Nothing leaked, so no incident was filed.',
      } : {
        tone: 'good', icon: 'check',
        title: `Fixed${r.seconds_from_detection != null ? ` in ${r.seconds_from_detection} s` : ''}: ${r.key} revoked` + (r.proved_dead ? ' and proven dead' : ''),
        sub: (r.outsider_sessions_cut?.length ? `${list(r.outsider_sessions_cut)} cut off. ` : '') + 'A login with the old key is ' + (r.proved_dead ? 'refused.' : 'not confirmed dead.'),
      };
      break;
    case 'file_incident':
      mark(g, 'reported');
      break;
    case 'escalate':
      m.headline = { tone: 'warning', icon: 'phone', title: 'Waiting for a human', sub: String(a.question || '') };
      break;
  }
}

/** A tiny observable around the model. */
export function createStore() {
  const model = initial();
  /** @type {Set<() => void>} */
  const subs = new Set();
  let queued = false;
  const flush = () => { queued = false; for (const fn of subs) fn(); };
  return {
    model,
    /** @param {AuditEvent} e */
    dispatch(e) {
      const changed = reduce(model, e) || model.lastId === `${e.run}:${e.seq}`; // a new record changes the raw buffer
      if (changed && !queued) { queued = true; requestAnimationFrame(flush); } // many events, one repaint
    },
    /** @param {() => void} fn */
    subscribe(fn) { subs.add(fn); return () => subs.delete(fn); },
  };
}
