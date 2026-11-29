// Reads an audit log the way a person wants to see it: runs, the model's steps and what each one did, a timeline for
// the waterfall, and one plain line per record. No DOM, so tests/web/trace.test.js runs it over the committed traces.

import { doing, done, ruleText } from './phrases.js';
import { list, plural, readable } from './format.js';

/** @typedef {import('./types.js').AuditEvent} AuditEvent */

const RUN_END = new Set(['run.finish', 'run.incomplete', 'run.stopped', 'run.crashed']);
const TOOL_END = new Set(['tool.done', 'tool.failed', 'tool.blocked', 'tool.escalated', 'tool.cancelled']);

/** Text with key labels such as ⟦orders-db@v1⟧ as plain words. @param {string} text */
export const unmark = (text) => text.replace(/⟦([^⟧]+)⟧/g, '$1');

/** How a run reached its model, in words. @param {string} mode */
export const modeText = (mode) => (mode === 'replay' ? 'replayed from a recording' : mode === 'record' ? 'live, recorded' : 'live');

/** JSONL text to records; a line that is not JSON is skipped here (the audit view reports it). @param {string} text */
export function parse(text) {
  /** @type {AuditEvent[]} */
  const out = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try { out.push(JSON.parse(line)); } catch { /* shown as unreadable by the chain check */ }
  }
  return out;
}

/** A log split into agent runs, each from what started it to the record that ended it. @param {AuditEvent[]} events */
export function runs(events) {
  /** @type {AuditEvent[][]} */
  const out = [];
  /** @type {AuditEvent[]} */
  let cur = [];
  for (const e of events) {
    if (cur.length && RUN_END.has(cur[cur.length - 1].type)) { out.push(cur); cur = []; }
    cur.push(e);
  }
  if (cur.length) out.push(cur);
  return out.filter((r) => r.some((e) => e.type === 'run.start'));
}

/** What started a run, as a short title. @param {AuditEvent[]} run */
export function runTitle(run) {
  const t = run.find((e) => e.type === 'trigger');
  const msg = String(t?.data.message || '');
  const key = (msg.match(/⟦([^⟧]+)⟧/) || [])[1];
  if (msg.startsWith('Scanner alert') && key) return `${key} leaked in ${t?.data.source_id}`;
  if (msg.startsWith('Halflife restarted')) return 'Resuming after a restart';
  if (msg.startsWith('On-call answered')) return 'Resuming: on-call answered';
  return t?.data.source_id ? `New item ${t.data.source_id}` : 'A run';
}

/**
 * @typedef {{id: number|null, tool: string, args: Record<string, any>, reason: string, byCode: boolean,
 *   verdict: {verdict: string, rule: string, detail: string}|null, result: Record<string, any>|null, endType: string,
 *   phrase: {tone: import('./types.js').Tone, icon: string, text: string}, ms: number|null, t0: number, t1: number|null,
 *   soaks: boolean[], unmatched: boolean}} Call
 * @typedef {{n: number, key: string, t0: number, t1: number, model: string, content: string, reasoning: string,
 *   tokens: {prompt: number, completion: number}|null, cost: number|null, told: string, notes: string[], calls: Call[],
 *   final: boolean}} Step
 */

/**
 * The model's steps in one run: what it was told, what it thought, what it decided, what the guardrails said and
 * what happened. A model answer's tool calls are matched, in order, with the calls the engine recorded after it.
 * @param {AuditEvent[]} run @returns {{steps: Step[], trigger: string, finish: string, after: string[]}}
 */
export function steps(run) {
  /** @type {Map<number, Call>} */
  const calls = new Map();
  /** @type {Step[]} */
  const out = [];
  /** @type {Record<string, string[]>} */
  const onRecord = {};
  /** @type {AuditEvent|null} */
  let request = null;
  /** @type {string[]} */
  let notes = [];
  /** @type {string[]} */
  let received = [];
  /** @type {string[]} */
  const after = [];
  /** @type {{names: string[], step: Step}|null} */
  let waiting = null; // the calls the latest model answer asked for, not yet seen in the log
  /** @type {Call|null} */
  let lastRoll = null;
  const trigger = String(run.find((e) => e.type === 'trigger')?.data.message || '');
  let finish = '';

  for (const e of run) {
    const d = e.data || {};
    switch (e.type) {
      case 'llm.request':
        flushUnran();
        request = e;
        break;
      case 'llm.retry':
        notes.push(`The model API failed (attempt ${d.attempt}): ${readable(String(d.error || ''))}. Retried.`);
        break;
      case 'llm.fallback':
        notes.push(`Two failures in a row: switched to the backup model, ${d.model_to}.`);
        break;
      case 'verify.open_items':
        received.push(`Completion check (Halflife's code, not the model): not finished, sent back. Still open: ${(d.items || []).join('; ')}`);
        break;
      case 'llm.response': {
        const names = (d.tool_calls || []).map((/** @type {any} */ c) => String(c.name));
        /** @type {Step} */
        const step = {
          n: d.step, key: `${e.run}:${e.seq}`, t0: request ? request.ts : e.ts, t1: e.ts, model: String(d.model || ''),
          content: readable(String(d.content || '').trim()), reasoning: readable(String(d.reasoning || '').trim()),
          tokens: d.tokens || null, cost: typeof d.cost_step_inr === 'number' ? d.cost_step_inr : null,
          told: out.length === 0 ? trigger : received.length ? received.join(' · ') : '', notes, calls: [], final: names.length === 0,
        };
        notes = [];
        received = [];
        out.push(step);
        waiting = { names, step };
        break;
      }
      case 'tool.pending': {
        const asked = waiting && waiting.names.length > 0 && waiting.names[0] === d.tool;
        /** @type {Call} */
        const call = { id: d.call ?? null, tool: d.tool, args: d.args || {}, reason: String(d.reason || ''), byCode: !asked,
          verdict: null, result: null, endType: '', phrase: { tone: 'neutral', icon: 'clock', text: doing(d.tool, d.args || {}) },
          ms: null, t0: e.ts, t1: null, soaks: [], unmatched: false };
        if (asked && waiting) waiting.names.shift();
        if (d.call != null) calls.set(d.call, call);
        (asked && waiting ? waiting.step : out[out.length - 1])?.calls.push(call);
        if (d.tool === 'roll_consumer') lastRoll = call;
        break;
      }
      case 'policy.decision': {
        const call = calls.get(d.call);
        if (call && d.verdict !== 'allow') call.verdict = { verdict: d.verdict, rule: d.rule, detail: String(d.detail || '') };
        break;
      }
      case 'soak.check':
        if (lastRoll && lastRoll.t1 === null) lastRoll.soaks.push(Boolean(d.ok));
        break;
      default:
        if (TOOL_END.has(e.type)) {
          const call = calls.get(d.call);
          if (!call) break;
          call.endType = e.type.slice(5);
          call.t1 = e.ts;
          call.ms = typeof d.ms === 'number' ? d.ms : null;
          call.result = d.result || (d.rule ? { blocked: d.rule } : null);
          if (e.type === 'tool.blocked') call.phrase = { tone: 'warning', icon: 'block', text: `Refused by policy: ${ruleText(d.rule)}` };
          else if (e.type === 'tool.escalated') call.phrase = { tone: 'warning', icon: 'phone', text: `Handed to a human: ${ruleText(d.rule)}` };
          else if (e.type === 'tool.cancelled') call.phrase = { tone: 'critical', icon: 'stop', text: `${doing(call.tool, call.args)}: cancelled by Stop` };
          else call.phrase = done(call.tool, call.args, call.result || {}, onRecord);
          if (call.tool === 'list_inventory') for (const c of call.result?.credentials || []) onRecord[c.credential] = c.consumers_on_record || [];
          received.push(call.phrase.text);
        } else if (e.type === 'incident.filed') {
          after.push(`Code filed ${d.incident}, severity ${String(d.severity).toUpperCase()}` + (d.outsiders?.length ? `, used by ${list(d.outsiders)}` : ''));
        } else if (e.type === 'oncall.paged') {
          after.push(`On-call paged: ${d.reason}`);
        } else if (e.type === 'kill.engaged') {
          after.push(`Stop pressed: ${plural(Number(d.cancelled_tasks) || 0, 'pending call')} cancelled`);
        } else if (e.type === 'kill.cleanup') {
          after.push('Cleanup without the model left every service on a working key');
        } else if (e.type === 'verify.passed') {
          after.push('Completion check passed: nothing left open');
        } else if (RUN_END.has(e.type)) {
          finish = e.type === 'run.finish' ? readable(String(d.summary || '')) : e.type === 'run.incomplete'
            ? `Handed to a human: ${(d.items || []).join('; ')}` : `Stopped: ${d.reason || d.error || 'the run ended'}`;
        }
    }
  }
  flushUnran();
  return { steps: out, trigger, finish, after };

  /** Calls the model asked for that never reached the engine (unreadable arguments, or the loop guard stopped the run). */
  function flushUnran() {
    for (const name of waiting?.names || []) {
      waiting?.step.calls.push({ id: null, tool: name, args: {}, reason: '', byCode: false, verdict: null, result: null, endType: 'unran',
        phrase: { tone: 'warning', icon: 'x', text: `${doing(name, {})}: never ran (its arguments could not be read)` },
        ms: null, t0: waiting.step.t1, t1: null, soaks: [], unmatched: true });
    }
    if (waiting) waiting.names = [];
  }
}

/**
 * The run on a time axis, for the waterfall.
 * @param {AuditEvent[]} run
 */
export function timeline(run) {
  const t0 = run[0]?.ts ?? 0;
  const t1 = run[run.length - 1]?.ts ?? t0;
  /** @type {{lane: 'model'|'tool', kind: string, t0: number, t1: number, label: string, step: number}[]} */
  const spans = [];
  /** @type {{t: number, ok: boolean}[]} */
  const ticks = [];
  /** @type {{t: number, label: string, tone: string}[]} */
  const marks = [];
  /** @type {Map<number, number>} */
  const open = new Map();
  /** @type {Map<number, {t: number, label: string, step: number}>} */
  const pending = new Map();
  let step = -1;
  for (const e of run) {
    const d = e.data || {};
    if (e.type === 'llm.request') open.set(d.step, e.ts);
    else if (e.type === 'llm.response' || e.type === 'llm.cancelled') {
      step += e.type === 'llm.response' ? 1 : 0;
      spans.push({ lane: 'model', kind: e.type === 'llm.cancelled' ? 'cancel' : 'model', t0: open.get(d.step) ?? e.ts, t1: e.ts, label: `Model decision ${d.step}`, step });
    } else if (e.type === 'tool.pending') pending.set(d.call, { t: e.ts, label: doing(d.tool, d.args || {}), step });
    else if (TOOL_END.has(e.type) && pending.has(d.call)) {
      const p = /** @type {{t: number, label: string, step: number}} */ (pending.get(d.call));
      const kind = { 'tool.done': 'tool', 'tool.failed': 'fail', 'tool.blocked': 'block', 'tool.escalated': 'escalate', 'tool.cancelled': 'cancel' }[e.type] || 'tool';
      spans.push({ lane: 'tool', kind, t0: p.t, t1: e.ts, label: p.label, step: p.step });
      pending.delete(d.call);
    } else if (e.type === 'soak.check') ticks.push({ t: e.ts, ok: Boolean(d.ok) });
    else if (e.type === 'trigger') marks.push({ t: e.ts, label: 'Alert', tone: 'critical' });
    else if (e.type === 'incident.filed') marks.push({ t: e.ts, label: `${d.incident} filed`, tone: d.severity === 'breach' ? 'critical' : 'neutral' });
    else if (e.type === 'kill.engaged') marks.push({ t: e.ts, label: 'Stop', tone: 'critical' });
  }
  for (const p of pending.values()) spans.push({ lane: 'tool', kind: 'open', t0: p.t, t1, label: p.label, step: p.step }); // still running
  return { t0, t1, spans, ticks, marks };
}

/**
 * The run in numbers, for the header.
 * @param {AuditEvent[]} run
 */
export function stats(run) {
  let prompt = 0;
  let completion = 0;
  let tokens = false;
  let cost = 0;
  for (const e of run) {
    const d = e.data || {};
    if (e.type === 'llm.response' && d.tokens) { tokens = true; prompt += d.tokens.prompt || 0; completion += d.tokens.completion || 0; }
    if ((e.type === 'llm.response' || e.type === 'run.finish') && typeof d.cost_inr === 'number') cost = Math.max(cost, d.cost_inr);
  }
  /** @param {string} t */
  const count = (t) => run.filter((e) => e.type === t).length;
  return {
    steps: count('llm.response'), actions: count('tool.pending'), refusals: count('tool.blocked'),
    retries: count('llm.retry'), fallbacks: count('llm.fallback'), humans: count('oncall.answer'),
    seconds: run.length ? Math.round(run[run.length - 1].ts - run[0].ts) : 0, cost,
    tokens: tokens ? { prompt, completion } : null,
    model: String(run.find((e) => e.type === 'run.start')?.data.model || ''),
    mode: String(run.find((e) => e.type === 'run.start')?.data.mode || ''),
  };
}

/** @typedef {'alert'|'model'|'tool'|'policy'|'incident'|'system'} Category */

/** Which family a record belongs to, for the audit log's chips. @param {string} type @returns {Category} */
export function category(type) {
  if (type === 'trigger') return 'alert';
  if (type.startsWith('llm.')) return 'model';
  if (type.startsWith('tool.') || type === 'soak.check') return 'tool';
  if (type === 'policy.decision' || type.startsWith('verify.')) return 'policy';
  if (type === 'incident.filed' || type.startsWith('oncall.') || type.startsWith('notify.')) return 'incident';
  return 'system';
}

/**
 * One plain line per record, in order (a done call is worded with the arguments its pending record carried).
 * @param {AuditEvent[]} events @returns {string[]}
 */
export function summaries(events) {
  /** @type {Map<number, {tool: string, args: Record<string, any>}>} */
  const calls = new Map();
  /** @type {Record<string, string[]>} */
  const onRecord = {};
  return events.map((e) => {
    const d = e.data || {};
    switch (e.type) {
      case 'trigger': return readable(String(d.message || 'An alert'));
      case 'run.start': return `Run started on ${d.model || 'an unnamed model'} (${modeText(String(d.mode || ''))})`;
      case 'llm.request': return `Asked the model (decision ${d.step}, ${d.messages} messages so far)`;
      case 'llm.response': {
        const names = (d.tool_calls || []).map((/** @type {any} */ c) => c.name);
        return names.length ? `Model decided: ${list(names)}` : `Model answered: ${readable(String(d.content || '')).slice(0, 140) || '(no words)'}`;
      }
      case 'llm.retry': return `Model API failed (attempt ${d.attempt}): ${readable(String(d.error || ''))}`;
      case 'llm.fallback': return `Switched to the backup model, ${d.model_to}`;
      case 'llm.cancelled': return 'Model request cancelled by Stop';
      case 'tool.pending':
        calls.set(d.call, { tool: d.tool, args: d.args || {} });
        return doing(d.tool, d.args || {}) + (d.reason ? `: ${readable(String(d.reason))}` : '');
      case 'policy.decision':
        return d.verdict === 'allow' ? `Policy allowed ${d.tool}` : `Policy ${d.verdict === 'block' ? 'refused' : d.verdict === 'escalate' ? 'escalated' : 'cleaned'} ${d.tool || 'the call'}: ${ruleText(d.rule)}`;
      case 'tool.done':
      case 'tool.failed': {
        const c = calls.get(d.call) || { tool: d.tool, args: {} };
        if (c.tool === 'list_inventory') for (const x of d.result?.credentials || []) onRecord[x.credential] = x.consumers_on_record || [];
        return done(c.tool, c.args, d.result || { error: 'failed' }, onRecord).text;
      }
      case 'tool.blocked': return `Refused by policy: ${ruleText(d.rule)}`;
      case 'tool.escalated': return `Handed to a human: ${ruleText(d.rule)}`;
      case 'tool.cancelled': return `${d.tool} cancelled by Stop`;
      case 'soak.check': return `Health check of ${d.consumer}: ${d.ok ? 'healthy' : 'failing'}`;
      case 'incident.filed': return `${d.incident} filed, severity ${String(d.severity).toUpperCase()}`;
      case 'oncall.paged': return `On-call paged: ${d.reason}`;
      case 'oncall.answer': return `On-call answered about ${d.credential}`;
      case 'verify.passed': return 'Completion check passed';
      case 'verify.open_items': return `Completion check sent it back: ${(d.items || []).join('; ')}`;
      case 'run.finish': return `Run finished: ${readable(String(d.summary || '')).slice(0, 160)}`;
      case 'run.incomplete': return 'Run ended unfinished: handed to a human';
      case 'run.stopped': return `Run stopped: ${d.reason}`;
      case 'run.crashed': return 'Run crashed: cleanup ran, on-call paged';
      case 'kill.engaged': return `Stop pressed: ${plural(Number(d.cancelled_tasks) || 0, 'call')} cancelled`;
      case 'kill.cleanup': return 'Cleanup without the model';
      case 'watch.start': return 'Watcher started';
      case 'watch.queued': return `${d.source_id} queued: ${d.reason}`;
      case 'watch.retry': return `Retrying ${d.source_id}`;
      case 'recovery': return 'Checked for rotations left open by a restart';
      case 'notify.sent': return 'Chat alert sent';
      case 'notify.failed': return 'Chat alert failed';
    }
    return e.type.replace(/[._]/g, ' ');
  }).map(unmark);
}
