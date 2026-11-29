// How it works: the path from a leaked key to a dead one, stage by stage. Every number is live from this Halflife,
// and every stage opens the page that shows it. Read top to bottom; on a phone it simply stacks.

import { h, icon, status } from '../dom.js';
import { api, request } from '../api.js';
import { resource } from '../resource.js';
import { bind } from '../components/state.js';
import { plural } from '../format.js';

/** @typedef {{model: string, fallback_model?: string|null, tools: {name: string, kind: string}[], rules: {rule: string}[]}} AgentInfo */

/**
 * @typedef {{id: string, icon: string, name: string, what: string, href: string, go: string,
 *   figure: (put: (res: any, render: (data: any) => Node) => HTMLElement) => HTMLElement, steps?: [string, string, string][]}} Stage
 */

/** A live figure: a number and what it counts. @param {string|number} n @param {string} caption @param {Node|false} [extra] */
const fig = (n, caption, extra) => h('span', { class: 'figline' }, h('b', { text: String(n) }), h('span', { text: caption }), extra || null);

/** @type {Stage[]} */
const STAGES = [
  {
    id: 'sources', icon: 'inbox', name: 'Sources', href: '#/connect', go: 'How leaks get in',
    what: 'Where keys leak: CI logs, GitHub Actions runs, tickets, chat and scanner reports. Anyone can write in them, so every word is treated as untrusted.',
    figure: (put) => put('ledger', (l) => fig(l.summary.incidents, l.summary.incidents === 1 ? 'incident since launch' : 'incidents since launch')),
  },
  {
    id: 'scanner', icon: 'search', name: 'Scanner', href: '#/incidents', go: 'The incidents',
    what: 'Halflife\'s own scanner compares each item with the real key values. Only a match becomes signed evidence; a claim in a ticket never does.',
    figure: (put) => put('overview', (o) => fig(o.incidents.breach + o.incidents.exposure, 'live keys found, this run')),
  },
  {
    id: 'agent', icon: 'cpu', name: 'The agent', href: '#/agent', go: 'Inside the agent',
    what: 'A language model reads the evidence and picks the next step, one tool call at a time, with a reason for each. It never sees a secret, only labels like ⟦orders‑db@v1⟧.',
    figure: (put) => put('agent', (a) => fig(a.tools.length, `tools · ${a.model}`)),
    steps: [['cpu', 'Decides', 'the next step, and why'], ['send', 'Calls a tool', 'with its arguments'],
      ['shield', 'The door checks it', 'before anything runs'], ['repeat', 'Reads the result', 'and decides again']],
  },
  {
    id: 'door', icon: 'shield', name: 'The one door', href: '#/safety', go: 'Safety',
    what: 'Every call passes the same checks, in this order, in code, before anything runs. The model cannot skip them or talk its way past them.',
    figure: (put) => put('policy', (/** @type {import('../types.js').Rule[]} */ rules) => fig(rules.length, `rules in code · ${plural(rules.reduce((n, r) => n + r.blocked, 0), 'refusal')} this run`)),
    steps: [['stop', 'Kill switch', 'Stop refuses everything'], ['list', 'Argument check', 'wrong types and sizes refused'],
      ['shield', 'Policy', 'evidence, one at a time, rate limit'], ['erase', 'Sanitiser', 'codes copied from untrusted text removed'],
      ['eye', 'Redaction', 'secret values become labels'], ['file', 'Audit log', 'each record hashes the one before']],
  },
  {
    id: 'drivers', icon: 'key', name: 'Drivers', href: '#/keys', go: 'Keys',
    what: 'Plain code does the risky part: a new key first while the old one still works, then the old one revoked and a login with it tried, to prove it is dead.',
    figure: (put) => put('overview', (o) => fig(o.keys_revoked, o.keys_revoked === 1 ? 'key revoked this run' : 'keys revoked this run')),
  },
  {
    id: 'services', icon: 'server', name: 'Services', href: '#/activity', go: 'Watch them move',
    what: 'Each service moves to the new key and is health-checked for a few seconds. A service that fails is moved back on its own, and nothing is revoked while one still needs the old key.',
    figure: (put) => put('services', (/** @type {import('../types.js').Service[]} */ list) => fig(`${list.filter((s) => s.ok).length} of ${list.length}`, 'services healthy now')),
  },
  {
    id: 'proof', icon: 'file', name: 'Proof and report', href: '#/audit', go: 'The audit log',
    what: 'Every call, verdict and result is one hash-chained record. Incidents, the scorecard and reports are computed from it, never written by the model.',
    figure: (put) => put('audit', (a) => fig(a.records, 'records in this run',
      a.ok ? status('good', 'check', 'chain intact') : status('critical', 'x', 'chain broken'))),
  },
];

/** @param {import('../main.js').Context} ctx */
export function how(ctx) {
  const every = ctx.snapshot ? 0 : 10000;
  /** @type {Record<string, ReturnType<typeof resource<any>>>} */
  const sources = {
    overview: resource((s) => api.overview(s), { every }),
    ledger: resource((s) => api.ledger({ limit: 1 }, s), { every }),
    agent: resource((s) => /** @type {Promise<AgentInfo>} */ (request('/v1/agent', { signal: s })), { every: 0 }),
    policy: resource((s) => api.policy(s), { every }),
    services: resource((s) => api.services(s), { every }),
    audit: resource((s) => api.audit(s), { every }),
  };
  /** @type {(() => void)[]} */
  const unsub = [];

  /** A figure slot bound to one source, with all five states. @param {string} key @param {(data: any) => Node} render */
  const put = (key, render) => {
    const slot = h('span', { class: 'figslot' });
    unsub.push(bind(slot, sources[key], {
      what: 'this number',
      loading: () => h('span', { class: 'skel', 'aria-hidden': 'true' }),
      render,
    }));
    return slot;
  };

  const stages = STAGES.map((st, i) => {
    const what = `what-${st.id}`;
    return h('li', { class: 'stage' + (st.steps ? ' has-steps' : '') },
      h('span', { class: 'node', 'aria-hidden': 'true' }, icon(st.icon)),
      h('div', { class: 'stage-body' },
        h('h2', { class: 'stage-name' }, h('span', { class: 'stage-n', text: String(i + 1) }),
          h('a', { class: 'stage-link', href: st.href, 'aria-describedby': what, text: st.name })),
        h('p', { class: 'stage-what', id: what, text: st.what })),
      h('div', { class: 'stage-figure' }, st.figure(put)),
      h('span', { class: 'stage-go', 'aria-hidden': 'true' }, st.go, icon('chevron')),
      st.steps ? h('ol', { class: 'steps-row', 'aria-label': `${st.name}, step by step` },
        ...st.steps.map(([ic, name, note], j) => h('li', { class: 'mini' },
          h('span', { class: 'mini-name' }, icon(ic), name), h('span', { class: 'mini-note', text: note }),
          j < /** @type {[string, string, string][]} */ (st.steps).length - 1 ? h('span', { class: 'mini-arrow', 'aria-hidden': 'true' }, icon('chevron')) : null))) : null);
  });

  const pipeline = h('ol', { class: 'pipeline' }, ...stages);
  const wrap = h('div', { class: 'pipewrap' }, h('span', { class: 'pulse', 'aria-hidden': 'true' }), pipeline);
  const node = h('div', { class: 'stack how' },
    h('p', { class: 'lede how-lede', text: 'From a leaked key to a dead one, with nobody at the keyboard. Every number below is live from this '
      + 'Halflife, and every stage opens the page that shows it.' }),
    wrap);

  // the rail (and the dot on it) stops at the last stage's node: measured, because stage heights follow their text
  const fit = () => {
    const last = /** @type {HTMLElement|null} */ (pipeline.lastElementChild);
    if (last) wrap.style.setProperty('--rail-bottom', `${pipeline.offsetHeight - last.offsetTop - 36}px`);
  };
  const observer = new ResizeObserver(() => requestAnimationFrame(fit));
  observer.observe(pipeline);

  return {
    node,
    title: 'How it works',
    destroy() { unsub.forEach((u) => u()); Object.values(sources).forEach((r) => r.stop()); observer.disconnect(); },
  };
}
