// The Agent page: how the agent works and thinks, from its own audit records. The live run as it happens, or a
// committed example run for anyone who wants to watch one without waiting.

import { h, icon } from '../dom.js';
import { api } from '../api.js';
import { money, plural, readable } from '../format.js';
import { resource } from '../resource.js';
import { parse, unmark } from '../trace.js';
import { runView } from '../components/agentview.js';
import { bind, empty, skeleton } from '../components/state.js';

/** The committed example runs, as rows to open. @param {string} [current] */
function examplesSection(current) {
  const list = resource((s) => api.examples(s));
  const box = h('div');
  const unsub = bind(box, list, {
    what: 'the example runs',
    loading: () => skeleton(3, [24, 50, 12]),
    isEmpty: (xs) => !xs.length,
    empty: () => empty('file', 'No example runs here', 'Example runs are committed with Halflife in the traces folder.'),
    render: (xs) => h('ul', { class: 'rows' }, ...xs.map((x) => h('li', null, h('a', { class: 'row example' + (x.name === current ? ' current' : ''),
      href: `#/agent/example/${encodeURIComponent(x.name)}`, 'aria-current': x.name === current ? 'page' : null },
      h('span', { class: 'mono', text: x.name }),
      h('span', { class: 'muted truncate', text: unmark(readable(String(x.first_trigger || ''))) }),
      h('span', { class: 'faint hide-sm', text: [plural(x.runs, 'run'), plural(x.records, 'record'),
        x.mode === 'replay' ? 'replayed' : 'live', x.cost_inr ? money(x.cost_inr) : '', x.human_touches ? plural(x.human_touches, 'human touch', 'human touches') : 'no human touch',
        x.stopped ? 'Stop pressed' : ''].filter(Boolean).join(' · ') }))))),
  });
  return { node: h('section', { class: 'section', 'aria-labelledby': 'h-examples' },
    h('header', null, h('h2', { id: 'h-examples', text: 'Watch a past run' }), h('span', { class: 'aside', text: 'real runs committed with Halflife, verifiable in your browser' })), box),
  destroy() { unsub(); list.stop(); } };
}

/** @param {import('../main.js').Context} ctx @param {string} param `''` for the live run, or `example/<name>` */
export function agent(ctx, param) {
  const name = param.startsWith('example/') ? decodeURIComponent(param.slice('example/'.length)) : '';
  const examples = examplesSection(name);
  if (!name) {
    const view = runView({ events: () => ctx.store.model.raw, subscribe: (fn) => ctx.store.subscribe(fn), live: !ctx.snapshot });
    return {
      node: h('div', { class: 'stack' },
        h('div', { class: 'pagehead' }, h('p', { class: 'lede', text: 'Every decision the agent makes, as it makes it: what it was told, what it thought, what it chose, and what the rules in code allowed. Built from the audit records, never from what the model says about itself.' }),
          h('a', { class: 'btn', href: '#/audit' }, icon('list'), 'Its audit log')),
        view.node, examples.node),
      title: 'Agent',
      destroy() { view.destroy(); examples.destroy(); },
    };
  }
  const trace = resource((s) => api.exampleTrace(name, s));
  const box = h('div');
  /** @type {ReturnType<typeof runView>|null} */
  let view = null;
  const unsub = bind(box, trace, {
    what: 'this example run',
    loading: () => h('div', { class: 'stack' }, skeleton(2, [60, 30]), skeleton(6, [8, 70])),
    render: (text) => {
      view?.destroy();
      const events = parse(text);
      view = runView({ events: () => events });
      return view.node;
    },
  });
  return {
    node: h('div', { class: 'stack' },
      h('div', { class: 'pagehead' }, h('p', { class: 'lede', text: 'A real run committed with Halflife, replayed from its audit records. Press Play to watch it unfold, or read it step by step.' }),
        h('a', { class: 'btn', href: `#/audit/example/${encodeURIComponent(name)}` }, icon('list'), 'Its audit log')),
      box, examples.node),
    title: name,
    parent: { title: 'Agent', href: '#/agent' },
    destroy() { unsub(); trace.stop(); view?.destroy(); examples.destroy(); },
  };
}
