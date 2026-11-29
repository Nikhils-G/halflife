// Safety: the four controls that keep an unattended agent safe, each with its live state, and every rule the
// code enforces outside the model with how often it has said no.

import { h, icon, status } from '../dom.js';
import { api } from '../api.js';
import { plural } from '../format.js';
import { resource } from '../resource.js';
import { waitingCount } from './overview.js';
import { bind, empty, skeleton } from '../components/state.js';

/** @param {import('../main.js').Context} ctx */
export function safety(ctx) {
  const audit = resource((s) => api.audit(s), { every: ctx.snapshot ? 0 : 5000 });
  const policy = resource((s) => api.policy(s), { every: ctx.snapshot ? 0 : 5000 });
  const kill = h('li', { class: 'row control' });
  const approval = h('li', { class: 'row control' });
  const chain = h('li');
  const rules = h('div');
  const refused = h('span', { class: 'aside' });

  function paintKill() {
    const killed = ctx.store.model.killed;
    const session = ctx.session();
    kill.replaceChildren(h('span', { class: 'name', text: 'Kill switch' }),
      h('span', null, killed ? status('critical', 'stop', 'Stopped') : status('good', 'check', 'Armed'),
        h('span', { class: 'why', text: killed ? 'Every action is refused until Halflife is restarted. Services were left on a working key.'
          : 'Stop cancels every pending call at once and is the first check on every later one: in code, not in the prompt.' })),
      session.can_stop ? h('button', { class: 'btn danger', type: 'button', disabled: killed, onclick: ctx.confirmStop }, icon('stop'), killed ? 'Stopped' : 'Stop')
        : h('span', { class: 'hint', text: session.public ? 'The operator holds Stop on the public demo' : '' }));
  }

  const unsub = [
    ctx.store.subscribe(paintKill),
    ctx.questions.subscribe((s) => {
      const n = s.data ? waitingCount(s.data) : 0;
      approval.replaceChildren(h('span', { class: 'name', text: 'Human approval' }),
        h('span', null, n ? status('warning', 'phone', `${plural(n, 'question')} waiting`) : status('good', 'check', 'Nothing waiting'),
          h('span', { class: 'why', text: 'When finishing is not safe (a service still on the old key, a credential it does not manage) the agent stops and asks, and resumes from the answer.' })),
        n ? h('a', { class: 'btn', href: '#/' }, 'Answer') : h('span'));
    }),
    bind(chain, audit, {
      what: 'the audit check',
      loading: () => skeleton(1, [16, 50]),
      render: (a) => h('div', { class: 'row control' }, h('span', { class: 'name', text: 'Audit trail' }),
        h('span', null, a.ok ? status('good', 'check', 'Chain intact') : status('critical', 'x', 'Chain broken'),
          h('span', { class: 'why', text: `${plural(a.records, 'record')} in run ${a.run}: every call, reason, verdict and result, each hashing the one before it. ${a.detail}.` })),
        h('a', { class: 'btn', href: '/v1/events?limit=1000', download: `halflife-audit-${a.run}.json` }, icon('download'), 'Download records')),
    }),
    bind(rules, policy, {
      what: 'the rules',
      loading: () => skeleton(8, [26, 50, 6]),
      isEmpty: (list) => !list.length,
      empty: () => empty('shield', 'No rules reported', 'Halflife did not list its policy. Check the server log.'),
      render: (list) => {
        refused.textContent = `${plural(list.reduce((n, r) => n + r.blocked, 0), 'refusal')} this run`;
        return h('ul', { class: 'rows' },
          h('li', { class: 'row rule head', 'aria-hidden': 'true' }, h('span', { text: 'Rule' }), h('span', { text: 'What it stops' }), h('span', { class: 'when', text: 'Refused' })),
          ...[...list].sort((a, b) => b.blocked - a.blocked).map((r) => h('li', { class: 'row rule' },
            h('span', { class: 'mono truncate', title: r.rule, text: r.rule }), h('span', { class: 'muted', text: r.description }),
            h('span', { class: 'when num ' + (r.blocked ? 'hit' : '') }, String(r.blocked), h('span', { class: 'sr-only', text: ' refused' })))));
      },
    }),
  ];
  paintKill();

  return {
    node: h('div', { class: 'stack' },
      h('section', { class: 'section', 'aria-labelledby': 'h-controls' },
        h('header', null, h('h2', { id: 'h-controls', text: 'Controls' }), h('span', { class: 'aside', text: 'live state, not a description' })),
        h('ul', { class: 'rows' },
          h('li', { class: 'row control' }, h('span', { class: 'name', text: 'Live monitoring' }),
            h('span', null, status('good', 'activity', 'Every action, as it happens'),
              h('span', { class: 'why', text: 'The Activity page is drawn from the audit stream itself, so what you watch is what is recorded.' })),
            h('a', { class: 'btn', href: '#/activity' }, 'Open Activity')),
          kill, approval, chain)),
      h('section', { class: 'section', 'aria-labelledby': 'h-rules' },
        h('header', null, h('h2', { id: 'h-rules', text: 'Rules enforced in code' }), refused), rules)),
    title: 'Safety',
    destroy() { unsub.forEach((u) => u()); audit.stop(); policy.stop(); },
  };
}
