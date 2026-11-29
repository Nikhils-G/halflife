// Safety: the four controls that keep an unattended agent safe, each with its live state, and every rule the
// code enforces outside the model with how often it has said no.

import { h, icon, status } from '../dom.js';
import { api } from '../api.js';
import { plural } from '../format.js';
import { resource } from '../resource.js';
import { waitingCount } from './overview.js';
import { bind, empty, skeleton } from '../components/state.js';

/** @type {Record<string, [string, string]>} */
const MODE = {
  autonomous: ['Autonomous', 'Does the whole job alone: new key, every service moved and health-checked, old key revoked and proven dead.'],
  supervised: ['Supervised', 'Does everything except the irreversible revoke, which waits for on-call\'s approval.'],
  plan: ['Plan only', 'Investigates, then files what it would do and why for a human; changes nothing.'],
};

/** @param {import('../main.js').Context} ctx */
export function safety(ctx) {
  const audit = resource((s) => api.audit(s), { every: ctx.snapshot ? 0 : 5000 });
  const policy = resource((s) => api.policy(s), { every: ctx.snapshot ? 0 : 5000 });
  const creds = resource((s) => api.credentials(s), { every: ctx.snapshot ? 0 : 10000 });
  const modes = h('div');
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
    bind(modes, creds, {
      what: 'the autonomy levels',
      loading: () => skeleton(2, [16, 50]),
      isEmpty: (list) => !list.length,
      empty: () => empty('key', 'No credentials listed', 'List them in halflife.toml, each with a tier.'),
      render: (list) => h('ul', { class: 'rows' },
        ...list.map((c) => c.tier === 'decoy' ? h('li', { class: 'row control' }, h('span', { class: 'name mono', text: c.credential }),
          h('span', null, status('neutral', 'eye', 'Decoy: code only'),
            h('span', { class: 'why', text: 'Planted bait. A login with it is answered by code at once (disabled, fresh bait planted); the agent only investigates and reports.' })), h('span'))
          : h('li', { class: 'row control' }, h('span', { class: 'name mono', text: c.credential }),
          h('span', null, status(c.mode === 'autonomous' ? 'good' : c.mode === 'supervised' ? 'warning' : 'neutral',
            c.mode === 'autonomous' ? 'zap' : c.mode === 'supervised' ? 'eye' : 'file', MODE[c.mode || 'autonomous'][0]),
          h('span', { class: 'why', text: MODE[c.mode || 'autonomous'][1] + (c.tier ? ` Tier: ${c.tier}.` : '') })), h('span'))),
        h('li', { class: 'row control' }, h('span', { class: 'name', text: 'Superuser tier' }),
          h('span', null, status('neutral', 'phone', 'Always a human'),
            h('span', { class: 'why', text: 'Never rotated by Halflife: any action on it is handed to on-call.' })), h('span'))),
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
      h('section', { class: 'section', 'aria-labelledby': 'h-modes' },
        h('header', null, h('h2', { id: 'h-modes', text: 'How much it does alone' }),
          h('span', { class: 'aside', text: 'per credential tier, in halflife.toml' })), modes),
      h('section', { class: 'section', 'aria-labelledby': 'h-rules' },
        h('header', null, h('h2', { id: 'h-rules', text: 'Rules enforced in code' }), refused), rules)),
    title: 'Safety',
    destroy() { unsub.forEach((u) => u()); audit.stop(); policy.stop(); creds.stop(); },
  };
}
