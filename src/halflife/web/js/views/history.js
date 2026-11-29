// History: every incident the watcher finished since it was launched, kept across sandbox resets in a hash-chained
// ledger, each with its audit records to download.

import { h, icon, status } from '../dom.js';
import { api } from '../api.js';
import { money, secs, when } from '../format.js';
import { resource } from '../resource.js';
import { severity, sinceLine } from '../components/rows.js';
import { bind, empty, skeleton } from '../components/state.js';

/** @type {Record<string, string>} */
const TRIGGER = { visitor: 'Visitor', scheduled: 'Scheduled', schedule: 'Schedule', operator: 'Operator', 'before the ledger': 'Earlier log' };

/** @param {import('../types.js').LedgerEntry} e */
function row(e) {
  const rotation = e.kind === 'rotation'; // planned: nothing leaked, so no severity
  return h('li', { class: 'row ledger' },
    h('span', { class: 'mono faint hide-sm', text: '#' + e.n }),
    when(e.at),
    h('span', { class: 'hide-sm' }, h('span', { class: 'tag', text: TRIGGER[e.trigger] || e.trigger })),
    h('span', { class: 'hide-sm' }, rotation ? status('accent', 'refresh', 'Rotation') : severity(e.severity || 'none')),
    h('span', { class: 'truncate' }, h('span', { class: 'mono', text: rotation ? e.key || e.credential || 'key' : e.incident || 'incident' }),
      e.source && h('span', { class: 'muted', text: (rotation ? ' replaced, ' : ' from ') + e.source })),
    e.proved_dead ? status('good', 'check', `${secs(e.seconds_to_revoke)} · proven dead`)
      : status('neutral', 'minus', e.seconds_to_revoke != null ? `revoked in ${secs(e.seconds_to_revoke)}` : 'not revoked'),
    h('span', { class: 'num muted hide-sm', text: money(e.cost_inr) }),
    e.trace ? h('a', { class: 'iconbtn hide-sm', href: `/v1/ledger/${e.n}/trace`, download: `halflife-${e.n}-${e.incident || e.source || 'entry'}.jsonl`,
      'aria-label': `Download the audit records of entry ${e.n}` }, icon('download'))
      : h('span', { class: 'faint hide-sm', title: 'Only the newest 300 are kept', text: '–' }));
}

/** @param {import('../main.js').Context} ctx */
export function history(ctx) {
  const data = resource((s) => api.ledger({ limit: 200 }, s), { every: ctx.snapshot ? 0 : 10000 });
  const box = h('div');
  const unsub = bind(box, data, {
    what: 'the history',
    loading: () => skeleton(8, [6, 10, 10, 12, 30, 16]),
    isEmpty: (l) => !l.incidents.length,
    empty: () => empty('clock', 'Nothing handled yet',
      'Every incident the agent finishes is kept here with its audit records, even when the sandbox is reset.'),
    render: (l) => h('div', { class: 'stack' },
      sinceLine(l.summary),
      h('section', { class: 'section', 'aria-labelledby': 'h-history' },
        h('header', null, h('h2', { id: 'h-history', text: 'Every incident and rotation since launch' }),
          h('span', { class: 'aside', text: 'Visitor: handled within 3 minutes of a Leak a key press' })),
        h('div', { class: 'row ledger head', 'aria-hidden': 'true' }, h('span', { class: 'hide-sm', text: '#' }), h('span', { text: 'Filed' }),
          h('span', { class: 'hide-sm', text: 'Started by' }), h('span', { class: 'hide-sm', text: 'Severity' }), h('span', { text: 'What' }),
          h('span', { text: 'Outcome' }), h('span', { class: 'hide-sm', text: 'Cost' }), h('span', { class: 'hide-sm', text: '' })),
        h('ul', { class: 'rows' }, ...l.incidents.map(row)))),
  });
  return { node: box, title: 'History', destroy() { unsub(); data.stop(); } };
}
