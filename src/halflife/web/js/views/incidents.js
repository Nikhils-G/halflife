// Incidents: every alert that was filed, newest first. The server filters and limits; nothing is computed here.

import { h, icon } from '../dom.js';
import { api } from '../api.js';
import { resource } from '../resource.js';
import { incidentRow } from '../components/rows.js';
import { bind, empty, skeleton } from '../components/state.js';

const FILTERS = /** @type {const} */ ([['', 'All'], ['breach', 'Breach'], ['exposure', 'Exposure'], ['none', 'No exposure']]);
const PAGE = 50, MOST = 200; // the API returns at most 200

/** @param {import('../main.js').Context} ctx */
export function incidents(ctx) {
  let severity = '';
  let limit = PAGE;
  const list = resource((s) => api.incidents({ severity, limit }, s), { every: ctx.snapshot ? 0 : 5000 });
  const box = h('div');
  const buttons = FILTERS.map(([value, label]) => h('button', { type: 'button', 'aria-pressed': String(value === severity), onclick: () => choose(value) }, label));

  /** @param {string} value */
  function choose(value) {
    severity = value;
    limit = PAGE;
    buttons.forEach((b, i) => b.setAttribute('aria-pressed', String(FILTERS[i][0] === value)));
    list.refresh();
  }

  const unsub = bind(box, list, {
    what: 'the incidents',
    loading: () => skeleton(8, [12, 8, 40, 14, 14]),
    isEmpty: (rows) => !rows.length,
    empty: () => (severity
      ? empty('search', `Nothing filed as ${FILTERS.find(([v]) => v === severity)?.[1].toLowerCase()}`, 'No incident matches this filter.',
        h('button', { class: 'btn', type: 'button', onclick: () => choose('') }, 'Show all'))
      : empty('shield', 'No incidents yet',
        ctx.session().can_leak ? 'Press Leak a key to post a live key somewhere it should not be. The incident the agent files appears here.'
          : 'When a managed key shows up in a CI log, a ticket, chat or a scanner report, the incident the agent files appears here.')),
    render: (rows) => h('div', null,
      h('div', { class: 'row incident head', 'aria-hidden': 'true' }, h('span', { text: 'Severity' }), h('span', { class: 'hide-sm', text: 'ID' }), h('span', { text: 'What happened' }),
        h('span', { class: 'hide-sm', text: 'Key' }), h('span', { class: 'hide-sm', text: 'Outcome' }), h('span', { class: 'when', text: 'Filed' })),
      h('ul', { class: 'rows' }, ...rows.map(incidentRow)),
      rows.length >= limit && limit < MOST && h('div', { class: 'more' },
        h('button', { class: 'btn quiet', type: 'button', onclick: () => { limit = Math.min(MOST, limit + PAGE); list.refresh(); } }, icon('clock'), 'Show older'))),
  });

  return {
    node: h('div', null, h('div', { class: 'toolbar' }, h('div', { class: 'seg', role: 'group', 'aria-label': 'Filter by severity' }, ...buttons)), box),
    title: 'Incidents',
    destroy() { unsub(); list.stop(); },
  };
}
