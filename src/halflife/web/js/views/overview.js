// Overview: for the person on call. In order: is something wrong, does it need me, what happened lately,
// who holds which key. One line of figures, no tiles.

import { h, icon, replace } from '../dom.js';
import { api } from '../api.js';
import { resource } from '../resource.js';
import { bind, empty, skeleton } from '../components/state.js';
import { ask } from '../components/ask.js';
import { rotationMap } from '../components/map.js';
import { headlineNode, incidentRow, keymap, sinceLine } from '../components/rows.js';
import { exposureWindow } from '../components/window.js';
import { money, secs } from '../format.js';

/** @param {import('../main.js').Context} ctx */
export function overview(ctx) {
  const figures = resource((s) => api.overview(s), { every: 5000 });
  const incidents = resource((s) => api.incidents({ limit: 6 }, s), { every: 5000 });
  const services = resource((s) => api.services(s), { every: 2000 });
  const ledger = resource((s) => api.ledger({ limit: 1 }, s), { every: 15000 });
  const creds = resource((s) => api.credentials(s), { every: 5000 }); // the map draws keys nobody is on yet

  // Who holds which key, as a map (default) or the table; the choice is this viewer's and is remembered
  const map = rotationMap();
  /** @type {'map'|'table'} */
  let keysView = 'map';
  try { if (localStorage.getItem(VIEW_KEY) === 'table') keysView = 'table'; } catch { /* storage blocked: the default */ }
  const viewButtons = /** @type {const} */ (['map', 'table']).map((v) => h('button', { type: 'button', 'aria-pressed': String(v === keysView),
    onclick: () => setView(v) }, icon(v === 'map' ? 'map' : 'list'), v === 'map' ? 'Map' : 'Table'));
  /** @param {'map'|'table'} v */
  function setView(v) {
    keysView = v;
    try { localStorage.setItem(VIEW_KEY, v); } catch { /* not remembered */ }
    viewButtons.forEach((b, i) => b.setAttribute('aria-pressed', String(['map', 'table'][i] === v)));
    if (services.state.data) replace(keys, keyView(services.state.data));
  }
  /** @param {import('../types.js').Service[]} s */
  function keyView(s) {
    const strangers = Object.values(ctx.store.model.strangers);
    if (keysView === 'table') return keymap(s, strangers);
    map.update(s, creds.state.data ?? [], strangers);
    return map.node;
  }

  const headline = h('div');
  const figureLine = h('div');
  const since = h('div');
  const windowBox = h('div');
  const asks = h('div');
  const recent = h('div');
  const keys = h('div');
  /** @type {ReturnType<typeof exposureWindow>|null} */
  let win = null;
  /** @type {import('../types.js').Window|null|undefined} */
  let drawn;
  /** the window's end when it was drawn: the same window object is closed in place by the revoke @type {number|null|undefined} */
  let drawnEnd;

  function paint() {
    const m = ctx.store.model;
    replace(headline, headlineNode(m.headline));
    const group = m.groups[m.groups.length - 1];
    const w = group?.window ?? m.lastWindow;
    if (w !== drawn || (w && (!w.end || w.end !== drawnEnd))) {
      win?.destroy();
      const rows = group?.rows ?? [];
      win = w ? exposureWindow(w, { live: !w.end && !ctx.snapshot, until: rows[rows.length - 1]?.ts }) : null;
      replace(windowBox, ...(win ? [h('section', { class: 'section', 'aria-label': 'Exposure window' },
        h('header', null, h('h2', { text: w?.end ? 'Latest rotation' : 'Exposure window, still open' }),
          h('span', { class: 'aside', text: w?.end ? 'how long the leaked key stayed usable, to scale' : 'the leaked key still works: nothing has revoked it yet' })), win.node)] : []));
      drawn = w;
      drawnEnd = w?.end;
    }
    const s = services.state.data;
    if (s) replace(keys, keyView(s));
  }

  const unsub = [
    ctx.store.subscribe(paint),
    bind(figureLine, figures, {
      what: 'the figures',
      loading: () => h('div', { class: 'figures', 'aria-hidden': 'true' }, h('span', { class: 'skel', style: 'width:320px;max-width:100%' })),
      render: (o) => h('div', { class: 'figures' },
        h('span', null, h('b', { text: secs(o.time_to_revoke_s.median) }), 'median from alert to revoked'),
        h('span', null, h('b', { text: String(o.incidents.total) }), o.incidents.total === 1 ? 'incident' : 'incidents'),
        h('span', null, h('b', { text: String(o.incidents.breach) }), o.incidents.breach === 1 ? 'breach' : 'breaches'),
        h('span', null, h('b', { text: String(o.policy_blocks) }), 'refused by policy'),
        h('span', null, h('b', { text: money(o.model_spend_inr) }), 'model spend, this run')),
    }),
    bind(since, ledger, {
      what: 'the history',
      loading: nothing,
      isEmpty: (l) => !l.summary.incidents,
      empty: nothing, // nothing finished yet: no line
      render: (l) => h('div', { class: 'sincewrap' }, sinceLine(l.summary), h('a', { class: 'aside', href: '#/history', text: 'History' })),
    }),
    bind(asks, ctx.questions, {
      what: 'the questions for on-call',
      loading: nothing,
      isEmpty: (qs) => !waiting(qs).length,
      empty: nothing, // no question, no section
      render: (qs) => h('section', { class: 'section', 'aria-labelledby': 'h-needs' },
        h('header', null, h('h2', { id: 'h-needs', text: 'Needs you' }),
          h('span', { class: 'aside', text: 'The agent stopped and asked. An answer resumes the job.' })),
        ...waiting(qs).map((q) => ask(q, ctx.session(), ctx.questions.refresh))),
    }),
    bind(recent, incidents, {
      what: 'the incidents',
      loading: () => skeleton(4, [12, 8, 40, 14, 14]),
      isEmpty: (rows) => !rows.length,
      empty: () => empty('shield', 'No incidents yet',
        ctx.session().can_leak ? 'Press Leak a key to post a live key somewhere it should not be, and watch the agent handle it.'
          : 'When a managed key shows up in a CI log, a ticket, chat or a scanner report, it appears here. Try: halflife chaos leak-intruder'),
      render: (rows) => h('ul', { class: 'rows' }, ...rows.map(incidentRow)),
    }),
    bind(keys, services, {
      what: 'the services',
      loading: () => skeleton(3, [22, 12, 12]),
      isEmpty: (s) => !s.length,
      empty: () => empty('key', 'No services listed', 'List your services and credentials in halflife.toml.'),
      render: (s) => keyView(s),
    }),
    creds.subscribe(() => { if (services.state.data && keysView === 'map') replace(keys, keyView(services.state.data)); }),
  ];
  paint();

  const node = h('div', { class: 'stack' },
    h('div', null, headline, figureLine, since),
    windowBox,
    asks,
    h('section', { class: 'section', 'aria-labelledby': 'h-recent' },
      h('header', null, h('h2', { id: 'h-recent', text: 'Recent incidents' }), h('a', { class: 'aside', href: '#/incidents', text: 'All incidents' })), recent),
    h('section', { class: 'section', 'aria-labelledby': 'h-keys' },
      h('header', null, h('h2', { id: 'h-keys', text: 'Who holds which key' }), h('span', { class: 'aside', text: 'asked live from each service' }),
        h('div', { class: 'seg keyview', role: 'group', 'aria-label': 'Show who holds which key as' }, ...viewButtons)), keys));

  return {
    node,
    title: 'Overview',
    destroy() { unsub.forEach((u) => u()); figures.stop(); incidents.stop(); services.stop(); ledger.stop(); creds.stop(); win?.destroy(); map.destroy(); },
  };
}

const VIEW_KEY = 'halflife-keys-view';

/** One open question per credential, the newest. @param {import('../types.js').Question[]} qs */
function waiting(qs) {
  /** @type {Record<string, import('../types.js').Question>} */
  const byCredential = {};
  for (const q of qs) if (!q.answered && q.credential && !q.update && !byCredential[q.credential]) byCredential[q.credential] = q;
  return Object.values(byCredential);
}

/** @param {import('../types.js').Question[]} qs */
export const waitingCount = (qs) => waiting(qs).length;

const nothing = () => document.createDocumentFragment();
