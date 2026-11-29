// Insights: what the since-launch ledger says, in four charts. How fast keys die, how many incidents and how bad,
// where leaks come from, and what the model costs. Each chart leads with its takeaway in words and has a table
// twin, so the numbers never hide in the drawing.

import { h, icon } from '../dom.js';
import { api } from '../api.js';
import { resource } from '../resource.js';
import { columns, dotPlot, rankedBars, stackedColumns } from '../components/charts.js';
import { severity, sinceLine } from '../components/rows.js';
import { bind, empty, skeleton } from '../components/state.js';
import { money, plural, secs } from '../format.js';

/** @typedef {import('../types.js').LedgerEntry & {kind?: string}} Entry */

const TARGET_S = 60; // shortcut: a fixed target, the one the README states; make it a setting if teams ask

const dayKey = new Intl.DateTimeFormat('en-CA', { year: 'numeric', month: '2-digit', day: '2-digit' }); // YYYY-MM-DD, local
const dayName = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short' });
const hourName = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
const fullName = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** Where a leak was found, from its source id: the agent's own naming (ci-…, gh-…, chat-…). @param {string|null} source */
export function kindOf(source) {
  const s = String(source || '');
  if (s.startsWith('gh-')) return 'GitHub Actions';
  if (s.startsWith('ci-')) return 'CI logs';
  if (s.startsWith('chat-')) return 'Chat';
  if (s.startsWith('ticket-')) return 'Tickets';
  if (s.startsWith('gitleaks-') || s.startsWith('trufflehog-')) return 'Scanner reports';
  if (s.startsWith('trap-')) return 'Test files';
  if (s.startsWith('decoy-')) return 'Decoy keys';
  if (s.startsWith('order-')) return 'Rotation orders';
  return 'Other';
}

/** @param {number[]} values */
const median = (values) => {
  const v = [...values].sort((a, b) => a - b);
  return v.length ? (v.length % 2 ? v[(v.length - 1) / 2] : Math.round((v[v.length / 2 - 1] + v[v.length / 2]) / 2)) : null;
};

/** Every local day from the first entry to the last, oldest first (the last 30 at most). @param {Entry[]} entries */
function days(entries) {
  const first = new Date((entries[0].at ?? 0) * 1000), last = new Date((entries[entries.length - 1].at ?? 0) * 1000);
  const out = [];
  for (let d = new Date(first.getFullYear(), first.getMonth(), first.getDate()); d <= last; d.setDate(d.getDate() + 1)) {
    out.push({ key: dayKey.format(d), label: dayName.format(d) });
  }
  return out.slice(-30);
}

/**
 * One chart card: title, takeaway, the drawing and its table twin behind a Show table button.
 * @param {string} id @param {string} title @param {Node} takeaway @param {{node: HTMLElement}} chart
 * @param {string[]} head @param {(string|Node)[][]} rows
 */
function card(id, title, takeaway, chart, head, rows) {
  const table = h('div', { class: 'tablewrap', id: `t-${id}`, hidden: true, tabIndex: 0, role: 'region', 'aria-label': `${title}, as a table` },
    h('table', { class: 'grid' },
      h('thead', null, h('tr', null, ...head.map((c, i) => h('th', { scope: 'col', class: i ? 'num-col' : '', text: c })))),
      h('tbody', null, ...rows.map((r) => h('tr', null, ...r.map((c, i) => h(i ? 'td' : 'th', i ? { class: 'num-col' } : { scope: 'row' }, c)))))));
  const toggle = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn quiet', type: 'button', 'aria-expanded': 'false', 'aria-controls': `t-${id}` },
    icon('list'), 'Show table'));
  toggle.addEventListener('click', () => {
    const open = table.hidden;
    table.hidden = !open;
    toggle.setAttribute('aria-expanded', String(open));
    toggle.lastChild?.replaceWith(open ? 'Hide table' : 'Show table');
  });
  return h('section', { class: 'section chartcard', 'aria-labelledby': `h-${id}` },
    h('header', null, h('h2', { id: `h-${id}`, text: title }), toggle),
    h('p', { class: 'takeaway' }, takeaway), chart.node, table);
}

/** @param {...(string|Node)} parts */
const said = (...parts) => h('span', null, ...parts);

/** @param {import('../main.js').Context} ctx */
export function insights(ctx) {
  const data = resource((s) => api.ledger({ limit: 500 }, s), { every: ctx.snapshot ? 0 : 30000 });
  const box = h('div');
  /** @type {{destroy: () => void}[]} */
  const drawn = [];

  /** @param {import('../types.js').Ledger} l */
  function render(l) {
    drawn.splice(0).forEach((c) => c.destroy());
    const all = /** @type {Entry[]} */ ([...l.incidents]).filter((e) => e.at != null).sort((a, b) => (a.at ?? 0) - (b.at ?? 0));
    const incidents = all.filter((e) => (e.kind ?? 'incident') === 'incident');
    const cards = [];

    // 1. how fast keys die
    const revoked = incidents.filter((e) => e.seconds_to_revoke != null);
    const med = median(revoked.map((e) => /** @type {number} */ (e.seconds_to_revoke)));
    const within = revoked.filter((e) => /** @type {number} */ (e.seconds_to_revoke) <= TARGET_S).length;
    if (revoked.length) {
      const chart = dotPlot(revoked.map((e) => ({
        t: /** @type {number} */ (e.at), v: /** @type {number} */ (e.seconds_to_revoke),
        title: `${secs(e.seconds_to_revoke)} to revoke`, detail: `${e.incident || 'Incident'} · ${e.source || 'unknown source'} · ${fullName.format((e.at ?? 0) * 1000)}`,
      })), { median: med, target: TARGET_S, timeLabel: (t, span) => (span < 36 * 3600 ? hourName : dayName).format(t * 1000) });
      drawn.push(chart);
      const notRevoked = incidents.length - revoked.length;
      cards.push(card('revoke', 'Time from alert to revoked', said(
        h('b', { text: `Median ${secs(med)}` }), ` · ${within} of ${revoked.length} within the ${TARGET_S} s target`,
        notRevoked ? ` · ${notRevoked} not revoked (a human was asked, or nothing to rotate)` : ''), chart,
        ['Incident', 'Filed', 'Source', 'Seconds to revoke'],
        revoked.map((e) => [e.incident || '–', fullName.format((e.at ?? 0) * 1000), e.source || '–', String(e.seconds_to_revoke)])));
    } else {
      cards.push(h('section', { class: 'section chartcard', 'aria-labelledby': 'h-revoke' },
        h('header', null, h('h2', { id: 'h-revoke', text: 'Time from alert to revoked' })),
        empty('clock', 'No key revoked yet', 'Each revoke shows here as a dot, with the median and the 60 s target.')));
    }

    // 2. how many, how bad
    const span = days(incidents.length ? incidents : all);
    const SERIES = [{ key: 'breach', label: 'Breach', cls: 'sev-breach' }, { key: 'exposure', label: 'Exposure', cls: 'sev-exposure' },
      { key: 'none', label: 'No exposure', cls: 'sev-none' }];
    const bands = span.map((d) => {
      /** @type {Record<string, number>} */
      const values = { breach: 0, exposure: 0, none: 0 };
      for (const e of incidents) if (dayKey.format((e.at ?? 0) * 1000) === d.key) values[e.severity === 'breach' || e.severity === 'exposure' ? e.severity : 'none'] += 1;
      return { label: d.label, title: d.label, values };
    });
    const busiest = bands.reduce((b, x) => (Object.values(x.values).reduce((a, c) => a + c, 0) > Object.values(b.values).reduce((a, c) => a + c, 0) ? x : b), bands[0]);
    const breaches = incidents.filter((e) => e.severity === 'breach').length;
    const sev = stackedColumns(bands, SERIES);
    drawn.push(sev);
    cards.push(card('days', 'Incidents per day, by severity', said(
      h('b', { text: plural(incidents.length, 'incident') }), ` over ${plural(bands.length, 'day')} · ${plural(breaches, 'breach', 'breaches')}`,
      bands.length > 1 ? ` · busiest: ${busiest.label}` : ''),
      { node: h('div', null, h('div', { class: 'legend', 'aria-hidden': 'true' }, severity('breach'), severity('exposure'), severity('none')), sev.node) },
      ['Day', 'Breach', 'Exposure', 'No exposure', 'Total'],
      bands.map((b) => [b.label, String(b.values.breach), String(b.values.exposure), String(b.values.none),
        String(b.values.breach + b.values.exposure + b.values.none)])));

    // 3. where leaks come from
    /** @type {Record<string, number>} */
    const byKind = {};
    for (const e of incidents) byKind[kindOf(e.source)] = (byKind[kindOf(e.source)] || 0) + 1;
    const kinds = Object.entries(byKind).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: k, value: v, detail: plural(v, 'incident') }));
    if (kinds.length) {
      const bars = rankedBars(kinds);
      drawn.push(bars);
      cards.push(card('sources', 'Where leaks came from', said(
        'Most came from ', h('b', { text: kinds[0].label }), ` (${kinds[0].value} of ${incidents.length})`), bars,
        ['Where', 'Incidents'], kinds.map((k) => [k.label, String(k.value)])));
    }

    // 4. what the model costs
    const spend = span.map((d) => ({ label: d.label, title: d.label,
      value: Math.round(all.filter((e) => dayKey.format((e.at ?? 0) * 1000) === d.key).reduce((n, e) => n + (e.cost_inr || 0), 0) * 100) / 100 }));
    const totalSpend = all.reduce((n, e) => n + (e.cost_inr || 0), 0);
    const cost = columns(spend, money);
    drawn.push(cost);
    cards.push(card('spend', 'Model spend per day', said(
      h('b', { text: `${money(totalSpend)} in total` }), all.length ? ` · ${money(totalSpend / all.length)} per incident on average` : ''), cost,
      ['Day', 'Model spend'], spend.map((d) => [d.label, money(d.value)])));

    return h('div', { class: 'stack' },
      sinceLine(l.summary),
      h('div', { class: 'chartgrid' }, ...cards));
  }

  const unsub = bind(box, data, {
    what: 'the insights',
    loading: () => h('div', { class: 'chartgrid', 'aria-hidden': 'true' },
      ...[0, 1, 2, 3].map(() => h('div', { class: 'section chartcard' }, skeleton(1, [40]), h('div', { class: 'skel chartskel' })))),
    isEmpty: (l) => !l.incidents.length,
    empty: () => empty('chart', 'Nothing to chart yet',
      'Insights fill in as the agent finishes incidents. Every one is kept in the since-launch ledger, even across sandbox resets.'),
    render,
  });

  return { node: box, title: 'Insights', destroy() { unsub(); data.stop(); drawn.forEach((c) => c.destroy()); } };
}
