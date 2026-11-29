// Activity: what the agent is doing and why, one line per action, grouped by the alert that started it.
// Read straight from the audit stream, so the screen and the record cannot disagree.

import { announce, h, icon, replace } from '../dom.js';
import { clock, plural, readable, when } from '../format.js';
import { STEPS } from '../store.js';
import { openDrawer } from '../components/drawer.js';
import { headlineNode } from '../components/rows.js';
import { empty, skeleton } from '../components/state.js';

/** @typedef {import('../types.js').Group} Group */
/** @typedef {import('../types.js').Row} Row */

/** Make `parent` hold exactly `nodes`, touching only what differs, so focus and scroll stay put while events arrive. @param {Element} parent @param {Element[]} nodes */
function sync(parent, nodes) {
  nodes.forEach((n, i) => { if (parent.children[i] !== n) parent.insertBefore(n, parent.children[i] ?? null); });
  while (parent.children.length > nodes.length) parent.lastElementChild?.remove();
}

/** proved_dead → Proved dead @param {string} k */
const words = (k) => k.charAt(0).toUpperCase() + k.slice(1).replaceAll('_', ' ');
/** One value as a person reads it. @param {unknown} v @returns {string} */
const plain = (v) => (v === true ? 'yes' : v === false ? 'no' : v == null || v === '' ? '–'
  : Array.isArray(v) ? (v.length ? v.map(plain).join(', ') : 'none')
    : typeof v === 'object' ? Object.entries(v).map(([k, x]) => `${words(k).toLowerCase()}: ${plain(x)}`).join(' · ')
      : readable(String(v)));
/** A record's fields, one per line; a list of records gets one line per item. @param {unknown} data */
function fields(data) {
  if (data == null || typeof data !== 'object' || Array.isArray(data)) {
    return Array.isArray(data) ? h('ul', { class: 'plainlist' }, ...data.map((x) => h('li', { text: plain(x) }))) : h('p', { text: plain(data) });
  }
  return h('dl', { class: 'kvlist' }, ...Object.entries(data).filter(([k]) => k !== 'reason').flatMap(([k, v]) => [
    h('dt', { text: words(k) }),
    Array.isArray(v) && v.some((x) => x && typeof x === 'object')
      ? h('dd', null, h('ul', { class: 'plainlist' }, ...v.map((x) => h('li', { text: plain(x) }))))
      : h('dd', { text: plain(v) })]));
}

/** @param {Row} r */
function showDetails(r) {
  const d = /** @type {any} */ (r.detail);
  const tool = d && typeof d === 'object' && !Array.isArray(d) && d.tool;
  const copy = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn', type: 'button' }, icon('copy'), 'Copy as JSON'));
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(JSON.stringify(d, null, 2)); announce('Copied'); copy.lastChild?.replaceWith('Copied'); }
    catch { announce('Could not copy here.'); }
  });
  openDrawer(r.text,
    h('dl', { class: 'kvlist' },
      h('dt', { text: 'When' }), h('dd', { text: new Date(r.ts * 1000).toLocaleString() }),
      r.why && h('dt', { text: 'Why' }), r.why && h('dd', { text: r.why }),
      r.tags.length > 0 && h('dt', { text: 'Policy' }), r.tags.length > 0 && h('dd', { text: r.tags.join(', ') }),
      tool && h('dt', { text: 'Step' }), tool && h('dd', { class: 'mono', text: tool })),
    ...(tool ? [h('h3', { text: 'What it asked for' }), fields(d.args || {}), h('h3', { text: 'What came back' }), fields(d.result ?? '–')]
      : [h('h3', { text: 'Details' }), fields(d)]),
    h('div', { class: 'form-actions drawerfoot' }, copy,
      h('span', { class: 'hint', text: `Record ${r.key}. Secret values were redacted before it was written. Each record hashes the one before it.` })));
}

/** @param {Row} r */
function rowNode(r) {
  const passed = r.soak.filter(Boolean).length;
  const cells = [
    h('span', { class: 'mono faint', text: clock(r.ts) }),
    r.pending ? h('span', { class: 'spin', role: 'img', 'aria-label': 'in progress' }) : icon(r.icon),
    h('span', { class: 'what' }, r.text,
      r.soak.length > 0 && h('span', { class: 'soak', role: 'img', 'aria-label': `${passed} of ${r.soak.length} health checks passed` }, ...r.soak.map((ok) => h('i', { class: ok ? '' : 'bad' }))),
      r.why && h('span', { class: 'why', text: r.why })),
    h('span', { class: 'tags' }, ...r.tags.map((t) => h('span', { class: 'tag', text: t }))),
  ];
  const cls = `row feedrow ${r.tone} ${r.kind}`;
  return h('li', null, r.detail ? h('button', { class: cls, type: 'button', 'aria-haspopup': 'dialog', onclick: () => showDetails(r) }, ...cells) : h('div', { class: cls }, ...cells));
}

/** One alert and everything done about it. Rows are kept and only the changed ones are redrawn. @param {Group} first @param {boolean} open */
function groupPart(first, open) {
  const title = h('span', { class: 'truncate' });
  const count = h('span', { class: 'faint hide-sm' });
  const steps = h('div', { class: 'steps' });
  const list = h('ul', { class: 'rows' });
  const node = h('details', { class: 'group', open },
    h('summary', { class: 'row grouphead' }, h('span', { class: 'chev' }, icon('arrow')), title, count, when(first.startedAt)), steps, list);
  /** @type {Map<string, {sig: string, node: HTMLElement}>} */
  const rows = new Map();
  let drawn = '';
  return {
    node,
    /** @param {Group} g */
    update(g) {
      const sig = g.rows.map((r) => `${r.key}${r.pending}${r.text}${r.tags.length}${r.soak.length}`).join('|') + g.steps.join() + g.title;
      if (sig === drawn) return;
      drawn = sig;
      title.textContent = g.title;
      title.title = g.title;
      count.textContent = plural(g.rows.filter((r) => r.kind === 'action').length, 'action');
      steps.hidden = !g.window;
      if (g.window) {
        replace(steps, ...STEPS.map(([id, label]) => h('span', { class: g.steps.includes(id) ? 'done' : '' }, icon(g.steps.includes(id) ? 'check' : 'minus'), label,
          h('span', { class: 'sr-only', text: g.steps.includes(id) ? ' (done)' : ' (not yet)' }))));
      }
      sync(list, g.rows.map((r) => {
        const rowSig = `${r.pending}${r.text}${r.tags.join()}${r.soak.join()}`;
        let kept = rows.get(r.key);
        if (!kept || kept.sig !== rowSig) rows.set(r.key, kept = { sig: rowSig, node: rowNode(r) });
        return kept.node;
      }));
    },
  };
}

/** @param {import('../main.js').Context} ctx */
export function activity(ctx) {
  const head = h('div');
  const feed = h('div', { class: 'feed' });
  /** @type {Map<string, ReturnType<typeof groupPart>>} */
  const parts = new Map();
  let waited = false; // the backlog arrives within a moment: a skeleton first, the empty state only after that

  function paint() {
    const m = ctx.store.model;
    replace(head, headlineNode(m.headline));
    if (!m.groups.length) {
      parts.clear();
      return replace(feed, waited ? empty('activity', 'Nothing has happened yet',
        ctx.session().can_leak ? 'Press Leak a key: every step the agent takes shows up here as it happens, with its reason.'
          : 'When a key leaks, every step the agent takes shows up here as it happens, with its reason. Try: halflife chaos leak-intruder')
        : skeleton(6, [8, 56, 14]));
    }
    if (!parts.size) replace(feed);
    const newest = m.groups[m.groups.length - 1];
    for (const id of parts.keys()) if (!m.groups.some((g) => g.id === id)) parts.delete(id);
    sync(feed, [...m.groups].reverse().map((g) => {
      let part = parts.get(g.id);
      if (!part) parts.set(g.id, part = groupPart(g, g === newest));
      part.update(g);
      return part.node;
    }));
  }

  const timer = setTimeout(() => { waited = true; paint(); }, 1200);
  const unsub = ctx.store.subscribe(paint);
  paint();
  return {
    node: h('div', { class: 'stack' }, head,
      h('section', { class: 'section', 'aria-labelledby': 'h-feed' },
        h('header', null, h('h2', { id: 'h-feed', text: 'Newest alert first' }),
          h('a', { class: 'aside', href: '#/incidents', text: 'All incidents' })), feed)),
    title: 'Activity',
    destroy() { unsub(); clearTimeout(timer); },
  };
}
