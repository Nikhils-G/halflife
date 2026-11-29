// The audit log, record by record, with its hash chain checked in this browser, not taken from the server.
// Filters and search find a record; a record opens as fields; the tamper test changes one character on your copy
// and shows the chain catching it.

import { announce, h, icon, replace, status } from '../dom.js';
import { clock, plural } from '../format.js';
import { category, summaries } from '../trace.js';
import { canVerify, tamper, verifyChain } from '../verify.js';
import { openDrawer } from './drawer.js';
import { fields } from './fields.js';
import { empty, failed, skeleton } from './state.js';

/** @typedef {import('../trace.js').Category} Category */
/** @typedef {import('../verify.js').ChainCheck} ChainCheck */

/** @type {[Category, string, string][]} */
const FAMILIES = [['alert', 'Alerts', 'bell'], ['model', 'Model', 'zap'], ['tool', 'Tools', 'arrow'], ['policy', 'Policy', 'shield'],
  ['incident', 'Incidents', 'file'], ['system', 'System', 'list']];
const LABEL = Object.fromEntries(FAMILIES.map(([k, label, ic]) => [k, { label, ic }]));
const PAGE = 400;

/**
 * @param {{load: (signal: AbortSignal) => Promise<string>, live?: boolean, download: {href: string, name: string}}} source
 * @returns {{node: HTMLElement, destroy: () => void}}
 */
export function auditView(source) {
  const root = h('div', { class: 'auditview' });
  const head = h('div', { class: 'chainline', role: 'status' });
  const toolbar = h('div', { class: 'toolbar audittools' });
  const tamperBox = h('div', { class: 'tamper' });
  const list = h('ul', { class: 'rows auditrows' });
  const more = h('div', { class: 'more' });
  let original = '';
  let text = '';
  /** @type {ChainCheck|null} */
  let check = null;
  /** @type {string[]} */
  let lines = [];
  /** one plain line per record, by position @type {Map<number, string>} */
  let textOf = new Map();
  /** @type {Category|''} */
  let family = '';
  let query = '';
  let shown = PAGE;
  /** @type {{index: number, before: string, after: string}|null} */
  let changed = null;
  /** @type {AbortController|null} */
  let ctrl = null;
  /** @type {ReturnType<typeof setTimeout>|undefined} */
  let timer;
  let stopped = false;

  const search = /** @type {HTMLInputElement} */ (h('input', { type: 'search', placeholder: 'Search the records', 'aria-label': 'Search the records' }));
  search.addEventListener('input', () => { query = search.value.trim().toLowerCase(); shown = PAGE; paintRows(); });
  const chips = h('div', { class: 'seg', role: 'group', 'aria-label': 'Show records of one kind' });
  const pickIndex = /** @type {HTMLInputElement} */ (h('input', { type: 'number', min: '1', value: '1', class: 'num', 'aria-label': 'Record to change (its position in the log)' }));
  const tamperBtn = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn', type: 'button' }, icon('erase'), 'Change one character'));
  const undoBtn = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn quiet', type: 'button', hidden: true }, icon('undo'), 'Undo'));
  const tamperOut = h('p', { class: 'hint', role: 'status' });
  tamperBtn.addEventListener('click', async () => {
    const index = Math.min(lines.length, Math.max(1, Number(pickIndex.value) || 1)) - 1;
    const result = tamper(original, index);
    if (!result) { tamperOut.textContent = 'That record has nothing to change.'; return; }
    text = result.text;
    changed = { index, before: result.before, after: result.after };
    await verify();
    undoBtn.hidden = false;
  });
  undoBtn.addEventListener('click', async () => {
    text = original;
    changed = null;
    undoBtn.hidden = true;
    await verify();
  });
  replace(tamperBox,
    h('div', { class: 'tamperhead' }, h('b', { text: 'Tamper test' }),
      h('span', { class: 'muted', text: 'Change one character of a record in your copy of the log and watch the chain catch it. The real log is untouched.' })),
    h('div', { class: 'form-actions' }, h('label', { class: 'lbl', text: 'Record' }, ' ', pickIndex), tamperBtn, undoBtn),
    tamperOut);

  async function verify() {
    check = await verifyChain(text);
    lines = text.split('\n').filter((l) => l.trim());
    const events = check.records.map((r) => r.event).filter((e) => e !== null);
    const texts = summaries(/** @type {import('../types.js').AuditEvent[]} */ (events));
    textOf = new Map(check.records.filter((r) => r.event).map((r, i) => [r.index, texts[i]]));
    paintHead();
    paintChips();
    paintRows();
    if (changed && check.firstBroken !== null) {
      const r = check.records[check.firstBroken];
      tamperOut.replaceChildren(icon('alert'), h('span', { text: `You changed “${changed.before}” to “${changed.after}” in record ${changed.index + 1} of your copy. `
        + `Your browser recomputed all ${check.count} hashes and caught it: record ${r.index + 1} no longer matches its own hash, so it and everything after it can no longer be trusted. Undo puts it back.` }));
      announce(`Chain broken at record ${r.index + 1}`);
    } else if (!changed) {
      tamperOut.textContent = '';
    }
  }

  function paintHead() {
    if (!check) return;
    const dl = h('a', { class: 'btn', href: source.download.href, download: source.download.name }, icon('download'), 'Download records');
    if (!check.available) {
      return replace(head, status('neutral', 'minus', `${plural(check.count, 'record')}. This browser can't compute hashes on this page (it needs HTTPS or this machine), so the chain is not checked here.`), dl);
    }
    const first = check.records[0];
    const from = check.anchored ? ` from record ${first?.seq ?? '?'}, linked to the record before it` : ' from the first record';
    if (check.ok) {
      replace(head, status('good', 'check', `${plural(check.count, 'record')} verified in your browser`),
        h('span', { class: 'muted', text: `Chain intact${from}. Each record's SHA-256 matches, and each points at the one before it.` }), dl);
    } else {
      const r = check.records[check.firstBroken ?? 0];
      const behind = check.count - r.index - 1;
      replace(head, status('critical', 'x', `Chain broken at record ${r.index + 1}`),
        h('span', { class: 'muted', text: `${r.reason}.${behind ? ` The ${plural(behind, 'record')} after it cannot be trusted.` : ''}` }),
        h('button', { class: 'btn quiet', type: 'button', onclick: () => showRecord(r.index) }, icon('arrow'), `Show record ${r.index + 1}`), dl);
    }
  }

  /** Bring one record into the list, whatever the filters, and move to it. @param {number} index */
  function showRecord(index) {
    family = '';
    query = '';
    search.value = '';
    shown = Math.max(shown, (check?.count ?? 0) - index);
    paintChips();
    paintRows();
    const row = list.querySelector(`[data-index="${index}"]`);
    if (row instanceof HTMLElement) { row.scrollIntoView({ block: 'center' }); row.focus({ preventScroll: true }); }
  }

  function paintChips() {
    if (!check) return;
    /** @type {Record<string, number>} */
    const counts = {};
    for (const r of check.records) { const c = category(String(r.event?.type || '')); counts[c] = (counts[c] || 0) + 1; }
    replace(chips, h('button', { type: 'button', 'aria-pressed': String(family === ''), onclick: () => choose('') }, 'All ', h('span', { class: 'faint num', text: String(check.count) })),
      ...FAMILIES.filter(([k]) => counts[k]).map(([k, label]) => h('button', { type: 'button', 'aria-pressed': String(family === k), onclick: () => choose(k) },
        label + ' ', h('span', { class: 'faint num', text: String(counts[k]) }))));
  }

  /** @param {Category|''} k */
  function choose(k) { family = k; shown = PAGE; paintChips(); paintRows(); }

  function paintRows() {
    if (!check) return;
    const byIndex = textOf;
    const rows = check.records.filter((r) => {
      const t = String(r.event?.type || '');
      if (family && category(t) !== family) return false;
      return !query || `${t} ${byIndex.get(r.index) || ''} ${r.seq ?? ''}`.toLowerCase().includes(query);
    });
    const visible = rows.slice(-shown);
    replace(list, ...(visible.length ? visible.map((r) => rowNode(r, byIndex.get(r.index) || 'An unreadable line'))
      : [h('li', null, empty('search', 'No record matches', 'Try another word, or show every kind of record.'))]));
    replace(more, ...(rows.length > visible.length ? [h('button', { class: 'btn quiet', type: 'button', onclick: () => { shown += PAGE; paintRows(); } },
      icon('clock'), `Show ${Math.min(PAGE, rows.length - visible.length)} earlier of ${rows.length - visible.length}`)] : []));
  }

  /** @param {import('../verify.js').CheckedRecord} r @param {string} text */
  function rowNode(r, text) {
    const c = category(String(r.event?.type || ''));
    const fam = LABEL[c];
    const state = r.ok && !r.after ? status('good', 'check', 'Verified') : !r.ok ? status('critical', 'x', 'Fails') : status('warning', 'minus', 'After a break');
    const cls = 'row auditrow' + (!r.ok ? ' broken' : r.after ? ' after' : '');
    return h('li', null, h('button', { class: cls, type: 'button', 'aria-haspopup': 'dialog', 'data-index': String(r.index), onclick: () => open(r, text),
      'aria-label': `Record ${r.index + 1}, ${fam.label}: ${text}. ${r.ok && !r.after ? 'Verified' : !r.ok ? 'Fails: ' + r.reason : 'After a broken link'}` },
      h('span', { class: 'mono faint num', text: String(r.index + 1) }),
      h('span', { class: 'mono faint hide-sm', text: r.event ? clock(r.event.ts) : '–' }),
      h('span', { class: `fam f-${c}` }, icon(fam.ic), fam.label),
      h('span', { class: 'truncate', text }),
      h('span', { class: 'mono faint chainlink hide-sm', title: `prev ${r.prev}\nhash ${r.hash}`, text: `${r.prev.slice(0, 8)} → ${r.hash.slice(0, 8)}` }),
      state));
  }

  /** @param {import('../verify.js').CheckedRecord} r @param {string} text */
  function open(r, text) {
    const e = r.event;
    const copy = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn', type: 'button' }, icon('copy'), 'Copy as JSON'));
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(JSON.stringify(e, null, 2)); announce('Copied'); copy.lastChild?.replaceWith('Copied'); }
      catch { announce('Could not copy here.'); }
    });
    openDrawer(text,
      h('dl', { class: 'kvlist' },
        h('dt', { text: 'Record' }), h('dd', { class: 'num', text: `${r.index + 1}${e?.seq != null && e.seq !== r.index + 1 ? ` (number ${e.seq} in run ${e.run})` : e ? ` of run ${e.run}` : ''}` }),
        e && h('dt', { text: 'When' }), e && h('dd', { text: new Date(e.ts * 1000).toLocaleString() }),
        e && h('dt', { text: 'Type' }), e && h('dd', { class: 'mono', text: e.type }),
        h('dt', { text: 'Chain' }), h('dd', null, r.ok && !r.after ? status('good', 'check', 'Verified in your browser') : !r.ok ? status('critical', 'x', r.reason) : status('warning', 'minus', 'After a broken link')),
        h('dt', { text: 'Its hash' }), h('dd', { class: 'mono hash', text: r.hash || '–' }),
        h('dt', { text: 'Previous hash' }), h('dd', { class: 'mono hash', text: r.prev || '–' })),
      h('h3', { text: 'What it says' }), e ? fields(e.data) : h('p', { text: 'This line is not a readable record.' }),
      h('div', { class: 'form-actions drawerfoot' }, copy,
        h('span', { class: 'hint', text: 'Secret values were redacted before this record was written. Its hash covers everything above.' })));
  }

  async function load() {
    ctrl?.abort();
    ctrl = new AbortController();
    try {
      const fresh = await source.load(ctrl.signal);
      if (stopped) return;
      if (fresh !== original) {
        original = fresh;
        if (!changed) text = fresh;
        if (!lines.length) pickIndex.value = String(Math.max(1, Math.round(fresh.split('\n').filter((l) => l.trim()).length / 2)));
        await verify();
        if (!lines.length) replace(root, empty('list', 'No records yet', 'Records appear here as soon as the agent acts.'));
        else if (root.firstElementChild !== head) replace(root, head, toolbar, tamperBox, more, list); // earlier records load above
      }
    } catch (err) {
      if (stopped || ctrl.signal.aborted) return;
      if (!lines.length) replace(root, failed(err, 'the audit records', load));
    }
    if (source.live && !stopped) timer = setTimeout(load, 10000);
  }

  replace(toolbar, chips, search);
  replace(root, skeleton(8, [6, 10, 12, 50, 14]));
  if (!canVerify()) tamperBtn.disabled = true;
  load();
  return { node: root, destroy() { stopped = true; clearTimeout(timer); ctrl?.abort(); } };
}
