// The command palette (⌘K or Ctrl+K), the g-shortcuts and the help sheet: every place and action from the keyboard.
// Also starts the device alerts, so the shell has one thing to call.

import { $, h, icon, replace } from '../dom.js';
import { api } from '../api.js';
import { initAlerts } from './alerts.js';

/** @typedef {{label: string, hint: string, icon: string, run: () => void}} Item */

/** g then a letter: the place it goes to. */
const GO = /** @type {Record<string, [string, string]>} */ ({
  o: ['#/', 'Overview'], a: ['#/activity', 'Activity'], i: ['#/incidents', 'Incidents'], h: ['#/history', 'History'],
  k: ['#/keys', 'Keys'], s: ['#/safety', 'Safety'], c: ['#/connect', 'Connect'],
});
const MAC = /Mac|iPhone|iPad/.test(navigator.userAgent);
const MAX = 12;

/** @param {EventTarget|null} target */
const typing = (target) => target instanceof HTMLElement && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName));

/**
 * @param {import('../main.js').Context} ctx
 * @param {{rotate?: (credential: string) => void}} [hooks] rotate: order a rotation, offered once it is wired
 */
export function initPalette(ctx, hooks = {}) {
  const dialog = /** @type {HTMLDialogElement} */ ($('#dialog'));
  let pendingG = 0;

  /** Pages come from the menu itself, so a new page is searchable without touching this file. @returns {Item[]} */
  function pages() {
    return [...document.querySelectorAll('#rail a[data-route]')].map((a) => {
      const label = [...a.childNodes].filter((n) => n.nodeType === Node.TEXT_NODE).map((n) => n.textContent).join('').trim();
      const href = a.getAttribute('href') || '#/';
      return { label, hint: 'Page', icon: 'arrow', run: () => { location.hash = href; } };
    });
  }

  /** @returns {Item[]} */
  function actions() {
    /** @type {Item[]} */
    const out = [];
    const leak = /** @type {HTMLButtonElement|null} */ (document.querySelector('#actions .btn.primary'));
    if (ctx.session().can_leak && leak && !leak.disabled) out.push({ label: 'Leak a key', hint: 'Action', icon: 'zap', run: () => leak.click() });
    out.push({ label: 'Switch between light and dark', hint: 'Action', icon: 'moon', run: () => $('#theme').click() });
    out.push({ label: 'Keyboard shortcuts', hint: 'Help', icon: 'book', run: help });
    return out;
  }

  function open() {
    /** @type {Item[]} */
    let items = [...pages(), ...actions()];
    /** @type {Item[]} */
    let shown = [];
    let active = 0;
    const input = /** @type {HTMLInputElement} */ (h('input', {
      type: 'text', class: 'palette-input', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'palette-list',
      'aria-autocomplete': 'list', 'aria-label': 'Search places, incidents and actions', autocomplete: 'off',
      spellcheck: false, placeholder: 'Go to a page, an incident or an action…',
    }));
    const list = h('ul', { id: 'palette-list', class: 'palette-list', role: 'listbox', 'aria-label': 'Results' });

    const mark = () => {
      [...list.children].forEach((li, i) => li.setAttribute('aria-selected', String(i === active)));
      shown.length ? input.setAttribute('aria-activedescendant', `pal-${active}`) : input.removeAttribute('aria-activedescendant');
      list.children[active]?.scrollIntoView({ block: 'nearest' });
    };
    /** @param {number} i */
    const choose = (i) => {
      const it = shown[i];
      if (!it) return;
      dialog.close();
      it.run();
    };
    const draw = () => {
      const words = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      shown = items.filter((it) => words.every((w) => `${it.label} ${it.hint}`.toLowerCase().includes(w))).slice(0, MAX);
      active = Math.min(active, Math.max(0, shown.length - 1));
      replace(list, ...(shown.length
        ? shown.map((it, i) => h('li', {
          id: `pal-${i}`, role: 'option', class: 'palette-item', 'aria-selected': String(i === active),
          onclick: () => choose(i), onmousemove: () => { if (active !== i) { active = i; mark(); } },
        }, icon(it.icon), h('span', { class: 'truncate', text: it.label }), h('span', { class: 'hint', text: it.hint })))
        : [h('li', { class: 'palette-empty', role: 'presentation', text: 'Nothing matches. Try a page name or an incident id.' })]));
      mark();
    };
    input.addEventListener('input', () => { active = 0; draw(); });
    input.addEventListener('keydown', (e) => {
      const n = Math.max(1, shown.length);
      if (e.key === 'ArrowDown') { e.preventDefault(); active = (active + 1) % n; mark(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); active = (active - 1 + n) % n; mark(); }
      else if (e.key === 'Enter') { e.preventDefault(); choose(active); }
    });

    dialog.className = 'palette';
    replace(dialog, h('h2', { id: 'dialog-title', class: 'sr-only', text: 'Search' }), input, list,
      h('p', { class: 'palette-foot hint' }, h('kbd', { text: '↑' }), h('kbd', { text: '↓' }), ' to move · ',
        h('kbd', { text: 'Enter' }), ' to open · ', h('kbd', { text: 'Esc' }), ' to close'));
    dialog.showModal();
    input.focus();
    draw();

    // incidents and rotations arrive a moment later; whatever is typed by then is matched against them too
    const still = () => dialog.open && dialog.className === 'palette';
    api.incidents({ limit: 50 }).then((rows) => {
      if (!still()) return;
      items = [...items, ...rows.map((r) => ({ label: `${r.id} · ${r.title || r.credential || 'incident'}`, hint: 'Incident',
        icon: 'alert', run: () => { location.hash = `#/incidents/${encodeURIComponent(r.id)}`; } }))];
      draw();
    }).catch((err) => console.error('[halflife] palette incidents', err));
    const rotate = hooks.rotate;
    if (rotate) {
      api.credentials().then((creds) => {
        if (!still()) return;
        items = [...items, ...creds.map((c) => ({ label: `Rotate ${c.credential} now`, hint: 'Action', icon: 'refresh',
          run: () => rotate(c.credential) }))];
        draw();
      }).catch((err) => console.error('[halflife] palette credentials', err));
    }
  }

  function help() {
    /** @param {...string} keys */
    const keys = (...keys) => h('span', { class: 'keys' }, ...keys.map((k) => h('kbd', { text: k })));
    /** @type {[HTMLElement, string][]} */
    const rows = [
      [keys(MAC ? '⌘' : 'Ctrl', 'K'), 'Search places, incidents and actions'],
      ...Object.entries(GO).map(([k, [, page]]) => /** @type {[HTMLElement, string]} */ ([keys('g', k), page])),
      [keys('?'), 'This help'],
      [keys('Esc'), 'Close a panel'],
    ];
    dialog.className = 'help';
    replace(dialog, h('h2', { id: 'dialog-title', text: 'Keyboard shortcuts' }),
      h('dl', { class: 'shortcuts' }, ...rows.flatMap(([k, what]) => [h('dt', null, k), h('dd', { text: what })])),
      h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', autofocus: true, onclick: () => dialog.close() }, 'Close')));
    dialog.showModal();
  }

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      const was = dialog.open && dialog.className === 'palette';
      if (dialog.open) dialog.close();
      if (!was) open();
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey || typing(e.target) || dialog.open) return;
    if (e.key === '?') { e.preventDefault(); help(); return; }
    if (e.key === 'g') { pendingG = Date.now(); return; }
    const go = GO[e.key];
    if (go && Date.now() - pendingG < 1500) { e.preventDefault(); location.hash = go[0]; }
    pendingG = 0;
  });

  initAlerts(ctx);
}
