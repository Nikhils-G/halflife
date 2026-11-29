// Every data-driven block renders through here, so all five states exist everywhere:
// loading (a skeleton in the final shape), empty (what this is for and what to do), error (calm, with a retry),
// partial (the last good data, marked as not fresh) and success.

import { h, icon, replace } from '../dom.js';
import { describe } from '../errors.js';
import { clock } from '../format.js';

/** @param {number} rows @param {number[]} [widths] column widths in % */
export function skeleton(rows = 3, widths = [18, 46, 14]) {
  return h('div', { 'aria-hidden': 'true' },
    ...Array.from({ length: rows }, () => h('div', { class: 'skelrow' }, ...widths.map((w) => h('span', { class: 'skel', style: `width:${w}%` })))));
}

/** @param {string} iconName @param {string} title @param {string} body @param {Node} [action] */
export function empty(iconName, title, body, action) {
  return h('div', { class: 'empty' }, icon(iconName), h('b', { text: title }), h('span', { text: body }), action);
}

/** @param {unknown} err @param {string} what @param {() => void} retry */
export function failed(err, what, retry) {
  const d = describe(err, what);
  return h('div', { class: 'failed', role: 'alert' }, icon('alert'), h('b', { text: d.title }), h('span', { text: d.body }),
    d.retry && h('button', { class: 'btn', type: 'button', onclick: retry }, icon('refresh'), 'Try again'));
}

/**
 * @template T
 * @param {HTMLElement} box
 * @param {ReturnType<typeof import('../resource.js').resource<T>>} res
 * @param {{what: string, loading: () => Node, render: (data: T) => Node, isEmpty?: (data: T) => boolean, empty?: () => Node}} opts
 * @returns {() => void} unsubscribe
 */
export function bind(box, res, opts) {
  let shown = '';
  return res.subscribe((s) => {
    if (s.status === 'loading') { shown = ''; return replace(box, opts.loading()); }
    if (s.status === 'error' || s.data === undefined) { shown = ''; return replace(box, failed(s.error, opts.what, res.refresh)); }
    const key = JSON.stringify(s.data) + (s.stale ? '|stale' : '');
    if (key === shown) return; // nothing changed: leave the DOM, focus and scroll position alone
    shown = key;
    const body = opts.isEmpty?.(s.data) && opts.empty ? opts.empty() : opts.render(s.data);
    const note = s.stale && h('div', { class: 'stale', role: 'status' }, icon('clock'),
      `Could not refresh ${opts.what}. Showing what Halflife said at ${clock(s.at / 1000)}; retrying.`);
    replace(box, ...(note ? [note, body] : [body]));
  });
}
