// A record's fields as a person reads them: labels in words, values in plain text, lists one per line.
// Shared by every drawer and expandable result, so no screen ever shows a JSON dump.

import { h } from '../dom.js';
import { readable } from '../format.js';

/** @type {Record<string, string>} keys that read badly as words */
const LABELS = { ms: 'Took (ms)', cost_inr: 'Cost (₹)', cost_step_inr: 'Cost (₹)' };

/** proved_dead → Proved dead @param {string} k */
export const words = (k) => LABELS[k] || k.charAt(0).toUpperCase() + k.slice(1).replaceAll('_', ' ');

/** A JSON object written as text (a model's tool arguments arrive like that), or null. @param {string} s */
function asObject(s) {
  if (!/^\s*\{/.test(s)) return null;
  try { const o = JSON.parse(s); return o && typeof o === 'object' ? o : null; } catch { return null; }
}

/** One value as a person reads it. @param {unknown} v @returns {string} */
export const plain = (v) => (v === true ? 'yes' : v === false ? 'no' : v == null || v === '' ? '–'
  : Array.isArray(v) ? (v.length ? v.map(plain).join(', ') : 'none')
    : typeof v === 'object' ? Object.entries(v).map(([k, x]) => `${words(k).toLowerCase()}: ${plain(x)}`).join(' · ')
      : typeof v === 'string' && asObject(v) ? plain(asObject(v)) : readable(String(v)));

/** A record's fields, one per line; a list of records gets one line per item. @param {unknown} data */
export function fields(data) {
  if (data == null || typeof data !== 'object' || Array.isArray(data)) {
    return Array.isArray(data) ? h('ul', { class: 'plainlist' }, ...data.map((x) => h('li', { text: plain(x) }))) : h('p', { text: plain(data) });
  }
  return h('dl', { class: 'kvlist' }, ...Object.entries(data).filter(([k]) => k !== 'reason').flatMap(([k, v]) => [
    h('dt', { text: words(k) }),
    Array.isArray(v) && v.some((x) => x && typeof x === 'object')
      ? h('dd', null, h('ul', { class: 'plainlist' }, ...v.map((x) => h('li', { text: plain(x) }))))
      : h('dd', { text: plain(v) })]));
}
