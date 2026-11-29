// Formatting. The API speaks Unix seconds in UTC; people read their own local time.

import { h } from './dom.js';

const time = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const full = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'long' });
const day = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short' });

/** @param {number} ts Unix seconds */
export const clock = (ts) => time.format(ts * 1000);

/** @param {number} ts Unix seconds @param {number} [now] Unix seconds */
export function ago(ts, now = Date.now() / 1000) {
  const s = Math.max(0, now - ts);
  if (s < 45) return 'just now';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  return day.format(ts * 1000);
}

/** A relative time that keeps itself current and shows the exact moment on hover. @param {number|null|undefined} ts */
export function when(ts) {
  if (!ts) return h('span', { class: 'when', text: '' });
  return h('time', { class: 'when', dateTime: new Date(ts * 1000).toISOString(), title: full.format(ts * 1000), 'data-ts': ts, text: ago(ts) });
}

/** Refresh every relative time on the page. */
export function tickTimes() {
  for (const node of document.querySelectorAll('time[data-ts]')) node.textContent = ago(Number(node.getAttribute('data-ts')));
}

/** A duration in seconds, in words a person reads at a glance. @param {number|null|undefined} n */
export const secs = (n) => (n == null ? '–' : n < 120 ? n + ' s' : n < 7200 ? Math.floor(n / 60) + ' min ' + (n % 60) + ' s' : Math.floor(n / 3600) + ' h ' + Math.floor((n % 3600) / 60) + ' min');

/** @param {number} inr */
export const money = (inr) => '₹' + inr.toFixed(2);

/** Text from the engine or the model, without what only a programmer reads: an exception's class name in front
 * ("ValueError: …") and markdown backticks. @param {string} text */
export const readable = (text) => text.replace(/^[A-Z]\w*(?:Error|Exception): /, '').replace(/`([^`]*)`/g, '$1');

/** "a, b and c" @param {string[]} items */
export function list(items) {
  return items.length > 1 ? items.slice(0, -1).join(', ') + ' and ' + items[items.length - 1] : items[0] || '';
}

/** @param {number} n @param {string} one @param {string} [many] */
export const plural = (n, one, many = one + 's') => n + ' ' + (n === 1 ? one : many);
