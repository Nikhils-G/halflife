// The exposure window: how long a leaked key stayed usable, drawn to scale in seconds.
// One axis, thin marks, a label only at the two ends; every mark answers to hover and to keyboard focus.

import { h, svg, tooltip } from '../dom.js';
import { secs } from '../format.js';

const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 1800, 3600];
/** @type {Record<string, string>} */
const COLOR = { critical: 'var(--critical)', accent: 'var(--accent)', good: 'var(--good)', neutral: 'var(--text-3)', warning: 'var(--warning)' };

/**
 * @param {import('../types.js').Window} win
 * @param {{live?: boolean, until?: number}} [opts] live: the key is still usable and the clock is running;
 *   until: where a window that never closed stops when the clock is not running (a finished run)
 * @returns {{node: HTMLElement, destroy: () => void}}
 */
export function exposureWindow(win, { live = false, until = 0 } = {}) {
  const node = h('div', { class: 'window' });
  let width = -1;

  function draw() {
    width = node.clientWidth;
    const W = Math.max(280, width || 640), H = 76, pad = 8;
    const seen = Math.max(until, ...win.marks.map((m) => m.ts));
    const now = win.end ?? (live ? Date.now() / 1000 : seen);
    const span = Math.max(8, (Math.max(now, seen) - win.t0) * 1.12);
    const x = (/** @type {number} */ t) => pad + ((t - win.t0) / span) * (W - 2 * pad);
    const total = Math.round(now - win.t0);
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, height: H, role: 'img',
      'aria-label': win.end ? `The key stayed usable for ${total} seconds after the alert` : `The key has been usable for ${total} seconds since the alert` });

    const step = STEPS.find((k) => span / k <= 8) ?? Math.ceil(span / 8 / 3600) * 3600;
    for (let k = 0; k <= span; k += step) {
      s.append(svg('line', { x1: x(win.t0 + k), x2: x(win.t0 + k), y1: 36, y2: 46, stroke: 'var(--line)', 'stroke-width': 1 }));
      const t = svg('text', { x: x(win.t0 + k), y: 64, 'text-anchor': k === 0 ? 'start' : 'middle' });
      t.textContent = step < 60 ? k + ' s' : step < 3600 ? k / 60 + ' min' : k / 3600 + ' h';
      s.append(t);
    }
    s.append(svg('line', { x1: pad, x2: W - pad, y1: 41, y2: 41, stroke: 'var(--line-strong)', 'stroke-width': 1 }));
    const end = x(now);
    s.append(svg('rect', { x: x(win.t0), y: 38, width: Math.max(3, end - x(win.t0)), height: 6, rx: 3, fill: 'var(--critical)', opacity: win.end ? 0.45 : 1 }));

    const a = svg('text', { x: x(win.t0), y: 20 });
    a.textContent = 'alert: key is live';
    const b = svg('text', { x: Math.max(end, x(win.t0) + 190), y: 20, 'text-anchor': 'end', class: 'strong' });
    b.textContent = win.end ? `revoked after ${secs(total)}` : `still usable after ${secs(total)}`;
    s.append(a, b);

    for (const m of win.marks) {
      s.append(svg('circle', { cx: x(m.ts), cy: 41, r: m.tone === 'neutral' ? 4 : 5, fill: COLOR[m.tone] ?? COLOR.neutral, stroke: 'var(--bg)', 'stroke-width': 2 }));
      const hit = svg('circle', { cx: x(m.ts), cy: 41, r: 13, fill: 'transparent', tabindex: 0, class: 'hit', role: 'img', 'aria-label': `${Math.round(m.ts - win.t0)} seconds: ${m.label}` });
      tooltip(hit, `+${Math.round(m.ts - win.t0)} s`, m.label);
      s.append(hit);
    }
    node.replaceChildren(s);
  }

  // redraw on a real width change only, and after layout, so the observer never loops on its own drawing
  const observer = new ResizeObserver(() => { if (node.clientWidth !== width) requestAnimationFrame(draw); });
  observer.observe(node);
  const timer = live && !win.end ? setInterval(draw, 500) : undefined;
  return { node, destroy() { observer.disconnect(); clearInterval(timer); } };
}
