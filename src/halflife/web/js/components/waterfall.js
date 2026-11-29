// One run on a time axis: the model's decisions on one lane, the tool calls on another, health checks as ticks.
// Every bar answers to hover and keyboard focus with what it was, and a click (or Enter) jumps to its step.

import { h, svg, tooltip } from '../dom.js';
import { plural } from '../format.js';

const STEPS = [0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 1800, 3600];
/** @type {Record<string, string>} */
const KIND = { model: 'Model decision', tool: 'Tool call', block: 'Refused by policy', fail: 'Failed', escalate: 'Handed to a human',
  cancel: 'Cancelled by Stop', open: 'Still running' };

/**
 * @param {ReturnType<typeof import('../trace.js').timeline>} t
 * @param {{onSelect?: (step: number) => void}} [opts]
 * @returns {{node: HTMLElement, setPlayhead: (ts: number|null) => void, destroy: () => void}}
 */
export function waterfall(t, { onSelect } = {}) {
  const node = h('div', { class: 'waterfall' });
  let width = -1;
  /** @type {number|null} */
  let playhead = null;
  const span = Math.max(1, t.t1 - t.t0);
  const models = t.spans.filter((s) => s.lane === 'model').length;
  const tools = t.spans.filter((s) => s.lane === 'tool').length;
  const refused = t.spans.filter((s) => s.kind === 'block').length;
  const summary = `${plural(models, 'model decision')} and ${plural(tools, 'tool call')} over ${Math.round(span)} s` +
    (refused ? `; ${plural(refused, 'call')} refused by policy` : '');

  function draw() {
    width = node.clientWidth;
    const W = Math.max(300, width || 720), labelW = 58, right = 10, lane = 24, top = 22;
    const H = top + lane * 3 + 22;
    const x = (/** @type {number} */ ts) => labelW + ((ts - t.t0) / span) * (W - labelW - right);
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, height: H, role: 'group', 'aria-label': `Timeline of the run: ${summary}` });

    // grid and axis
    const step = STEPS.find((k) => span / k <= 8) ?? Math.ceil(span / 8 / 3600) * 3600;
    for (let k = 0; k <= span + 1e-9; k += step) {
      const gx = x(t.t0 + k);
      s.append(svg('line', { x1: gx, x2: gx, y1: top - 4, y2: top + lane * 3, class: 'grid' }));
      const label = svg('text', { x: gx, y: H - 6, 'text-anchor': k === 0 ? 'start' : 'middle', class: 'axis' });
      label.textContent = step < 60 ? `${+k.toFixed(1)} s` : step < 3600 ? `${k / 60} min` : `${k / 3600} h`;
      s.append(label);
    }
    ['Model', 'Tools', 'Checks'].forEach((name, i) => {
      const l = svg('text', { x: 0, y: top + lane * i + lane / 2 + 4, class: 'lane' });
      l.textContent = name;
      s.append(l, svg('line', { x1: labelW, x2: W - right, y1: top + lane * (i + 1), y2: top + lane * (i + 1), class: 'lanerule' }));
    });

    // moments: the alert, an incident filed, Stop
    for (const m of t.marks) {
      const mx = x(m.t);
      s.append(svg('line', { x1: mx, x2: mx, y1: 4, y2: top + lane * 3, class: `mark ${m.tone}` }));
      const ml = svg('text', { x: Math.min(mx + 3, W - right - 60), y: 12, class: `marklabel ${m.tone}` });
      ml.textContent = m.label;
      s.append(ml);
    }

    for (const b of t.spans) {
      const y = top + (b.lane === 'model' ? 0 : lane) + 5;
      const bx = x(b.t0);
      const bw = Math.max(3, x(b.t1) - bx);
      const secs = Math.max(0, b.t1 - b.t0);
      const g = svg('g', { class: `bar k-${b.kind}`, tabindex: 0, role: 'button',
        'aria-label': `${KIND[b.kind] || b.kind}: ${b.label}, ${secs.toFixed(1)} s, at ${(b.t0 - t.t0).toFixed(1)} s. Show its step.` });
      g.append(svg('rect', { x: bx, y, width: bw, height: lane - 10, rx: 3 }));
      if (b.kind === 'block' || b.kind === 'escalate' || b.kind === 'fail') {
        const icon = svg('use', { href: b.kind === 'fail' ? '#i-x' : b.kind === 'block' ? '#i-block' : '#i-phone', x: bx + bw + 2, y: y - 1, width: 13, height: 13, class: 'flag' });
        g.append(icon);
      }
      tooltip(g, `${KIND[b.kind] || b.kind} · ${secs < 1 ? `${Math.round(secs * 1000)} ms` : `${secs.toFixed(1)} s`}`, b.label);
      const go = () => onSelect?.(b.step);
      g.addEventListener('click', go);
      g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
      s.append(g);
    }
    for (const k of t.ticks) {
      const kx = x(k.t);
      s.append(svg('line', { x1: kx, x2: kx, y1: top + lane * 2 + 7, y2: top + lane * 3 - 7, class: k.ok ? 'tick' : 'tick bad' }));
    }
    if (playhead !== null) {
      const px = x(Math.min(Math.max(playhead, t.t0), t.t1));
      s.append(svg('line', { x1: px, x2: px, y1: top - 6, y2: top + lane * 3 + 2, class: 'playhead' }));
    }
    node.replaceChildren(s);
  }

  const legend = h('ul', { class: 'legend', 'aria-hidden': 'true' },
    ...[['model', 'Model decision'], ['tool', 'Tool call'], ['block', 'Refused, or sent to a human'], ['fail', 'Failed or stopped'], ['tick', 'Health check']]
      .map(([k, label]) => h('li', null, h('i', { class: `sw k-${k}` }), label)));
  const box = h('div', { class: 'waterfallbox' }, node, legend, h('p', { class: 'sr-only', text: summary }));
  // redraw on a real width change only, and after layout, so the observer never loops on its own drawing
  const observer = new ResizeObserver(() => { if (node.clientWidth !== width) requestAnimationFrame(draw); });
  observer.observe(node);
  draw();
  return { node: box, setPlayhead(ts) { playhead = ts; draw(); }, destroy() { observer.disconnect(); } };
}
