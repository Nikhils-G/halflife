// Charts drawn by hand in SVG, for the Insights page: thin marks, a hairline grid, text in the text inks, and a
// tooltip on every mark (hover and keyboard focus). Every chart has a table twin on the page, so no value hides in a
// tooltip. Colours come from tokens.css by class: one data colour (the accent) for a single series, status colours
// only where the data means status (severity).

import { h, svg, tooltip } from '../dom.js';

const PAD = { top: 18, right: 14, bottom: 30, left: 40 };

/**
 * A chart that redraws itself whenever its width changes.
 * @param {(width: number) => SVGElement} draw
 * @returns {{node: HTMLElement, destroy: () => void}}
 */
function responsive(draw) {
  const node = h('div', { class: 'chart' });
  let width = -1;
  const paint = () => {
    width = node.clientWidth;
    node.replaceChildren(draw(Math.max(260, width || 560)));
  };
  // redraw on a real width change only, and after layout, so the observer never loops on its own drawing
  const observer = new ResizeObserver(() => { if (node.clientWidth !== width) requestAnimationFrame(paint); });
  observer.observe(node);
  paint();
  return { node, destroy: () => observer.disconnect() };
}

/** Clean axis ticks from 0 up to at least `max` (1, 2, 2.5 or 5 times a power of ten). @param {number} max */
export function niceTicks(max, target = 4) {
  if (!(max > 0)) return [0, 1];
  const raw = max / target;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? 10 * mag;
  const n = Math.ceil(max / step - 1e-9);
  return Array.from({ length: n + 1 }, (_, i) => Math.round(i * step * 1e6) / 1e6);
}

/** @param {number} x @param {number} y @param {string} text @param {string} [cls] @param {string} [anchor] */
function label(x, y, text, cls = '', anchor = 'start') {
  const t = svg('text', { x, y, 'text-anchor': anchor, class: cls });
  t.textContent = text;
  return t;
}

/** A column up from the baseline: square at the baseline, 4px rounded data end. */
function colPath(/** @type {number} */ x, /** @type {number} */ y, /** @type {number} */ w, /** @type {number} */ hgt, r = 4) {
  const rr = Math.max(0, Math.min(r, w / 2, hgt));
  return `M${x},${y + hgt}V${y + rr}Q${x},${y} ${x + rr},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + hgt}Z`;
}

/** A bar right from the baseline: square at the baseline, 4px rounded data end. */
function barPath(/** @type {number} */ x, /** @type {number} */ y, /** @type {number} */ w, /** @type {number} */ hgt, r = 4) {
  const rr = Math.max(0, Math.min(r, hgt / 2, w));
  return `M${x},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + hgt - rr}Q${x + w},${y + hgt} ${x + w - rr},${y + hgt}H${x}Z`;
}

/**
 * A hit area bigger than its mark, focusable, with the tooltip. The group lifts its mark on hover and focus.
 * @param {SVGElement} group @param {SVGElement} area @param {string} strong @param {string} text
 */
function hit(group, area, strong, text) {
  area.setAttribute('class', 'hit');
  area.setAttribute('tabindex', '0');
  area.setAttribute('aria-label', `${strong}: ${text}`);
  tooltip(area, strong, text);
  group.append(area);
  return group;
}

/** Horizontal gridlines and their tick labels. @param {SVGElement} s */
function yGrid(s, /** @type {number[]} */ ticks, /** @type {(v: number) => number} */ y, /** @type {number} */ x0, /** @type {number} */ x1,
  fmt = (/** @type {number} */ v) => String(v)) {
  for (const t of ticks) {
    s.append(svg('line', { x1: x0, x2: x1, y1: y(t), y2: y(t), class: t === 0 ? 'axis' : 'grid' }));
    s.append(label(x0 - 6, y(t) + 4, fmt(t), '', 'end'));
  }
}

/**
 * Time to revoke per incident, over time: one dot each, the median and the target as labelled hairlines.
 * @param {{t: number, v: number, title: string, detail: string}[]} points
 * @param {{median: number|null, target: number, timeLabel: (t: number, span: number) => string}} opts
 */
export function dotPlot(points, { median, target, timeLabel }) {
  return responsive((W) => {
    const H = 230, p = PAD;
    const ts = points.map((d) => d.t);
    let lo = Math.min(...ts), hi = Math.max(...ts);
    if (hi - lo < 600) { lo -= 1800; hi += 1800; } // one moment: give it room
    const x = (/** @type {number} */ t) => p.left + 10 + ((t - lo) / (hi - lo)) * (W - p.left - p.right - 20);
    const ticks = niceTicks(Math.max(target * 1.2, ...points.map((d) => d.v)), 4);
    const top = ticks[ticks.length - 1];
    const y = (/** @type {number} */ v) => H - p.bottom - (v / top) * (H - p.top - p.bottom);
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', class: 'plot',
      'aria-label': `Time to revoke for ${points.length} incident${points.length === 1 ? '' : 's'}` +
        (median != null ? `; median ${median} s` : '') + `; target ${target} s` });
    yGrid(s, ticks, y, p.left, W - p.right, (v) => v + ' s');
    // time ticks: four even ones within a day and a half, otherwise each local midnight (every few days when long)
    const span = hi - lo;
    /** @type {number[]} */
    const at = [];
    if (span < 36 * 3600) at.push(...[0, 1, 2, 3].map((i) => lo + (span * i) / 3));
    else {
      const d = new Date(lo * 1000);
      d.setHours(24, 0, 0, 0); // the first local midnight after the start
      for (const step = Math.max(1, Math.ceil(span / 86400 / 6)); d.getTime() / 1000 <= hi; d.setDate(d.getDate() + step)) at.push(d.getTime() / 1000);
    }
    for (const t of at) {
      s.append(svg('line', { x1: x(t), x2: x(t), y1: H - p.bottom, y2: H - p.bottom + 4, class: 'axis' }));
      s.append(label(x(t), H - 10, timeLabel(t, span), '', 'middle'));
    }
    /** A reference line's label goes to the first spot (above or below the line, right or left end) with no dot under it. */
    const place = (/** @type {number} */ v, /** @type {string} */ text, /** @type {string} */ cls, /** @type {'end'|'start'} */ prefer) => {
      const w = text.length * 6.4;
      const right = [[W - p.right, y(v) - 5, 'end'], [W - p.right, y(v) + 13, 'end']], left = [[p.left + 4, y(v) - 5, 'start'], [p.left + 4, y(v) + 13, 'start']];
      const spots = /** @type {[number, number, string][]} */ (prefer === 'end' ? [...right, ...left] : [...left, ...right]);
      /** @param {[number, number, string]} spot */
      const free = (spot) => !points.some((d) => {
        const x0 = spot[2] === 'end' ? spot[0] - w : spot[0];
        return x(d.t) > x0 - 8 && x(d.t) < x0 + w + 8 && Math.abs(y(d.v) - (spot[1] - 4)) < 12;
      });
      const [lx, ly, a] = spots.find(free) ?? spots[0];
      s.append(label(lx, ly, text, cls, a));
    };
    s.append(svg('line', { x1: p.left, x2: W - p.right, y1: y(target), y2: y(target), class: 'ref' }));
    place(target, `${target} s target`, '', 'start');
    if (median != null) {
      s.append(svg('line', { x1: p.left, x2: W - p.right, y1: y(median), y2: y(median), class: 'median' }));
      place(median, `median ${median} s`, 'strong', 'end');
    }
    for (const d of points) {
      const g = svg('g', { class: 'm' });
      g.append(svg('circle', { cx: x(d.t), cy: y(d.v), r: 4, class: 'dot' }));
      s.append(hit(g, svg('circle', { cx: x(d.t), cy: y(d.v), r: 12 }), d.title, d.detail));
    }
    return s;
  });
}

/**
 * Stacked columns, one per band (a day), bottom to top in the order of `series`.
 * @param {{label: string, title: string, values: Record<string, number>}[]} bands
 * @param {{key: string, label: string, cls: string}[]} series
 */
export function stackedColumns(bands, series) {
  return responsive((W) => {
    const H = 230, p = PAD;
    const totals = bands.map((b) => series.reduce((n, s) => n + (b.values[s.key] || 0), 0));
    const ticks = niceTicks(Math.max(1, ...totals), 4).filter((t) => Number.isInteger(t));
    const top = ticks[ticks.length - 1];
    const y = (/** @type {number} */ v) => H - p.bottom - (v / top) * (H - p.top - p.bottom);
    const band = (W - p.left - p.right) / bands.length;
    const cw = Math.min(24, band * 0.6);
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', class: 'plot',
      'aria-label': `Incidents per day over ${bands.length} day${bands.length === 1 ? '' : 's'}, by severity` });
    yGrid(s, ticks, y, p.left, W - p.right);
    const every = Math.ceil(bands.length / Math.max(1, Math.floor((W - p.left) / 64))); // day labels that fit
    bands.forEach((b, i) => {
      const cx = p.left + band * i + band / 2;
      if (i % every === 0 || i === bands.length - 1) s.append(label(cx, H - 10, b.label, '', 'middle'));
      let acc = 0;
      const drawn = series.filter((sr) => b.values[sr.key] > 0);
      drawn.forEach((sr, j) => {
        const v = b.values[sr.key];
        const y0 = y(acc), y1 = y(acc + v);
        acc += v;
        const last = j === drawn.length - 1;
        const hgt = Math.max(1, y0 - y1 - (last ? 0 : 2)); // a 2px surface gap between segments
        const g = svg('g', { class: 'm' });
        g.append(svg('path', { d: last ? colPath(cx - cw / 2, y1, cw, hgt) : `M${cx - cw / 2},${y1 + 2}h${cw}v${hgt}h${-cw}Z`, class: sr.cls }));
        s.append(hit(g, svg('rect', { x: cx - band / 2, y: y1, width: band, height: Math.max(8, y0 - y1) }),
          `${v} ${sr.label.toLowerCase()}`, b.title));
      });
      if (totals[i]) s.append(label(cx, y(totals[i]) - 6, String(totals[i]), 'strong', 'middle'));
    });
    return s;
  });
}

/**
 * Ranked horizontal bars, largest first, one colour: the value sits at the tip.
 * @param {{label: string, value: number, detail: string}[]} items
 * @param {(v: number) => string} [fmt]
 */
export function rankedBars(items, fmt = (/** @type {number} */ v) => String(v)) {
  return responsive((W) => {
    const rowH = 30, thick = 16, pad = 6;
    const gutter = Math.min(150, Math.round(W * 0.38));
    const H = items.length * rowH + pad * 2;
    const max = Math.max(1, ...items.map((d) => d.value));
    const room = W - gutter - 56; // keep space for the value at the tip
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', class: 'plot',
      'aria-label': items.map((d) => `${d.label}: ${fmt(d.value)}`).join('; ') });
    s.append(svg('line', { x1: gutter, x2: gutter, y1: pad, y2: H - pad, class: 'axis' }));
    items.forEach((d, i) => {
      const yc = pad + i * rowH + rowH / 2;
      s.append(label(gutter - 10, yc + 4, d.label, 'name', 'end'));
      const w = Math.max(2, (d.value / max) * room);
      const g = svg('g', { class: 'm' });
      g.append(svg('path', { d: barPath(gutter, yc - thick / 2, w, thick), class: 'bar' }));
      s.append(hit(g, svg('rect', { x: 0, y: yc - rowH / 2, width: W, height: rowH }), `${fmt(d.value)} · ${d.label}`, d.detail));
      s.append(label(gutter + w + 6, yc + 4, fmt(d.value), 'strong'));
    });
    return s;
  });
}

/**
 * Columns, one per band, one colour; values on the caps when they fit, otherwise the largest and the last.
 * @param {{label: string, value: number, title: string}[]} items
 * @param {(v: number) => string} fmt
 */
export function columns(items, fmt) {
  return responsive((W) => {
    const H = 230, p = { ...PAD, left: 52 };
    const ticks = niceTicks(Math.max(0.01, ...items.map((d) => d.value)), 4);
    const top = ticks[ticks.length - 1];
    const y = (/** @type {number} */ v) => H - p.bottom - (v / top) * (H - p.top - p.bottom);
    const band = (W - p.left - p.right) / items.length;
    const cw = Math.min(24, band * 0.6);
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', class: 'plot',
      'aria-label': items.map((d) => `${d.label}: ${fmt(d.value)}`).join('; ') });
    yGrid(s, ticks, y, p.left, W - p.right, fmt);
    const fits = band >= 52;
    const biggest = items.reduce((b, d, i) => (d.value > items[b].value ? i : b), 0);
    const every = Math.ceil(items.length / Math.max(1, Math.floor((W - p.left) / 64)));
    items.forEach((d, i) => {
      const cx = p.left + band * i + band / 2;
      if (i % every === 0 || i === items.length - 1) s.append(label(cx, H - 10, d.label, '', 'middle'));
      const g = svg('g', { class: 'm' });
      if (d.value > 0) g.append(svg('path', { d: colPath(cx - cw / 2, y(d.value), cw, y(0) - y(d.value)), class: 'bar' }));
      s.append(hit(g, svg('rect', { x: cx - band / 2, y: p.top, width: band, height: H - p.top - p.bottom }), fmt(d.value), d.title));
      if (d.value > 0 && (fits || i === biggest || i === items.length - 1)) s.append(label(cx, y(d.value) - 6, fmt(d.value), 'strong', 'middle'));
    });
    return s;
  });
}
