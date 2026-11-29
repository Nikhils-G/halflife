// The rotation map: who holds which key, drawn. One small diagram per credential: our services on the left, the
// credential's keys in the middle, clients from outside addresses on the right. When a service moves to a new key
// its edge is drawn again; a revoked key is struck through; an intruder's edge breaks once the revoke cut it off.
// The table beside it (Map | Table on Overview) is the precise view, and the one for screen readers.

import { h, status, svg, tooltip } from '../dom.js';
import { list } from '../format.js';

/** @typedef {import('../types.js').Service} Service */
/** @typedef {import('../types.js').Credential} Credential */
/** @typedef {import('../types.js').Stranger} Stranger */
/** @typedef {'current'|'old'|'revoked'} KeyState */

const ROW = 46, HEAD = 26, CHIP_W = 58, CHIP_H = 24;
/** @type {Record<KeyState, string>} */
const WORD = { current: 'current', old: 'old, still valid', revoked: 'revoked' };
/** @type {Record<KeyState, string>} */
const ICON = { current: 'check', old: 'clock', revoked: 'x' };

/** @param {string} key "orders-db@v2" */
const versionOf = (key) => Number(String(key).split('@v')[1]) || 0;

/**
 * The keys to draw for one credential: every key that still works, plus the newest revoked one (older revoked keys
 * are counted, not drawn), newest first.
 * @param {string} name @param {Credential|undefined} cred @param {Service[]} services
 * @returns {{shown: {v: number, state: KeyState}[], olderRevoked: number}}
 */
export function keysOf(name, cred, services) {
  /** @type {{v: number, state: KeyState}[]} */
  let all;
  if (cred) {
    all = cred.versions.map((k) => ({ v: versionOf(k.key), state: /** @type {KeyState} */ (k.revoked ? 'revoked' : k.key === cred.current_key ? 'current' : 'old') }));
  } else { // not in the credential list: what the services report is all we know
    const seen = new Map();
    for (const s of services) for (const k of s.keys) if (k.credential === name) seen.set(k.version, k.state);
    all = [...seen].map(([v, state]) => ({ v, state }));
  }
  all.sort((a, b) => b.v - a.v);
  const revoked = all.filter((k) => k.state === 'revoked');
  return { shown: all.filter((k) => k.state !== 'revoked' || k === revoked[0]), olderRevoked: Math.max(0, revoked.length - 1) };
}

/**
 * One sentence per credential for screen readers and the SVG's accessible name.
 * @param {string} name @param {{v: number, state: KeyState}[]} keys @param {{service: string, v: number}[]} users
 * @param {Stranger[]} outsiders
 */
export function summary(name, keys, users, outsiders) {
  const parts = keys.map((k) => {
    const on = users.filter((u) => u.v === k.v).map((u) => u.service);
    return on.length ? `${list(on)} on v${k.v} (${WORD[k.state]})` : `v${k.v} ${k.state === 'revoked' ? 'revoked' : `${WORD[k.state]}, unused`}`;
  });
  const out = outsiders.map((o) => `${o.client} on ${String(o.key).split('@')[1] || o.key}${o.cut ? ', cut off by the revoke' : ', still connected'}`);
  return `${name}: ${parts.join('; ')}. ${out.length ? `Outside clients: ${out.join('; ')}.` : 'No outside clients.'}`;
}

/** A sprite icon placed inside an SVG drawing. @param {string} name @param {number} x @param {number} y @param {string} cls */
function glyph(name, x, y, cls) {
  const u = svg('use', { href: `#i-${name}`, x, y, width: 12, height: 12, class: `glyph ${cls}` });
  return u;
}

/** @param {number} x @param {number} y @param {string} text @param {string} cls @param {string} [anchor] */
function label(x, y, text, cls, anchor = 'start') {
  const t = svg('text', { x, y, 'text-anchor': anchor, class: cls });
  t.textContent = text;
  return t;
}

/** A gentle S-curve from (x1, y1) to (x2, y2). */
const curve = (/** @type {number} */ x1, /** @type {number} */ y1, /** @type {number} */ x2, /** @type {number} */ y2) => {
  const dx = (x2 - x1) / 2;
  return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
};

/**
 * @returns {{node: HTMLElement, update: (services: Service[], credentials: Credential[], strangers: Stranger[]) => void, destroy: () => void}}
 */
export function rotationMap() {
  const node = h('div', { class: 'rmap' });
  /** what each client was on last time it was drawn, so a move can be animated: `${cred}|${who}` -> version */
  let was = new Map();
  /** key states drawn last time: `${cred}@${v}` -> state; intruders cut last time: `${cred}|${client}` */
  let wasState = new Map(), wasCut = new Set();
  let width = -1, sig = '';
  /** @type {[Service[], Credential[], Stranger[]]|null} */
  let last = null;

  function draw() {
    if (!last) return;
    const [services, credentials, strangers] = last;
    width = node.clientWidth;
    const names = [...new Set([...credentials.map((c) => c.credential), ...services.flatMap((s) => s.keys.map((k) => k.credential)),
      ...strangers.map((o) => o.credential)])];
    // each diagram is drawn at the width of its grid column (the CSS: auto-fit, columns of at least 400px), so its
    // text renders at the size of the rest of the page instead of being scaled down
    const gap = parseFloat(getComputedStyle(node).columnGap) || 32;
    const cols = Math.max(1, Math.min(names.length, Math.floor((width + gap) / (400 + gap))));
    const W = Math.max(300, width ? (width - gap * (cols - 1)) / cols : 640);
    const now = new Map(), nowState = new Map(), nowCut = new Set();
    const blocks = names.map((name) => {
      const cred = credentials.find((c) => c.credential === name);
      const { shown, olderRevoked } = keysOf(name, cred, services);
      const users = services.flatMap((s) => s.keys.filter((k) => k.credential === name)
        .map((k) => ({ service: s.service, ok: s.ok, v: k.version, state: k.state, onRecord: k.in_inventory })));
      const outsiders = strangers.filter((o) => o.credential === name);
      const rows = Math.max(users.length, shown.length, outsiders.length, 1);
      const H = HEAD + rows * ROW + (olderRevoked ? 18 : 6);
      const yAt = (/** @type {number} */ i, /** @type {number} */ n) => HEAD + ((rows - n) * ROW) / 2 + i * ROW + ROW / 2;
      const xs = Math.min(W * 0.32, 150), xm = W / 2, xr = W - Math.min(W * 0.32, 150);
      const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', tabindex: 0, class: 'rmap-svg',
        'aria-label': summary(name, shown, users, outsiders) });
      s.append(label(4, 13, 'Our services', 'colhead'), label(xm, 13, 'Keys', 'colhead', 'middle'), label(W - 4, 13, 'Outside', 'colhead', 'end'));
      const keyY = new Map(shown.map((k, i) => [k.v, yAt(i, shown.length)]));

      // edges first, so nodes sit on top of them
      users.forEach((u, i) => {
        const y1 = yAt(i, users.length), y2 = keyY.get(u.v);
        now.set(`${name}|${u.service}`, u.v);
        if (y2 == null) return;
        const before = was.get(`${name}|${u.service}`);
        const moved = before != null && before !== u.v;
        if (moved && keyY.has(before)) {
          s.append(svg('path', { d: curve(xs, y1, xm - CHIP_W / 2, /** @type {number} */ (keyY.get(before))), class: 'edge leave' }));
        }
        s.append(svg('path', { d: curve(xs, y1, xm - CHIP_W / 2, y2), class: `edge ${u.state}${moved ? ' enter' : ''}`, pathLength: 1 }));
      });
      outsiders.forEach((o, i) => {
        const y1 = keyY.get(versionOf(o.key)) ?? yAt(0, 1), y2 = yAt(i, outsiders.length);
        const x1 = xm + CHIP_W / 2, x2 = xr;
        const id = `${name}|${o.client}`;
        if (o.cut) {
          nowCut.add(id);
          const mx = (x1 + x2) / 2, my = (y1 + y2) / 2, gap = 9;
          const fresh = !wasCut.has(id) && was.size > 0 ? ' enter' : '';
          s.append(svg('path', { d: curve(x1, y1, mx - gap, my), class: `edge cut${fresh}` }),
            svg('path', { d: curve(mx + gap, my, x2, y2), class: `edge cut${fresh}` }));
          const x = svg('g', { class: `cutmark${fresh}` });
          x.append(svg('line', { x1: mx - 5, y1: my - 5, x2: mx + 5, y2: my + 5 }), svg('line', { x1: mx - 5, y1: my + 5, x2: mx + 5, y2: my - 5 }));
          s.append(x);
        } else {
          s.append(svg('path', { d: curve(x1, y1, x2, y2), class: 'edge intruder', pathLength: 1 }));
        }
      });

      // our services
      users.forEach((u, i) => {
        const y = yAt(i, users.length);
        const g = svg('g', { class: 'mnode' });
        g.append(svg('circle', { cx: 8, cy: y - (u.onRecord ? 0 : 6), r: 4, class: u.ok ? 'svc ok' : 'svc down' }));
        g.append(label(18, y + 4 - (u.onRecord ? 0 : 6), u.service, 'name'));
        if (!u.onRecord) g.append(label(18, y + 11, 'not in the inventory', 'note'));
        tooltip(g, u.service, `${u.ok ? 'healthy' : 'unhealthy'} · on v${u.v}, the ${WORD[/** @type {KeyState} */ (u.state)]} key${u.onRecord ? '' : ' · not in the inventory'}`);
        s.append(g);
      });

      // the keys
      shown.forEach((k) => {
        const y = /** @type {number} */ (keyY.get(k.v)), x = xm - CHIP_W / 2;
        const id = `${name}@${k.v}`;
        nowState.set(id, k.state);
        const fresh = wasState.has(id) && wasState.get(id) !== k.state ? ' changed' : '';
        const g = svg('g', { class: `chip ${k.state}${fresh}` });
        g.append(svg('rect', { x, y: y - CHIP_H / 2, width: CHIP_W, height: CHIP_H, rx: 6 }));
        g.append(glyph(ICON[k.state], x + 8, y - 6, k.state));
        g.append(label(x + 25, y + 4, `v${k.v}`, 'kname'));
        if (k.state === 'revoked') g.append(svg('line', { x1: x + 22, x2: x + CHIP_W - 8, y1: y, y2: y, class: 'strike', pathLength: 1 }));
        g.append(label(xm, y + CHIP_H / 2 + 11, WORD[k.state], 'note', 'middle'));
        const on = users.filter((u) => u.v === k.v).map((u) => u.service);
        tooltip(g, `v${k.v} · ${WORD[k.state]}`, on.length ? `used by ${list(on)}` : k.state === 'revoked' ? 'logins with it are refused' : 'nobody is on it yet');
        s.append(g);
      });
      if (olderRevoked) s.append(label(xm, H - 4, `+${olderRevoked} older revoked`, 'note', 'middle'));

      // outside clients
      if (!outsiders.length) s.append(label(W - 4, yAt(0, 1) + 4, 'none seen', 'note', 'end'));
      outsiders.forEach((o, i) => {
        const y = yAt(i, outsiders.length);
        const g = svg('g', { class: `mnode outsider${o.cut ? ' gone' : ''}` });
        g.append(glyph('userx', W - 16, y - 12, 'critical'));
        g.append(label(W - 22, y - 2, o.client, 'name', 'end'));
        g.append(label(W - 4, y + 12, o.cut ? 'cut off' : o.claims_to_be ? `calls itself "${o.claims_to_be}"` : 'outside address', 'note', 'end'));
        tooltip(g, o.client, `${o.claims_to_be ? `calls itself "${o.claims_to_be}" · ` : ''}on ${String(o.key).split('@')[1] || o.key} · ${o.cut ? 'cut off by the revoke' : 'still connected'}`);
        s.append(g);
      });

      const state = cred?.waiting_for_human ? status('warning', 'phone', 'Waiting for a human')
        : cred?.rotating ? status('accent', 'refresh', 'Rotating') : status('good', 'check', 'Steady');
      return h('div', { class: 'rmap-cred' }, h('div', { class: 'rmap-head' }, h('span', { class: 'mono', text: name }), state), s);
    });
    was = now; wasState = nowState; wasCut = nowCut;
    node.replaceChildren(...blocks);
  }

  // redraw on a real width change only, and after layout, so the observer never loops on its own drawing
  const observer = new ResizeObserver(() => { if (node.clientWidth !== width && last) requestAnimationFrame(draw); });
  observer.observe(node);

  return {
    node,
    update(services, credentials, strangers) {
      const next = JSON.stringify([services, credentials, strangers]);
      if (next === sig && node.clientWidth === width) return; // nothing changed: keep the drawing (and its animations)
      sig = next;
      last = [services, credentials, strangers];
      draw();
    },
    destroy() { observer.disconnect(); },
  };
}
