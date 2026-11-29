// Small DOM helpers. Text always goes in as text nodes, never as HTML: everything shown comes from audit records.

const SVG = 'http://www.w3.org/2000/svg';

/**
 * Create an element. `class`, `text` and `on*` are handled; everything else is set as a property when the element
 * has one (hidden, disabled, value, href, type, id, tabIndex...) and as an attribute otherwise (aria-*, data-*, for).
 * @param {string} tag
 * @param {Record<string, any>|null} [props]
 * @param {...(Node|string|number|null|undefined|false)} children
 * @returns {HTMLElement}
 */
export function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = String(v);
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (k in node && !k.includes('-')) /** @type {any} */ (node)[k] = v;
    else node.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children) if (c || c === 0) node.append(c instanceof Node ? c : String(c));
  return node;
}

/** @param {string} tag @param {Record<string, string|number>} attrs @returns {SVGElement} */
export function svg(tag, attrs) {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  return node;
}

/** A decorative icon from the sprite in index.html; the text beside it carries the meaning. @param {string} name */
export function icon(name) {
  const s = svg('svg', { class: 'ic', 'aria-hidden': 'true' });
  s.append(svg('use', { href: '#i-' + name }));
  return s;
}

/**
 * Status is never colour alone: an icon in the status colour and a word in ink.
 * @param {import('./types.js').Tone} tone @param {string} iconName @param {string} text
 */
export function status(tone, iconName, text) {
  return h('span', { class: 'status ' + tone }, icon(iconName), text);
}

/** @param {string} selector @returns {HTMLElement} */
export function $(selector) {
  const node = document.querySelector(selector);
  if (!node) throw new Error('missing element ' + selector);
  return /** @type {HTMLElement} */ (node);
}

/** @param {Element} node @param {...(Node|string)} children */
export function replace(node, ...children) {
  node.replaceChildren(...children);
}

/** Tell screen-reader users about a state change they did not cause. @param {string} text */
export function announce(text) {
  $('#announce').textContent = text;
}

/**
 * A tooltip for a chart mark: shown on hover and on keyboard focus, never the only way to a value.
 * @param {Element} node @param {string} strong @param {string} text
 */
export function tooltip(node, strong, text) {
  const tip = $('#tip');
  const show = () => {
    replace(tip, h('b', { text: strong }), text);
    tip.hidden = false;
    const r = node.getBoundingClientRect();
    tip.style.left = Math.min(window.innerWidth - tip.offsetWidth - 8, Math.max(8, r.left + r.width / 2 - tip.offsetWidth / 2)) + 'px';
    tip.style.top = Math.max(8, r.top - tip.offsetHeight - 8) + 'px';
  };
  const hide = () => { tip.hidden = true; };
  node.addEventListener('pointerenter', show);
  node.addEventListener('focus', show);
  node.addEventListener('pointerleave', hide);
  node.addEventListener('blur', hide);
}
