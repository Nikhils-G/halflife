// A side sheet for the details of one row. The page behind keeps its place; Esc, the close button or a click
// outside closes it and focus returns to the row (the platform's <dialog> does the trapping and the return).

import { $, h, icon } from '../dom.js';

/** @param {string} title @param {...(Node|string|null|undefined|false)} children */
export function openDrawer(title, ...children) {
  const dialog = /** @type {HTMLDialogElement} */ ($('#dialog'));
  dialog.className = 'drawer';
  dialog.replaceChildren(
    h('header', null, h('h2', { id: 'dialog-title', text: title }),
      h('button', { class: 'iconbtn', type: 'button', 'aria-label': 'Close', onclick: () => dialog.close() }, icon('x'))),
    ...children.filter((c) => c !== null && c !== undefined && c !== false));
  dialog.showModal();
}
