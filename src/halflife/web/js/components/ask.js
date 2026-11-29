// A question the agent asked a human, with the form that answers it.
// The typed answer is never lost: it survives refreshes, polling and navigation (sessionStorage), a failed send
// keeps the text and says what to do, and a double submit is impossible.

import { announce, h, icon } from '../dom.js';
import { api, token } from '../api.js';
import { describe } from '../errors.js';
import { when } from '../format.js';

const DRAFT = 'halflife-draft-';
/** @type {Set<string>} */
const open = new Set();
/** forms the person closed by hand: a kept draft reopens its form after a reload, but not against their wish @type {Set<string>} */
const closed = new Set();

export const drafts = {
  /** @param {string} credential */
  get(credential) { try { return sessionStorage.getItem(DRAFT + credential) || ''; } catch { return ''; } },
  /** @param {string} credential @param {string} text */
  set(credential, text) { try { text ? sessionStorage.setItem(DRAFT + credential, text) : sessionStorage.removeItem(DRAFT + credential); } catch { /* private mode */ } },
  any() { try { return Object.keys(sessionStorage).some((k) => k.startsWith(DRAFT)); } catch { return false; } },
};

/**
 * @param {import('../types.js').Question} q
 * @param {import('../types.js').Session} session
 * @param {() => void} onAnswered
 */
export function ask(q, session, onAnswered) {
  const credential = String(q.credential);
  const id = 'answer-' + credential;
  const text = h('div', { class: 'text', text: q.question });
  const head = h('div', { class: 'q' }, icon('phone'),
    h('div', null, h('span', { class: 'mono', style: 'font-weight:600', text: credential }), ' ', when(q.asked_at), text));
  const box = h('div', { class: 'ask' }, head);
  if (drafts.get(credential) && !closed.has(credential)) open.add(credential); // text typed earlier is shown, not hidden behind a button

  if (!session.can_answer) {
    head.append(h('span', { class: 'hint', text: 'The operator answers' }));
    box.classList.add('open');
    return box;
  }

  const area = /** @type {HTMLTextAreaElement} */ (h('textarea', { id, rows: 3, required: true, placeholder: 'Fixed the worker allowlist, go ahead…', 'aria-describedby': id + '-hint' }));
  area.value = drafts.get(credential);
  area.addEventListener('input', () => drafts.set(credential, area.value));
  const error = h('div', { class: 'field-error', role: 'alert', hidden: true });
  const tokenInput = /** @type {HTMLInputElement} */ (h('input', { type: 'password', id: id + '-token', autocomplete: 'off', spellcheck: false }));
  const tokenRow = h('div', { hidden: !session.needs_token || Boolean(token.get()) },
    h('label', { class: 'lbl', for: id + '-token', text: 'Operator token' }), tokenInput);
  const send = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn primary', type: 'submit' }, icon('send'), 'Send answer'));
  const form = /** @type {HTMLFormElement} */ (h('form', { hidden: !open.has(credential), novalidate: true },
    h('label', { class: 'lbl', for: id, text: 'What did you do or decide? The agent resumes from your answer.' }),
    area, error, tokenRow,
    h('div', { class: 'form-actions' }, send,
      h('button', { class: 'btn quiet', type: 'button', onclick: () => toggle(false) }, 'Close'),
      h('span', { class: 'hint', id: id + '-hint', text: 'Ctrl or ⌘ + Enter sends. Your draft is kept.' }))));
  const answer = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn', type: 'button', 'aria-expanded': String(open.has(credential)), 'aria-controls': id + '-form', onclick: () => toggle(form.hidden) }, 'Answer'));
  form.id = id + '-form';
  head.append(answer);
  box.append(form);
  box.classList.toggle('open', open.has(credential));

  /** @param {boolean} show */
  function toggle(show) {
    show ? open.add(credential) : open.delete(credential);
    show ? closed.delete(credential) : closed.add(credential);
    form.hidden = !show;
    box.classList.toggle('open', show);
    answer.setAttribute('aria-expanded', String(show));
    if (show) area.focus();
  }
  /** @param {string} message */
  function fail(message) {
    error.replaceChildren(icon('alert'), message);
    error.hidden = false;
  }

  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) form.requestSubmit(); });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const note = area.value.trim();
    if (!note) { fail('Write what you did or decided, so the agent knows how to continue.'); return area.focus(); }
    if (tokenInput.value.trim()) token.set(tokenInput.value.trim());
    error.hidden = true;
    send.disabled = true; // no double submit; the label stays so the button still says what it does
    send.replaceChildren(h('span', { class: 'spin', 'aria-hidden': 'true' }), 'Send answer');
    try {
      await api.answer(credential, note);
      drafts.set(credential, '');
      open.delete(credential);
      box.replaceChildren(h('div', { class: 'q' }, icon('check'),
        h('div', null, h('span', { class: 'mono', style: 'font-weight:600', text: credential }), h('div', { class: 'text', text: 'Answer sent. The agent is resuming the rotation.' }))));
      announce(`Answer sent for ${credential}. The agent is resuming.`);
      setTimeout(onAnswered, 1500);
    } catch (err) {
      const d = describe(err, 'your answer');
      if (d.action === 'token') { token.set(''); tokenRow.hidden = false; tokenInput.focus(); }
      fail(`${d.title}. ${d.body}`); // the text stays in the box
      send.disabled = false;
      send.replaceChildren(icon('send'), 'Send answer');
      if (d.title === 'Already answered') setTimeout(onAnswered, 1500);
    }
  });
  return box;
}
