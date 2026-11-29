// The shell: routes, the connection state, the actions this visitor may take, and what a screen reader hears.

import { $, announce, h, icon, replace } from './dom.js';
import { api, ApiError } from './api.js';
import { describe } from './errors.js';
import { tickTimes } from './format.js';
import { rules } from './phrases.js';
import { resource } from './resource.js';
import { createStore } from './store.js';
import { connect } from './stream.js';
import { drafts } from './components/ask.js';
import { empty } from './components/state.js';
import { initPalette } from './components/palette.js';
import { activity } from './views/activity.js';
import { agent } from './views/agent.js';
import { audit } from './views/audit.js';
import { connect as connectView } from './views/connect.js';
import { incident } from './views/incident.js';
import { history } from './views/history.js';
import { how } from './views/how.js';
import { insights } from './views/insights.js';
import { incidents } from './views/incidents.js';
import { keys } from './views/keys.js';
import { overview, waitingCount } from './views/overview.js';
import { safety } from './views/safety.js';

/**
 * @typedef {{node: HTMLElement, title: string, parent?: {title: string, href: string}, destroy: () => void}} View
 * @typedef {{store: ReturnType<typeof createStore>, session: () => import('./types.js').Session, snapshot: boolean,
 *   questions: ReturnType<typeof resource<import('./types.js').Question[]>>, confirmStop: () => void,
 *   confirmRotate: (credential: string) => void}} Context
 */

const query = new URLSearchParams(location.search);
const snapshot = query.has('snapshot');
const root = document.documentElement;

// theme: the system's by default; an explicit choice is remembered
try {
  const chosen = query.get('theme') || localStorage.getItem('halflife-theme');
  if (chosen === 'light' || chosen === 'dark') root.dataset.theme = chosen;
} catch { /* storage blocked: follow the system */ }
$('#theme').addEventListener('click', () => {
  const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = dark ? 'light' : 'dark';
  try { localStorage.setItem('halflife-theme', root.dataset.theme); } catch { /* not remembered */ }
});

/** Until the server answers, assume the least: nothing that could fail is offered. @type {import('./types.js').Session} */
let session = { public: false, can_stop: false, can_answer: false, can_leak: false, needs_token: false, demo_busy: false, can_rotate: false };
const store = createStore();
const questions = resource((s) => api.questions(s), { every: snapshot ? 0 : 4000 });
/** @type {Context} */
const ctx = { store, session: () => session, snapshot, questions, confirmStop, confirmRotate };

// ---------------------------------------------------------------- routes
/** @type {Record<string, (ctx: Context, param: string) => View>} */
const routes = { overview, activity, incidents, incident, history, keys, safety, connect: connectView, insights, how, agent, audit };
/** @type {View|null} */
let view = null;
let first = true;

/** @param {boolean} [arrive] false when the same page is only redrawn: no scroll, no focus move */
function route(arrive = true) {
  const [name = '', ...rest] = location.hash.replace(/^#\/?/, '').split('/');
  const param = rest.join('/'); // views decode their own parts: #/incidents/INC-001/agent, #/agent/example/<name>
  const key = !name ? 'overview' : name === 'incidents' && param ? 'incident' : name;
  if (arrive && dialog.open) dialog.close(); // a panel belongs to its page (Back must not leave it over another); a redraw in place keeps it
  view?.destroy();
  const make = routes[key];
  view = make ? make(ctx, param) : {
    node: empty('search', 'This page does not exist', 'Pick a place from the menu.', h('a', { class: 'btn', href: '#/' }, 'Go to Overview')),
    title: 'Not found', destroy() {},
  };
  replace($('#main'), view.node);
  replace($('#title'), ...(view.parent ? [h('a', { class: 'crumb', href: view.parent.href, text: view.parent.title }), h('span', { class: 'faint', text: ' / ' })] : []), view.title);
  document.title = `${view.title} · Halflife`;
  for (const a of document.querySelectorAll('#rail a[data-route]')) {
    const on = a.getAttribute('data-route') === (key === 'incident' ? 'incidents' : key === 'audit' ? 'agent' : key);
    on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  }
  if (arrive && !first) { window.scrollTo({ top: 0 }); $('#main').focus({ preventScroll: true }); } // keyboard and screen-reader users land on the new page
  first = false;
}
window.addEventListener('hashchange', () => route());

// ---------------------------------------------------------------- what this visitor may do
const dialog = /** @type {HTMLDialogElement} */ ($('#dialog'));
dialog.addEventListener('click', (e) => { if (e.target === dialog) dialog.close(); }); // a click on the backdrop closes it

function confirmStop() {
  const error = h('p', { class: 'field-error', role: 'alert', hidden: true });
  const go = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn danger solid', type: 'button' }, icon('stop'), 'Stop the agent'));
  go.addEventListener('click', async () => {
    go.disabled = true;
    try {
      await api.stop();
      dialog.close();
    } catch (err) {
      const d = describe(err, 'the stop request');
      error.replaceChildren(icon('alert'), `${d.title}. ${d.body}`);
      error.hidden = false;
      go.disabled = false;
    }
  });
  dialog.className = '';
  replace(dialog,
    h('h2', { id: 'dialog-title', text: 'Stop the agent?' }),
    h('p', { text: 'Every pending call is cancelled, not finished, and nothing else runs until Halflife is restarted. Services stay on a working key. A leaked key that is not yet revoked stays valid.' }),
    error,
    h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', autofocus: true, onclick: () => dialog.close() }, 'Keep running'), go));
  dialog.showModal();
}

/** Rotate now: planned maintenance, so it is worded as one, and a refusal says why in the server's words. */
function confirmRotate(/** @type {string} */ credential) {
  const error = h('p', { class: 'field-error', role: 'alert', hidden: true });
  const go = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn primary', type: 'button' }, icon('refresh'), 'Rotate now'));
  go.addEventListener('click', async () => {
    go.disabled = true;
    try {
      await api.rotate(credential);
      dialog.close();
      location.hash = '#/activity'; // the order is an item like any other: this is where it happens
    } catch (err) {
      const d = err instanceof ApiError && err.detail && (err.kind === 'conflict' || err.kind === 'not_found')
        ? { title: 'Not now', body: err.detail[0].toUpperCase() + err.detail.slice(1) + '.' } : describe(err, 'the rotation');
      error.replaceChildren(icon('alert'), `${d.title}. ${d.body}`);
      error.hidden = false;
      go.disabled = false;
    }
  });
  dialog.className = '';
  replace(dialog,
    h('h2', { id: 'dialog-title', text: `Rotate ${credential} now?` }),
    h('p', { text: 'Nothing leaked: this is planned maintenance. The agent makes a new key, moves every service to it with a health check, then revokes the old key and proves it dead. No incident is filed, and the owner is told.' }),
    error,
    h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', autofocus: true, onclick: () => dialog.close() }, 'Cancel'), go));
  dialog.showModal();
}

async function leak(/** @type {HTMLButtonElement} */ button) {
  button.disabled = true;
  try {
    const r = await api.leak();
    banner('leak', r.busy || '');
    location.hash = '#/activity'; // either way, this is where it is happening
  } catch (err) {
    banner('leak', describe(err, 'the demo leak').body);
  }
  setTimeout(() => { button.disabled = false; }, 6000);
}

function paintActions() {
  const box = $('#actions');
  if (session.can_leak) {
    const b = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn primary', type: 'button', disabled: session.demo_busy || Boolean(session.demo_paused),
      title: session.demo_paused || (session.demo_busy ? 'The agent is handling an incident; one at a time' : 'Post a live key somewhere it should not be; the agent handles it alone') }, icon('zap'), 'Leak a key'));
    b.addEventListener('click', () => leak(b));
    return replace(box, b);
  }
  if (session.can_stop) {
    return replace(box, h('button', { class: 'btn danger', type: 'button', disabled: store.model.killed, onclick: confirmStop }, icon('stop'), store.model.killed ? 'Stopped' : 'Stop'));
  }
  replace(box);
}

/** @type {Record<string, string>} */
const banners = {};
/** A calm line under the top bar; an empty text removes it. @param {string} key @param {string} text */
function banner(key, text) {
  text ? (banners[key] = text) : delete banners[key];
  replace($('#banners'), ...Object.values(banners).map((t) => h('div', { class: 'banner', role: 'status' }, icon('clock'), t)));
}

// ---------------------------------------------------------------- start
resource((s) => api.session(s), { every: snapshot ? 0 : 5000 }).subscribe((s) => {
  if (!s.data) return;
  const { demo_busy: wasBusy, demo_paused: wasPaused, ...had } = session;
  const { demo_busy: busy, demo_paused: pausedNow, ...has } = s.data;
  session = s.data;
  if (busy !== wasBusy || pausedNow !== wasPaused) { paintActions(); banner('paused', pausedNow || ''); }
  if (JSON.stringify(has) === JSON.stringify(had)) return; // what this visitor may do changed: redraw in place
  paintActions();
  banner('demo', session.public ? 'Live sandbox: every credential here is throwaway. Press Leak a key and watch the agent work with nobody at the keyboard.' : '');
  if (view) route(false);
});
api.policy().then((list) => { for (const r of list) rules[r.rule] = r.description; }).catch((err) => console.error('[halflife] policy', err));

questions.subscribe((s) => {
  const n = s.data ? waitingCount(s.data) : 0;
  const badge = $('#badge-asks');
  badge.hidden = n === 0;
  badge.textContent = String(n);
  badge.setAttribute('aria-label', `${n} waiting for you`);
});

let said = '';
store.subscribe(() => {
  const title = store.model.headline.title;
  if (title !== said) { said = title; announce(title); } // state changes reach people who cannot see the screen
  if (store.model.killed) { $('#conn').className = 'conn stop'; $('#conn-text').textContent = 'Stopped'; paintActions(); }
});

connect(store, (state) => {
  if (store.model.killed) return;
  const text = { connecting: 'Connecting…', live: 'Watching', reconnecting: 'Reconnecting…', snapshot: 'Snapshot' }[state];
  $('#conn').className = 'conn ' + (state === 'live' ? '' : state === 'snapshot' ? 'off' : 'wait');
  $('#conn-text').textContent = text;
  banner('conn', state === 'reconnecting' ? 'Live updates paused: Halflife is not answering. Reconnecting; what you see may be out of date.' : '');
}, { snapshot });

window.addEventListener('beforeunload', (e) => { if (drafts.any()) e.preventDefault(); }); // an unsent answer is not lost silently
setInterval(tickTimes, 30000);
initPalette(ctx); // ⌘K, the g-shortcuts, the help sheet and the alerts on this device
route();
