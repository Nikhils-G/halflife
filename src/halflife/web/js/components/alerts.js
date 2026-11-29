// Alerts on this device: a browser notification when a leak is found or Halflife asks on-call a question, and the
// number of waiting questions in the tab title. Opt-in, remembered on this device only.

import { $, announce } from '../dom.js';
import { waitingCount } from '../views/overview.js';

const KEY = 'halflife-alerts';
const FRESH_S = 120; // a leak older than this was history replayed at load, not news

/** @param {import('../main.js').Context} ctx */
export function initAlerts(ctx) {
  const button = $('#alerts');
  const supported = 'Notification' in window;
  let on = false;
  try { on = supported && localStorage.getItem(KEY) === '1' && Notification.permission === 'granted'; } catch { /* storage blocked: off */ }
  let waiting = 0;

  const paint = () => {
    button.setAttribute('aria-pressed', String(on));
    button.title = supported ? `Alerts on this device: ${on ? 'on' : 'off'}` : 'This browser cannot show notifications';
    button.classList.toggle('on', on);
    title();
  };
  const remember = () => { try { on ? localStorage.setItem(KEY, '1') : localStorage.removeItem(KEY); } catch { /* not remembered */ } };
  /** @param {string} title @param {string} body */
  const notify = (title, body) => {
    if (!on || ctx.snapshot) return;
    try { new Notification(title, { body, tag: title }); } catch (err) { console.error('[halflife] notification', err); }
  };

  button.addEventListener('click', async () => {
    if (!supported) return announce('This browser cannot show notifications.');
    if (on) { on = false; remember(); paint(); return announce('Alerts off on this device.'); }
    const permission = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
    if (permission !== 'granted') return announce('Notifications are blocked for this site. Allow them in the browser settings.');
    on = true;
    remember();
    paint();
    announce('Alerts on: a leak or a question for on-call will show a notification on this device.');
  });

  // while alerts are on, the waiting count leads the tab title, whatever page set the rest of it
  const title = () => {
    const base = document.title.replace(/^\(\d+\) /, '');
    const want = on && waiting ? `(${waiting}) ${base}` : base;
    if (document.title !== want) document.title = want;
  };
  const titleNode = document.querySelector('title');
  if (titleNode) new MutationObserver(title).observe(titleNode, { childList: true });

  let seen = -1;
  ctx.questions.subscribe((s) => {
    if (!s.data) return;
    const n = waitingCount(s.data);
    if (seen >= 0 && n > seen) notify('Halflife needs you', n === 1 ? 'A question for on-call is waiting.' : `${n} questions for on-call are waiting.`);
    seen = n;
    waiting = n;
    title();
  });

  let headline = ctx.store.model.headline.title;
  ctx.store.subscribe(() => {
    const { title: now, sub } = ctx.store.model.headline;
    const group = ctx.store.model.groups[ctx.store.model.groups.length - 1];
    if (now !== headline && now.startsWith('Leak found') && group && Date.now() / 1000 - group.startedAt < FRESH_S) notify(now, sub);
    headline = now;
  });

  paint();
}
