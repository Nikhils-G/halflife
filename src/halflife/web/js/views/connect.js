// Connect: how leaks reach Halflife and how its alerts reach people. Each integration shows its real state.

import { announce, h, icon, status } from '../dom.js';
import { api, token } from '../api.js';
import { describe } from '../errors.js';
import { resource } from '../resource.js';
import { bind, skeleton } from '../components/state.js';

/** A command to copy. @param {string} text */
function command(text) {
  const copy = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn', type: 'button' }, icon('copy'), 'Copy'));
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(text); announce('Copied'); copy.lastChild?.replaceWith('Copied'); setTimeout(() => copy.lastChild?.replaceWith('Copy'), 1500); }
    catch { announce('Could not copy. Select the text and copy it by hand.'); }
  });
  return h('div', { class: 'codewrap' }, h('pre', { class: 'code', tabIndex: 0, text }), copy);
}

/** @param {string} name @param {Node} state @param {string} about @param {...(Node|false|null|undefined)} more */
const integration = (name, state, about, ...more) => h('li', { class: 'integration' },
  h('div', { class: 'top' }, h('span', { class: 'name', text: name }), state), h('p', { class: 'muted', text: about }), ...more);

/** @param {import('../main.js').Context} ctx */
export function connect(ctx) {
  const state = resource((s) => api.integrations(s), { every: ctx.snapshot ? 0 : 10000 });
  const health = resource((s) => api.health(s), { every: ctx.snapshot ? 0 : 10000 });
  const box = h('div');
  // health is shown here, as a state a person can read; the endpoints themselves are for machines and are given to copy
  const healthNow = h('span', { role: 'status' });
  const unsubHealth = health.subscribe((s) => healthNow.replaceChildren(
    s.status === 'loading' ? status('neutral', 'clock', 'Checking…')
      : s.status === 'error' || !s.data ? status('warning', 'alert', 'Health check not answering')
        : s.data.killed ? status('critical', 'stop', 'Stopped: every action is refused')
          : s.data.ok ? status('good', 'check', 'Healthy, checked every 10 s') : status('critical', 'x', 'Unhealthy')));
  const origin = location.origin;

  function tokenField() {
    const input = /** @type {HTMLInputElement} */ (h('input', { type: 'password', id: 'operator-token', autocomplete: 'off', spellcheck: false, value: token.get() }));
    const saved = h('span', { class: 'hint', role: 'status', text: token.get() ? 'Saved for this tab' : '' });
    return h('form', { class: 'tokenform', onsubmit: (/** @type {Event} */ e) => { e.preventDefault(); token.set(input.value.trim()); saved.textContent = input.value.trim() ? 'Saved for this tab' : 'Cleared'; } },
      h('label', { class: 'lbl', for: 'operator-token', text: 'Operator token (HALFLIFE_API_TOKEN)' }),
      h('div', { class: 'form-actions' }, input, h('button', { class: 'btn', type: 'submit' }, 'Save'), saved),
      h('span', { class: 'hint', text: 'Kept in this browser tab only: never in the address bar, never sent anywhere but Halflife.' }));
  }

  function testButton() {
    const out = h('span', { class: 'hint', role: 'status' });
    const button = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn', type: 'button' }, icon('send'), 'Send a test finding'));
    button.addEventListener('click', async () => {
      button.disabled = true;
      out.textContent = 'Sending…';
      try {
        const r = await api.testFinding('dashboard-test-' + Date.now().toString(36));
        out.replaceChildren(`Accepted as ${r.accepted?.[0] ?? 'a new item'}. It holds no secret, so the agent will check it and change nothing: `, h('a', { href: '#/activity', text: 'watch Activity' }), '.');
      } catch (err) {
        const d = describe(err, 'the test finding');
        out.textContent = `${d.title}. ${d.body}`;
      }
      button.disabled = false;
    });
    return h('div', { class: 'form-actions' }, button, out);
  }

  const unsub = bind(box, state, {
    what: 'the integrations',
    loading: () => skeleton(4, [18, 60]),
    render: (i) => {
      const auth = i.findings_auth;
      const session = ctx.session();
      return h('ul', { class: 'rows' },
        integration('Leaks in: scanners, CI, tickets, chat',
          auth === 'open' ? status('warning', 'alert', 'Open: local use only') : auth === 'locked' ? status('neutral', 'block', 'Closed on the public demo') : status('good', 'check', `Protected by ${auth}`),
          'Anything that finds a secret posts the text here: gitleaks or trufflehog in CI, a ticket hook, a chat bot. Halflife\'s own scanner decides whether it holds a live managed key.',
          command(`curl -X POST ${origin}/v1/findings \\\n  -H "Authorization: Bearer $HALFLIFE_API_TOKEN" \\\n  -H "Content-Type: application/json" \\\n  -d '{"source": "ci-build-77", "kind": "ci", "text": "<the log that leaked>"}'`),
          auth === 'open' && h('p', { class: 'hint', text: 'Set HALFLIFE_API_TOKEN or HALFLIFE_WEBHOOK_SECRET before exposing this beyond your machine.' }),
          !i.public && testButton()),
        integration('Scanner reports: gitleaks, trufflehog',
          status('good', 'check', 'Understood as written'),
          'Post the report exactly as the scanner writes it: a gitleaks JSON report or trufflehog JSON lines. Each finding becomes one item for the agent.',
          command(`gitleaks detect --report-format json --report-path report.json\ncurl -X POST ${origin}/v1/findings \\\n  -H "Authorization: Bearer $HALFLIFE_API_TOKEN" --data-binary @report.json`)),
        integration('Alerts out: Slack or Discord',
          i.chat_alerts ? status('good', 'check', 'Connected') : status('neutral', 'minus', 'Not connected'),
          i.chat_alerts ? 'Breaches, questions for on-call and stops are posted to your channel as they happen.'
            : 'Set HALFLIFE_NOTIFY_WEBHOOK to a Slack incoming-webhook URL, or a Discord webhook URL ending in /slack, and restart. Breaches, questions for on-call and stops are then posted as they happen.'),
        integration('GitHub Actions logs',
          i.github_actions ? status('good', 'check', `Watching ${i.github_actions}`) : status('neutral', 'minus', 'Not connected'),
          i.github_actions ? 'Finished workflow runs are read for leaked keys; a log that leaked one is deleted after the rotation.'
            : 'Set HALFLIFE_GITHUB_REPO and HALFLIFE_GITHUB_TOKEN and restart. Halflife then reads finished workflow runs and deletes a log that leaked a key.'),
        integration('Your monitoring',
          healthNow,
          'Point your own tools at these: an uptime check at the health address, Prometheus at the metrics address, and anything that wants every audit event as it happens at the stream.',
          command(`curl ${origin}/healthz        # liveness, for an uptime check\ncurl ${origin}/metrics        # Prometheus scrape target: incidents, time to revoke, refusals, spend\ncurl -N ${origin}/stream      # every audit event, live (server-sent events)`)),
        integration('API',
          h('a', { class: 'btn', href: '/docs', target: '_blank', rel: 'noopener' }, icon('book'), 'Open the API reference'),
          'Everything on these pages comes from the same HTTP API you can call: incidents, keys, the audit trail, answering on-call, Stop. The reference has every endpoint with examples and a request console.',
          session.needs_token && tokenField()));
    },
  });

  return { node: h('section', { class: 'section', 'aria-label': 'Integrations' }, box), title: 'Connect', destroy() { unsub(); unsubHealth(); state.stop(); health.stop(); } };
}
