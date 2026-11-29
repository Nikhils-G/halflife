// Connect: how leaks reach Halflife and how its alerts reach people. Each integration shows its real state.

import { announce, h, icon, status } from '../dom.js';
import { api, request, token } from '../api.js';
import { describe } from '../errors.js';
import { clock, plural } from '../format.js';
import { resource } from '../resource.js';
import { bind, skeleton } from '../components/state.js';

/**
 * @typedef {{id: string, title: string, ok: boolean|null, detail: string, fix: string}} Check
 * @typedef {{checked_at: number, checks: Check[]}} Doctor
 * @typedef {{credential: string, service: string, snippet: string}} Drift
 */

/** How a receiver checks that an event came from Halflife (docs/API.md, Event webhook). */
const VERIFY = `import hashlib, hmac

def from_halflife(body: bytes, signature: str, secret: str) -> bool:
    # body: the raw request body; signature: the X-Halflife-Signature header
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)`;

/** ok → how the row says it: works, will not work until fixed, or a note. */
const VERDICT = /** @type {Record<string, [import('../types.js').Tone, string, string]>} */ ({
  true: ['good', 'check', 'Pass'], false: ['critical', 'x', 'Fail'], null: ['neutral', 'minus', 'Note'],
});

/** @param {Check} c */
function checkRow(c) {
  const [tone, mark, word] = VERDICT[String(c.ok)];
  return h('li', { class: 'row check' }, status(tone, mark, word), h('span', { class: 'name', text: c.title }),
    h('span', null, h('span', { class: 'muted', text: c.detail }),
      c.fix && c.ok !== true && h('span', { class: 'fix' }, h('b', { text: c.ok === false ? 'Fix: ' : 'Tip: ' }), c.fix)));
}

/** Read-only checks of the config against the real systems, and the services the inventory forgot. */
function systemCheck() {
  const doctor = resource((s) => /** @type {Promise<Doctor>} */ (request('/v1/doctor', { signal: s, timeout: 20000 })));
  const drift = resource((s) => /** @type {Promise<Drift[]>} */ (request('/v1/drift', { signal: s, timeout: 20000 })));
  const summary = h('span', { class: 'aside', role: 'status' });
  const again = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn', type: 'button' }, icon('refresh'), 'Run again'));
  again.addEventListener('click', async () => {
    again.disabled = true;
    await Promise.all([doctor.refresh(), drift.refresh()]);
    again.disabled = false;
    announce('System check finished');
  });
  const box = h('div');
  const driftBox = h('div');
  const unsub = [
    bind(box, doctor, {
      what: 'the system check',
      loading: () => skeleton(6, [8, 22, 50]),
      render: (d) => {
        const n = (/** @type {boolean|null} */ ok) => d.checks.filter((c) => c.ok === ok).length;
        summary.textContent = `${n(true)} passed · ${plural(n(false), 'failed', 'failed')} · ${plural(n(null), 'note')} · checked ${clock(d.checked_at)}`;
        return h('ul', { class: 'rows' }, ...d.checks.map(checkRow));
      },
    }),
    bind(driftBox, drift, {
      what: 'the inventory drift',
      loading: () => document.createDocumentFragment(),
      isEmpty: (list) => !list.length,
      empty: () => document.createDocumentFragment(), // nothing forgotten: nothing to say
      render: (list) => {
        /** @type {Record<string, Drift[]>} */
        const byCredential = {};
        for (const d of list) (byCredential[d.credential] ||= []).push(d);
        return h('div', { class: 'drift' }, h('h3', { text: 'Drift: services the inventory forgot' }),
          h('p', { class: 'muted', text: 'These services use a key they are not on record for. Halflife still moves them in a rotation, because it asks every service live, but the record is out of date. Add them:' }),
          ...Object.entries(byCredential).map(([cred, rows]) => h('div', { class: 'driftitem' },
            h('p', null, ...rows.flatMap((r, i) => [i ? ', ' : '', h('b', { text: r.service })]), ` ${rows.length === 1 ? 'uses' : 'use'} `,
              h('span', { class: 'mono', text: cred }), ' but ', rows.length === 1 ? 'is' : 'are', ' not on record.'),
            command(rows[0].snippet))));
      },
    }),
  ];
  const node = h('section', { class: 'section', 'aria-labelledby': 'h-system' },
    h('header', { class: 'withaction' }, h('h2', { id: 'h-system', text: 'System check' }), summary, again), box, driftBox);
  return { node, destroy() { unsub.forEach((u) => u()); doctor.stop(); drift.stop(); } };
}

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

  function testEventButton() {
    const out = h('span', { class: 'hint', role: 'status' });
    const button = /** @type {HTMLButtonElement} */ (h('button', { class: 'btn', type: 'button' }, icon('send'), 'Send a test event'));
    button.addEventListener('click', async () => {
      button.disabled = true;
      out.textContent = 'Sending…';
      try {
        const r = await api.testEvent();
        out.replaceChildren(r.delivered ? status('good', 'check', `Delivered: ${r.detail}`) : status('critical', 'x', `Not delivered: ${r.detail}`));
      } catch (err) {
        const d = describe(err, 'the test event');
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
        integration('Events out: signed webhook',
          i.events_webhook ? status('good', 'check', 'Connected') : status('neutral', 'minus', 'Not connected'),
          (i.events_webhook ? 'Incidents filed, on-call pages, escalations, Stop and re-checks of dead keys are posted as signed JSON as they happen, for a SIEM or a pager.'
            : 'Set HALFLIFE_EVENTS_WEBHOOK and HALFLIFE_EVENTS_SECRET and restart. Incidents filed, on-call pages, escalations, Stop and re-checks of dead keys are then posted as signed JSON as they happen, for a SIEM or a pager.')
            + ' Your receiver checks each one before trusting it:',
          command(VERIFY),
          i.events_webhook && !i.public && testEventButton()),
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

  const check = systemCheck();
  return {
    node: h('div', { class: 'stack' }, check.node,
      h('section', { class: 'section', 'aria-labelledby': 'h-integrations' },
        h('header', null, h('h2', { id: 'h-integrations', text: 'Integrations' })), box)),
    title: 'Connect',
    destroy() { unsub(); unsubHealth(); state.stop(); health.stop(); check.destroy(); },
  };
}
