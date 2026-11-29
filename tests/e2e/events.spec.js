// Events out and the second proof, in a real browser: the signed webhook on Connect with its test button, and the
// re-check of the dead key on the incident page. The API is answered from fixtures, like app.spec.js.
import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';

const API = new RegExp(`^http://127\\.0\\.0\\.1:${process.env.HALFLIFE_E2E_PORT || '8811'}/(v1/|stream|leak|healthz)`);
/** @type {Record<string, any>} */
const fixtures = JSON.parse(readFileSync(new URL('./fixtures.json', import.meta.url), 'utf8'));

/**
 * Answer the API from fixtures; `over` replaces a path ("/v1/x") or one method of it ("POST /v1/x").
 * @param {import('@playwright/test').Page} page @param {Record<string, any>} [over]
 */
async function mock(page, over = {}) {
  await page.route(API, async (route) => {
    const url = new URL(route.request().url());
    const hit = over[`${route.request().method()} ${url.pathname}`] ?? over[url.pathname];
    if (typeof hit === 'function') return hit(route, url);
    if (hit !== undefined) return route.fulfill({ json: hit });
    if (url.pathname === '/v1/events') return route.fulfill({ json: [] });
    if (url.pathname === '/healthz') return route.fulfill({ json: { ok: true, killed: false } });
    const body = fixtures[url.pathname];
    return body === undefined ? route.fulfill({ status: 404, json: { detail: 'Not found' } }) : route.fulfill({ json: body });
  });
}

/** Console errors and failed loads, which a healthy page has none of. @param {import('@playwright/test').Page} page */
function problems(page) {
  /** @type {string[]} */
  const seen = [];
  page.on('console', (m) => { if (m.type() === 'error') seen.push(m.text()); });
  page.on('pageerror', (e) => seen.push(String(e)));
  return seen;
}

test('Events out: connected, the receiver check to copy, and a test event that says what the receiver answered', async ({ page }) => {
  const seen = problems(page);
  const answers = [{ delivered: true, status: 200, detail: 'accepted with HTTP 200' }, { delivered: false, status: 502, detail: 'refused with HTTP 502' }];
  let sent = 0;
  await mock(page, {
    '/v1/integrations': { ...fixtures['/v1/integrations'], events_webhook: true },
    'POST /v1/integrations/events/test': (/** @type {import('@playwright/test').Route} */ route) => route.fulfill({ json: answers[sent++] }),
  });
  await page.goto('/?snapshot#/connect');
  const row = page.locator('li.integration', { hasText: 'Events out: signed webhook' });
  await expect(row).toContainText('Connected');
  await expect(row.locator('pre.code')).toContainText('hmac.compare_digest(expected, signature)');
  await expect(row.getByRole('button', { name: 'Copy' })).toBeVisible();
  const send = row.getByRole('button', { name: 'Send a test event' });
  await send.click();
  await expect(row.getByRole('status')).toHaveText('Delivered: accepted with HTTP 200');
  await send.click();
  await expect(row.getByRole('status')).toHaveText('Not delivered: refused with HTTP 502');
  expect(sent).toBe(2);
  expect(seen).toEqual([]);
});

test('Events out, not set up: it names the two settings and offers no test button', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/connect');
  const row = page.locator('li.integration', { hasText: 'Events out: signed webhook' });
  await expect(row).toContainText('Not connected');
  await expect(row).toContainText('Set HALFLIFE_EVENTS_WEBHOOK and HALFLIFE_EVENTS_SECRET and restart');
  await expect(row.getByRole('button', { name: 'Send a test event' })).toHaveCount(0);
});

test('the incident shows each re-check of the dead key: still dead in calm words, a failure in red', async ({ page }) => {
  const at = fixtures['/v1/incidents/INC-001'].revoked_at || 1764355821;
  await mock(page, {
    '/v1/incidents/INC-001': { ...fixtures['/v1/incidents/INC-001'], rechecks: [
      { at: at + 600, still_dead: true, services_ok: true, minutes_after_revoke: 10 },
      { at: at + 1200, still_dead: false, services_ok: true, minutes_after_revoke: 20 }] },
  });
  await page.goto('/?snapshot#/incidents/INC-001');
  const proof = page.locator('section.proof');
  const ok = proof.locator('li', { hasText: 'Still dead' });
  await expect(ok).toContainText('10 min after the revoke: still refused, and every service is healthy on the new key');
  await expect(ok).not.toHaveClass(/fail/);
  const bad = proof.locator('li', { hasText: 'Re-check failed' });
  await expect(bad).toContainText('20 min after the revoke: a login with the old key WORKS AGAIN. On-call was paged');
  await expect(bad).toHaveClass(/fail/);
});
