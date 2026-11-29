// The dashboard in a real browser, served as Halflife serves it. The API is answered from fixtures recorded from
// a real run (fixtures.json) and the audit events of a committed trace, so these tests need no sandbox.
import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';

/** Requests the fixtures answer: the API, the stream, the demo's leak and the health check. */
const API = new RegExp(`^http://127\\.0\\.0\\.1:${process.env.HALFLIFE_E2E_PORT || '8811'}/(v1/|stream|leak|healthz)`);

/** @type {Record<string, any>} */
const fixtures = JSON.parse(readFileSync(new URL('./fixtures.json', import.meta.url), 'utf8'));
const events = readFileSync(new URL('../../traces/demo-full-story.jsonl', import.meta.url), 'utf8').trim().split('\n').map((l) => JSON.parse(l));

/**
 * Answer the API from fixtures. `over` replaces a path ("/v1/session") or one method of it ("POST /v1/stop") with
 * a body, or with a function that fulfils the route itself.
 * @param {import('@playwright/test').Page} page @param {Record<string, any>} [over]
 */
async function mock(page, over = {}) {
  await page.route(API, async (route) => {
    const url = new URL(route.request().url());
    const hit = over[`${route.request().method()} ${url.pathname}`] ?? over[url.pathname];
    if (typeof hit === 'function') return hit(route, url);
    if (hit !== undefined) return route.fulfill({ json: hit });
    if (url.pathname === '/v1/events') return route.fulfill({ json: events });
    if (url.pathname === '/healthz') return route.fulfill({ json: { ok: true, killed: false } });
    if (url.pathname === '/v1/incidents') {
      const severity = url.searchParams.get('severity');
      return route.fulfill({ json: fixtures['/v1/incidents'].filter((/** @type {any} */ i) => !severity || i.severity === severity) });
    }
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

const PAGES = /** @type {const} */ ([
  ['#/', 'Overview', 'Recent incidents'], ['#/activity', 'Activity', 'Newest alert first'], ['#/incidents', 'Incidents', 'What happened'],
  ['#/incidents/INC-001', 'INC-001', 'Remediation proof'], ['#/keys', 'Keys', 'orders-db'], ['#/safety', 'Safety', 'Rules enforced in code'],
  ['#/connect', 'Connect', 'Alerts out: Slack or Discord'], ['#/history', 'History', 'Every incident and rotation since launch'],
]);

for (const width of [1280, 320]) {
  test(`every page renders at ${width} px: no console error, no sideways scroll, one current nav item`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    const seen = problems(page);
    await mock(page);
    for (const [hash, title, text] of PAGES) {
      await page.goto('/?snapshot' + hash);
      await expect(page.locator('#title')).toContainText(title);
      await expect(page.getByText(text, { exact: false }).first()).toBeVisible();
      await expect(page.locator('#rail a[aria-current="page"]')).toHaveCount(1);
      expect(await page.evaluate(() => { const root = globalThis.document.documentElement; return root.scrollWidth - root.clientWidth; }), `${hash} scrolls sideways`).toBeLessThanOrEqual(0);
      await expect(page).toHaveTitle(`${title} · Halflife`);
    }
    expect(seen).toEqual([]);
  });
}

test('no button drops a person onto raw machine output', async ({ page }) => {
  await mock(page);
  for (const hash of ['#/', '#/activity', '#/incidents', '#/incidents/INC-001', '#/history', '#/keys', '#/safety', '#/connect']) {
    await page.goto('/?snapshot' + hash);
    await expect(page.locator('#main').locator('.section, .row').first()).toBeVisible();
    await page.waitForTimeout(300);
    // a link either stays in the app, goes to a page for people (the API reference), or is a download
    for (const link of await page.locator('a[href]:not([href^="#"])').all()) {
      const href = await link.getAttribute('href');
      expect(href === '/docs' || (await link.getAttribute('download')) !== null, `${hash}: ${href} opens raw output`).toBe(true);
    }
  }
  await page.goto('/?snapshot#/connect');
  await expect(page.getByText('Healthy, checked every 10 s')).toBeVisible();
});

test('the incident page shows the run counted from the audit log', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/incidents/INC-001');
  const score = page.locator('section[aria-labelledby="h-score"]');
  await expect(score).toContainText('Run without a human');
  await expect(score).toContainText('human touches');
  await expect(score).toContainText('12');
  await expect(page.getByRole('link', { name: 'Download report' })).toHaveAttribute('download', 'INC-001.md');
});

test('the since-launch ledger shows on Overview and History', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/');
  await expect(page.locator('.since')).toContainText('Running unattended since');
  await expect(page.locator('.since')).toContainText('1 key revoked and proven dead');
  await page.getByRole('link', { name: 'History', exact: true }).first().click();
  await expect(page.locator('#title')).toHaveText('History');
  await expect(page.locator('li.row.ledger')).toHaveCount(2);
  await expect(page.locator('li.row.ledger').first()).toContainText('Visitor');
});

test('Safety shows how much the agent does alone, per credential', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/safety');
  const modes = page.locator('section[aria-labelledby="h-modes"]');
  await expect(modes).toContainText('orders-db');
  await expect(modes).toContainText('Autonomous');
  await expect(modes).toContainText('Always a human');
});

test('an unknown address says so and offers a way back', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/nowhere');
  await expect(page.getByText('This page does not exist')).toBeVisible();
  await page.getByRole('link', { name: 'Go to Overview' }).click();
  await expect(page.locator('#title')).toHaveText('Overview');
});

test('a server failure is calm, and Try again recovers', async ({ page }) => {
  let broken = true;
  await mock(page, { '/v1/incidents': (/** @type {import('@playwright/test').Route} */ route) => (broken
    ? route.fulfill({ status: 500, body: 'Traceback (most recent call last): boom' }) : route.fulfill({ json: fixtures['/v1/incidents'] })) });
  await page.goto('/?snapshot#/incidents');
  const alert = page.getByRole('alert');
  await expect(alert).toContainText('Could not load the incidents');
  await expect(alert).not.toContainText(/Traceback|500|boom/);
  broken = false;
  await alert.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('link', { name: /INC-001/ })).toBeVisible();
});

test('with no connection the page says Halflife is not answering, and a missing incident says it is gone', async ({ page }) => {
  await mock(page, { '/v1/services': (/** @type {import('@playwright/test').Route} */ route) => route.abort('connectionrefused') });
  await page.goto('/?snapshot#/');
  await expect(page.getByRole('alert')).toContainText('Halflife is not answering');
  await expect(page.getByRole('link', { name: /INC-001/ })).toBeVisible(); // the rest of the page still works
  await page.goto('/?snapshot#/incidents/INC-999');
  await expect(page.getByRole('alert')).toContainText('This is no longer here');
});

test('an answer keeps its draft across a reload, validates at the field, and is sent once', async ({ page }) => {
  /** @type {import('@playwright/test').Request[]} */
  const sent = [];
  let fail = true;
  await mock(page, { 'POST /v1/escalations/orders-db/answer': (/** @type {import('@playwright/test').Route} */ route) => {
    sent.push(route.request());
    return fail ? route.fulfill({ status: 500, json: { detail: 'boom' } }) : route.fulfill({ json: { recorded: true } });
  } });
  await page.goto('/?snapshot#/');
  const ask = page.locator('.ask', { hasText: 'orders-db' }).first();
  await ask.getByRole('button', { name: 'Answer' }).click();
  const box = ask.getByRole('textbox');
  await expect(box).toBeFocused();

  await ask.getByRole('button', { name: 'Send answer' }).click(); // empty: explained at the field, nothing sent
  await expect(ask.getByRole('alert')).toBeVisible();
  expect(sent).toHaveLength(0);

  await box.fill('I cleared the stuck rotation by hand; go ahead.');
  await page.reload();
  const again = page.locator('.ask', { hasText: 'orders-db' }).first();
  await expect(again.getByRole('textbox')).toHaveValue('I cleared the stuck rotation by hand; go ahead.');

  await again.getByRole('textbox').press('Control+Enter'); // the send fails: the text stays and the reason is shown
  await expect(again.getByRole('alert')).toBeVisible();
  await expect(again.getByRole('textbox')).toHaveValue('I cleared the stuck rotation by hand; go ahead.');

  fail = false;
  await again.getByRole('button', { name: 'Send answer' }).click();
  await expect(again).toContainText('Answer sent');
  expect(sent).toHaveLength(2);
  expect(sent[1].postDataJSON()).toEqual({ note: 'I cleared the stuck rotation by hand; go ahead.' });
  expect(sent[1].headers()['x-halflife-client']).toBe('dashboard');
});

test('Stop asks first, says what it does, and only then stops', async ({ page }) => {
  let stops = 0;
  await mock(page, { 'POST /v1/stop': (/** @type {import('@playwright/test').Route} */ route) => { stops += 1; return route.fulfill({ json: { stopped: true, cancelled_tasks: 0 } }); } });
  await page.goto('/?snapshot#/');
  await page.locator('#actions').getByRole('button', { name: 'Stop' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('Every pending call is cancelled');
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  expect(stops).toBe(0);
  await page.locator('#actions').getByRole('button', { name: 'Stop' }).click();
  await dialog.getByRole('button', { name: 'Stop the agent' }).click();
  await expect(dialog).toBeHidden();
  expect(stops).toBe(1);
});

test('the public demo offers Leak a key and never Stop or Answer', async ({ page }) => {
  await mock(page, { '/v1/session': { public: true, can_stop: false, can_answer: false, can_leak: true, needs_token: false, demo_busy: false } });
  await page.goto('/?snapshot#/');
  await expect(page.getByRole('button', { name: 'Leak a key' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Stop' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Answer' })).toHaveCount(0);
  await expect(page.getByText('Live sandbox')).toBeVisible();
  await page.goto('/?snapshot#/safety');
  await expect(page.getByText('The operator holds Stop on the public demo')).toBeVisible();
});

test('a paused public demo says why, and Leak a key waits', async ({ page }) => {
  const why = "Today's demo budget (₹100 of model calls) is used up. It resets at 05:30 IST.";
  await mock(page, { '/v1/session': { public: true, can_stop: false, can_answer: false, can_leak: true, needs_token: false, demo_busy: false, demo_paused: why } });
  await page.goto('/?snapshot#/');
  await expect(page.locator('#banners')).toContainText(why);
  await expect(page.getByRole('button', { name: 'Leak a key' })).toBeDisabled();
});

test('keyboard only: skip link, navigation, a row to its incident, an action to its record and back', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link', { name: 'Skip to content' })).toBeFocused();

  await page.getByRole('link', { name: 'Incidents', exact: true }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#title')).toHaveText('Incidents');
  await expect(page.locator('#main')).toBeFocused(); // reading continues in the new page, not back at the menu

  await page.getByRole('link', { name: /INC-001/ }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { name: 'Remediation proof' })).toBeVisible();

  await page.goto('/?snapshot#/activity');
  const action = page.locator('button.feedrow').first();
  await action.focus();
  await page.keyboard.press('Enter');
  const panel = page.getByRole('dialog');
  await expect(panel).toContainText('Each record hashes the one before it');
  await expect(panel.getByRole('heading', { name: 'What came back' })).toBeVisible(); // fields a person reads
  await expect(panel.locator('pre')).toHaveCount(0); // not a JSON dump
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toBeHidden();
  await expect(action).toBeFocused();
});

test('a detail panel closes when the page changes, also with the Back button', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/');
  await page.getByRole('link', { name: 'Activity', exact: true }).click();
  await page.locator('button.feedrow').first().click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.goBack();
  await expect(page.locator('#title')).toHaveText('Overview');
  await expect(page.getByRole('dialog')).toBeHidden();
});

test('the severity filter is asked of the server and shows what is pressed', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/incidents');
  await expect(page.locator('a.row.incident')).toHaveCount(4);
  const asked = page.waitForRequest((r) => r.url().includes('severity=breach'));
  await page.getByRole('button', { name: 'Breach' }).click();
  await asked;
  await expect(page.getByRole('button', { name: 'Breach' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('a.row.incident')).toHaveCount(1);
});

test('when the live stream drops, the page says so and resumes after the last event it saw', async ({ page }) => {
  /** @type {string[]} */
  const asked = [];
  await mock(page, { '/stream': (/** @type {import('@playwright/test').Route} */ route, /** @type {URL} */ url) => {
    asked.push(url.search);
    if (asked.length > 1) return route.abort('connectionrefused');
    const body = events.slice(0, 30).map((e) => `id: ${e.run}:${e.seq}\ndata: ${JSON.stringify(e)}\n\n`).join('');
    return route.fulfill({ status: 200, contentType: 'text/event-stream', body }); // 30 events, then the connection ends
  } });
  await page.goto('/#/activity');
  await expect(page.locator('.feedrow').first()).toBeVisible();
  await expect(page.locator('#conn-text')).toHaveText('Reconnecting…');
  await expect(page.locator('#banners')).toContainText('Live updates paused');
  await expect.poll(() => asked.length).toBeGreaterThan(1);
  expect(asked[1]).toBe(`?after=${encodeURIComponent(`${events[29].run}:${events[29].seq}`)}`);
});

test('when the key is revoked while you watch, the exposure window says so', async ({ page }) => {
  const revoke = events.findIndex((e) => e.type === 'tool.done' && e.data.tool === 'revoke');
  /** @type {number} */
  let calls = 0;
  const sse = (/** @type {any[]} */ list) => list.map((e) => `id: ${e.run}:${e.seq}\ndata: ${JSON.stringify(e)}\n\n`).join('');
  await mock(page, { '/stream': (/** @type {import('@playwright/test').Route} */ route) => {
    calls += 1;
    if (calls === 1) return route.fulfill({ status: 200, contentType: 'text/event-stream', body: sse(events.slice(0, revoke - 5)) });
    if (calls === 2) return route.fulfill({ status: 200, contentType: 'text/event-stream', body: sse(events.slice(revoke - 5, revoke + 2)) });
    return route.abort('connectionrefused');
  } });
  await page.goto('/#/');
  await expect(page.locator('#main')).toContainText('Latest rotation');
  await expect(page.locator('#main')).not.toContainText('still open');
});

test('the theme choice is remembered', async ({ page }) => {
  await mock(page);
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/?snapshot#/');
  await page.getByRole('button', { name: 'Switch between light and dark' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
});

test('Rotate now asks first, says why when it is refused, and then shows the work in Activity', async ({ page }) => {
  const errors = problems(page);
  let calls = 0;
  const creds = fixtures['/v1/credentials'].map((/** @type {any} */ c) => ({ ...c, created_at: Date.now() / 1000 - 7200, rotate_every_days: 30, next_rotation_at: Date.now() / 1000 + 29 * 86400 }));
  await mock(page, {
    '/v1/session': { ...fixtures['/v1/session'], can_rotate: true },
    '/v1/credentials': creds,
    'POST /v1/credentials/orders-db/rotate': (/** @type {any} */ route) => (++calls === 1
      ? route.fulfill({ status: 409, json: { detail: 'another rotation is open or waiting: one credential at a time' } })
      : route.fulfill({ status: 202, json: { ordered: 'order-1', credential: 'orders-db' } })),
  });
  await page.goto('/?snapshot#/keys');
  const section = page.getByRole('region', { name: 'orders-db' });
  await expect(section.getByText('Current key made 2 h ago')).toBeVisible();
  await expect(section.getByText(/Rotated every 30 days, next on/)).toBeVisible();
  await section.getByRole('button', { name: 'Rotate now' }).click();
  const dialog = page.getByRole('dialog', { name: 'Rotate orders-db now?' });
  await expect(dialog).toContainText('Nothing leaked');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(dialog).toBeHidden();
  expect(calls).toBe(0); // asking is not doing
  await section.getByRole('button', { name: 'Rotate now' }).click();
  await dialog.getByRole('button', { name: 'Rotate now' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('Not now. Another rotation is open or waiting: one credential at a time.');
  await dialog.getByRole('button', { name: 'Rotate now' }).click();
  await expect(page).toHaveURL(/#\/activity$/);
  await expect(dialog).toBeHidden();
  expect(calls).toBe(2);
  expect(errors.filter((e) => !e.includes('409'))).toEqual([]);
});

test('without the right to rotate there is no Rotate now, and a plan-mode key never offers it', async ({ page }) => {
  await mock(page, { '/v1/credentials': fixtures['/v1/credentials'].map((/** @type {any} */ c, /** @type {number} */ i) => ({ ...c, mode: i === 0 ? 'plan' : c.mode })) });
  await page.goto('/#/keys');
  await expect(page.getByRole('region').first()).toBeVisible();
  await expect(page.getByRole('button', { name: 'Rotate now' })).toHaveCount(0);
});

test('a decoy key shows as planted bait: never offered Rotate now, and Safety says code alone handles it', async ({ page }) => {
  const decoy = { credential: 'orders-db-decoy', owner: 'security-team', tier: 'decoy', current_key: 'orders-db-decoy@v2', mode: 'autonomous',
    versions: [{ key: 'orders-db-decoy@v1', revoked: true }, { key: 'orders-db-decoy@v2', revoked: false }], rotating: false, waiting_for_human: false };
  await mock(page, { '/v1/session': { ...fixtures['/v1/session'], can_rotate: true }, '/v1/credentials': [...fixtures['/v1/credentials'], decoy] });
  await page.goto('/?snapshot#/keys');
  const bait = page.getByRole('region', { name: 'orders-db-decoy' });
  await expect(bait.getByText('Planted bait: no service uses it')).toBeVisible();
  await expect(bait.getByText('Decoy', { exact: true })).toBeVisible();
  await expect(bait.getByRole('button', { name: 'Rotate now' })).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'orders-db', exact: true }).getByRole('button', { name: 'Rotate now' })).toBeVisible();
  await page.goto('/?snapshot#/safety');
  await expect(page.getByText('Decoy: code only')).toBeVisible();
});
