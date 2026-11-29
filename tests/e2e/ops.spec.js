// Operating it, in a real browser: the system check and drift on Connect, the command palette, the shortcuts and
// the alerts on this device. The API is answered from fixtures, like app.spec.js.
import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';

const API = new RegExp(`^http://127\\.0\\.0\\.1:${process.env.HALFLIFE_E2E_PORT || '8811'}/(v1/|stream|leak|healthz)`);
/** @type {Record<string, any>} */
const fixtures = JSON.parse(readFileSync(new URL('./fixtures.json', import.meta.url), 'utf8'));

/**
 * Answer the API from fixtures; `over` replaces a path with a body or with a function that fulfils the route.
 * @param {import('@playwright/test').Page} page @param {Record<string, any>} [over]
 */
async function mock(page, over = {}) {
  await page.route(API, async (route) => {
    const url = new URL(route.request().url());
    const hit = over[url.pathname];
    if (typeof hit === 'function') return hit(route, url);
    if (hit !== undefined) return route.fulfill({ json: hit });
    if (url.pathname === '/v1/events') return route.fulfill({ json: [] });
    if (url.pathname === '/healthz') return route.fulfill({ json: { ok: true, killed: false } });
    const body = fixtures[url.pathname];
    return body === undefined ? route.fulfill({ status: 404, json: { detail: 'Not found' } }) : route.fulfill({ json: body });
  });
}

test('the system check shows each check with what to do, and Run again asks again', async ({ page }) => {
  const doctor = structuredClone(fixtures['/v1/doctor']);
  const cron = doctor.checks.findIndex((/** @type {any} */ c) => c.id === 'service:cron');
  doctor.checks[cron] = { id: 'service:cron', title: 'Service cron answers', ok: false,
    detail: 'http://127.0.0.1:18083/health: ConnectError', fix: 'Start it, or correct [services.cron] url in halflife.toml.' };
  let calls = 0;
  await mock(page, { '/v1/doctor': (/** @type {import('@playwright/test').Route} */ route) => { calls += 1; return route.fulfill({ json: doctor }); } });
  await page.goto('/?snapshot#/connect');
  const section = page.locator('section[aria-labelledby="h-system"]');
  await expect(section.locator('li.row.check')).toHaveCount(doctor.checks.length);
  await expect(section).toContainText('9 passed · 1 failed · 4 notes');
  const failing = section.locator('li.row.check', { hasText: 'Service cron answers' });
  await expect(failing).toContainText('Fail');
  await expect(failing).toContainText('Fix: Start it, or correct [services.cron] url');
  await expect(section.locator('li.row.check', { hasText: 'Config loads' })).toContainText('Pass');
  await expect(section.locator('li.row.check', { hasText: 'Rotator may manage orders-cache' })).toContainText('Note');
  await page.waitForLoadState('networkidle'); // the page redraws once the session arrives; count from after that
  const before = calls;
  await section.getByRole('button', { name: 'Run again' }).click();
  await expect.poll(() => calls).toBe(before + 1);
});

test('drift shows the halflife.toml lines that fix the record, ready to copy', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await mock(page);
  await page.goto('/?snapshot#/connect');
  const drift = page.locator('.drift');
  await expect(drift).toContainText('cron uses orders-db but is not on record');
  await expect(drift.locator('pre')).toContainText('consumers_on_record = ["storefront", "worker", "cron"]');
  await drift.getByRole('button', { name: 'Copy' }).click();
  await expect(drift.getByRole('button', { name: 'Copied' })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain('[credentials.orders-db]');
});

test('⌘K finds a page, an incident or an action, all from the keyboard', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/');
  const palette = page.locator('dialog.palette');
  await page.keyboard.press('Control+k');
  await expect(palette).toBeVisible();
  await expect(palette.getByRole('combobox')).toBeFocused();
  await page.keyboard.type('safety');
  await expect(palette.getByRole('option').first()).toContainText('Safety');
  await page.keyboard.press('Enter');
  await expect(page.locator('#title')).toHaveText('Safety');
  await expect(palette).toBeHidden();

  await page.keyboard.press('Control+k');
  await page.keyboard.type('INC-003');
  await expect(palette.getByRole('option').first()).toContainText('INC-003');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/#\/incidents\/INC-003$/);

  await page.keyboard.press('Control+k');
  await page.keyboard.press('ArrowDown');
  await expect(palette.getByRole('option').nth(1)).toHaveAttribute('aria-selected', 'true');
  await expect(palette.getByRole('combobox')).toHaveAttribute('aria-activedescendant', 'pal-1');
  await page.keyboard.press('Escape');
  await expect(palette).toBeHidden();
});

test('g then a letter goes to a page, ? lists the shortcuts, and typing in a field is left alone', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/');
  await page.keyboard.press('g');
  await page.keyboard.press('i');
  await expect(page.locator('#title')).toHaveText('Incidents');

  await page.keyboard.press('?');
  const help = page.locator('dialog.help');
  await expect(help).toContainText('Keyboard shortcuts');
  await expect(help.locator('dt')).toHaveCount(10); // ⌘K, seven pages, ?, Esc
  await page.keyboard.press('Escape');
  await expect(help).toBeHidden();

  await page.goto('/?snapshot#/');
  const ask = page.locator('.ask', { hasText: 'orders-db' }).first();
  await ask.getByRole('button', { name: 'Answer' }).click();
  await page.keyboard.type('gi');
  await expect(ask.getByRole('textbox')).toHaveValue('gi');
  await expect(page.locator('#title')).toHaveText('Overview');
});

test('alerts on this device: a notification for a new leak and a new question, and the count in the tab title', async ({ page }) => {
  await page.addInitScript(() => {
    const w = /** @type {any} */ (globalThis);
    w.__notes = [];
    class FakeNotification {
      static permission = 'default';
      static async requestPermission() { FakeNotification.permission = 'granted'; return 'granted'; }
      /** @param {string} title @param {{body?: string}} [opts] */
      constructor(title, opts) { w.__notes.push({ title, body: opts?.body }); }
    }
    w.Notification = FakeNotification;
  });
  const leak = { seq: 1, ts: Date.now() / 1000, run: 'watch-x', type: 'trigger', data: { source_id: 'ci-9',
    message: 'Scanner alert: source ci-9 contains a live managed credential (evidence ev_1, key ⟦orders-db@v3⟧). Respond.' } };
  let streams = 0;
  let asks = 0;
  await mock(page, {
    '/stream': async (/** @type {import('@playwright/test').Route} */ route) => {
      streams += 1;
      if (streams > 1) return route.abort('connectionrefused');
      await new Promise((r) => setTimeout(r, 1500)); // the leak lands after alerts were switched on
      return route.fulfill({ status: 200, contentType: 'text/event-stream', body: `id: watch-x:1\ndata: ${JSON.stringify(leak)}\n\n` });
    },
    '/v1/escalations': (/** @type {import('@playwright/test').Route} */ route) => {
      asks += 1;
      const extra = asks > 1 ? [{ id: 'q-new', asked_at: Date.now() / 1000, credential: 'orders-replica', update: false,
        question: 'May I move the replica?', answered: false }] : [];
      return route.fulfill({ json: [...extra, ...fixtures['/v1/escalations']] });
    },
  });
  await page.goto('/#/');
  const bell = page.getByRole('button', { name: 'Alerts on this device' });
  await bell.click();
  await expect(bell).toHaveAttribute('aria-pressed', 'true');
  const notes = () => page.evaluate(() => /** @type {any} */ (globalThis).__notes.map((/** @type {any} */ n) => n.title));
  await expect.poll(async () => (await notes()).some((/** @type {string} */ t) => t.startsWith('Leak found'))).toBe(true);
  await expect.poll(async () => (await notes()).includes('Halflife needs you'), { timeout: 12000 }).toBe(true);
  await expect(page).toHaveTitle(/^\(4\) Overview · Halflife$/);

  await bell.click();
  await expect(bell).toHaveAttribute('aria-pressed', 'false');
  await expect(page).toHaveTitle('Overview · Halflife');
});

test('a palette opened before the server says what you may do stays open when the page redraws', async ({ page }) => {
  /** @type {(value?: unknown) => void} */
  let answer = () => {};
  const late = new Promise((resolve) => { answer = resolve; });
  await mock(page, { '/v1/session': async (/** @type {any} */ route) => { await late; return route.fulfill({ json: fixtures['/v1/session'] }); } });
  await page.goto('/?snapshot#/');
  await expect(page.locator('#main')).not.toBeEmpty();
  const palette = page.locator('dialog.palette');
  await page.keyboard.press('Control+k');
  await expect(palette).toBeVisible();
  answer(); // the session arrives now: Stop appears and the page is redrawn in place
  await expect(page.getByRole('button', { name: 'Stop' })).toBeVisible();
  await expect(palette).toBeVisible();
  await expect(palette.getByRole('combobox')).toBeFocused();
});
