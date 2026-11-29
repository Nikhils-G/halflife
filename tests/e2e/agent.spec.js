// Inside the agent and the audit log in a real browser. The records are the committed traces, served exactly as the
// API serves them, so the hash chain is checked for real.
import { readdirSync, readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';

const API = new RegExp(`^http://127\\.0\\.0\\.1:${process.env.HALFLIFE_E2E_PORT || '8811'}/(v1/|stream|leak|healthz)`);
/** @type {Record<string, any>} */
const fixtures = JSON.parse(readFileSync(new URL('./fixtures.json', import.meta.url), 'utf8'));
const TRACES = new URL('../../traces/', import.meta.url);
const story = readFileSync(new URL('demo-full-story.jsonl', TRACES), 'utf8');
const firstRun = story.trim().split('\n').slice(0, 84).join('\n') + '\n'; // INC-001: the CI leak with the intruder
const examples = readdirSync(TRACES).filter((f) => f.endsWith('.jsonl')).map((f) => {
  const lines = readFileSync(new URL(f, TRACES), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  return { name: f.replace('.jsonl', ''), records: lines.length, runs: lines.filter((e) => e.type === 'run.start').length, mode: 'live',
    cost_inr: 0.71, human_touches: 0, stopped: lines.some((e) => e.type === 'kill.engaged'), first_trigger: lines.find((e) => e.type === 'trigger')?.data.message };
});

/** @param {import('@playwright/test').Page} page */
async function mock(page) {
  await page.route(API, async (route) => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (p === '/v1/events') return route.fulfill({ json: story.trim().split('\n').map((l) => JSON.parse(l)) });
    if (p === '/healthz') return route.fulfill({ json: { ok: true, killed: false } });
    if (p === '/v1/examples') return route.fulfill({ json: examples });
    if (p.startsWith('/v1/examples/')) {
      const name = decodeURIComponent(p.slice('/v1/examples/'.length));
      return examples.some((x) => x.name === name)
        ? route.fulfill({ body: readFileSync(new URL(`${name}.jsonl`, TRACES), 'utf8'), contentType: 'text/plain' })
        : route.fulfill({ status: 404, json: { detail: 'no such example' } });
    }
    if (p === '/v1/incidents/INC-001/trace') return route.fulfill({ body: firstRun, contentType: 'text/plain' });
    if (p === '/v1/audit/records') return route.fulfill({ body: story, contentType: 'text/plain' });
    const body = fixtures[p];
    return body === undefined ? route.fulfill({ status: 404, json: { detail: 'Not found' } }) : route.fulfill({ json: body });
  });
}

/** @param {import('@playwright/test').Page} page */
function problems(page) {
  /** @type {string[]} */
  const seen = [];
  page.on('console', (m) => { if (m.type() === 'error') seen.push(m.text()); });
  page.on('pageerror', (e) => seen.push(String(e)));
  return seen;
}

/** Move the replay slider, as a person dragging it would. @param {import('@playwright/test').Page} page @param {number} value */
async function scrubTo(page, value) {
  await page.getByLabel('Replay position').evaluate((el, v) => {
    const input = /** @type {HTMLInputElement} */ (el);
    input.value = String(v);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  }, value);
}

test('a committed run, step by step: the waterfall, every decision, and what shapes the agent', async ({ page }) => {
  const seen = problems(page);
  await mock(page);
  await page.goto('/?snapshot#/agent/example/demo-full-story');
  await expect(page.locator('#title')).toContainText('demo-full-story');
  await expect(page.locator('.waterfall .bar').first()).toBeVisible();
  expect(await page.locator('.waterfall .bar').count()).toBeGreaterThan(20);
  await expect(page.locator('.stepcard')).toHaveCount(12);
  await expect(page.locator('.stepcard').first()).toContainText('It was told');
  await expect(page.locator('.stepcard').first()).toContainText('Scanner alert');
  await expect(page.locator('.call .outcome', { hasText: 'orders-db@v1 revoked; a login with it is refused; external-1 cut off' })).toBeVisible();
  await expect(page.locator('.agentfacts')).toContainText('human touches');
  await page.getByText('Its instructions, word for word').click();
  await expect(page.locator('pre.prompt')).toContainText('You are Halflife');
  await page.getByText('Its 14 tools').click();
  await expect(page.locator('.toolrow').filter({ has: page.locator('.mono', { hasText: /^revoke$/ }) })).toContainText('Changes systems');
  await page.getByRole('button', { name: /^4 · / }).click(); // the fourth run: refused while another rotation is open
  await expect(page.locator('.stepcard').first()).toContainText('chat-733');
  await expect(page.locator('.call .outcome', { hasText: 'Refused' }).first()).toBeVisible();
  expect(seen).toEqual([]);
});

test('replay rebuilds the moment from the records, and plays', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/agent/example/demo-full-story');
  const moment = page.locator('.moment .headline h2');
  await expect(moment).toContainText('Fixed in 28 s');
  await scrubTo(page, 0);
  await expect(moment).toContainText('Leak found: orders-db@v1');
  await expect(page.getByRole('status').filter({ hasText: 'Record 1 of' })).toBeVisible();
  await scrubTo(page, 30);
  await expect(page.locator('.stepcard.current')).toHaveCount(1);
  await page.getByRole('button', { name: 'Play' }).click();
  await expect(page.getByRole('button', { name: 'Pause' })).toBeVisible();
  await page.getByRole('button', { name: 'Pause' }).click();
  await page.getByRole('button', { name: 'Show the end' }).click();
  await expect(moment).toContainText('Fixed in 28 s');
});

test('a bar on the waterfall opens its step, by keyboard', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/agent/example/demo-full-story');
  const bars = page.locator('.waterfall .k-model');
  await bars.nth(4).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('.stepcard').nth(4)).toBeFocused();
});

test('an incident has three views, reachable with the arrow keys, and the address follows', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/incidents/INC-001/agent');
  await expect(page.getByRole('tab', { name: 'Inside the agent' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#panel-agent .waterfall .bar').first()).toBeVisible();
  await expect(page.locator('#panel-agent .stepcard')).toHaveCount(12);
  await page.getByRole('tab', { name: 'Inside the agent' }).focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('tab', { name: 'Audit log' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('tab', { name: 'Audit log' })).toBeFocused();
  await expect(page).toHaveURL(/#\/incidents\/INC-001\/audit$/);
  await expect(page.locator('#panel-audit .chainline')).toContainText('84 records verified in your browser');
  await expect(page.locator('#panel-audit .chainline')).toContainText('from the first record');
  await page.keyboard.press('Home');
  await expect(page.getByRole('tab', { name: 'Summary' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('heading', { name: 'Remediation proof' })).toBeVisible();
  await expect(page).toHaveURL(/#\/incidents\/INC-001$/);
});

test('the audit log verifies every record in the browser, filters, searches and opens a record', async ({ page }) => {
  const seen = problems(page);
  await mock(page);
  await page.goto('/?snapshot#/audit/example/demo-full-story');
  await expect(page.locator('.chainline')).toContainText('248 records verified in your browser');
  await page.getByRole('button', { name: /^Policy/ }).click();
  const fams = await page.locator('.auditrow .fam').allTextContents();
  expect(fams.length).toBeGreaterThan(10);
  expect(new Set(fams)).toEqual(new Set(['Policy']));
  await page.getByRole('button', { name: /^All/ }).click();
  await page.getByLabel('Search the records').fill('login with it is refused');
  await expect(page.locator('.auditrow').first()).toContainText('login with it is refused');
  await page.locator('.auditrow').first().click();
  await expect(page.getByRole('dialog')).toContainText('Its hash');
  await expect(page.getByRole('dialog')).toContainText('Verified in your browser');
  await expect(page.getByRole('dialog').locator('pre')).toHaveCount(0); // fields, not a JSON dump
  await page.keyboard.press('Escape');
  await page.getByLabel('Search the records').fill('Model decided: read_source');
  await page.locator('.auditrow').first().click();
  await expect(page.getByRole('dialog')).toContainText('source id: ci-4471'); // the model's arguments, read as fields
  await expect(page.getByRole('dialog')).not.toContainText('{"');
  await page.keyboard.press('Escape');
  expect(seen).toEqual([]);
});

test('the tamper test: one changed character breaks the chain at that record, and Undo restores it', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/audit/example/demo-full-story');
  await expect(page.locator('.chainline')).toContainText('verified in your browser');
  await page.getByLabel('Record to change (its position in the log)').fill('42');
  await page.getByRole('button', { name: 'Change one character' }).click();
  await expect(page.locator('.chainline')).toContainText('Chain broken at record 42');
  await expect(page.locator('.tamper')).toContainText('You changed “worker” to “aorker” in record 42');
  await page.getByRole('button', { name: /^Policy/ }).click(); // the changed record is a tool result: filtered out here
  await page.getByRole('button', { name: 'Show record 42' }).click();
  await expect(page.locator('.auditrow.broken')).toBeFocused();
  await expect(page.locator('.auditrow.broken')).toHaveCount(1);
  await expect(page.locator('.auditrow.broken .num').first()).toHaveText('42');
  await page.getByRole('button', { name: 'Undo' }).click();
  await expect(page.locator('.chainline')).toContainText('248 records verified in your browser');
  await expect(page.locator('.auditrow.broken')).toHaveCount(0);
});

test('the live Agent page reads the stream and offers the example runs', async ({ page }) => {
  await mock(page);
  await page.goto('/?snapshot#/agent');
  await expect(page.locator('#title')).toHaveText('Agent');
  await expect(page.locator('.runseg button')).toHaveCount(4);
  await expect(page.locator('.stepcard').first()).toBeVisible();
  await expect(page.locator('a.row.example')).toHaveCount(examples.length);
  await page.getByRole('link', { name: 'Its audit log' }).click();
  await expect(page.locator('#title')).toHaveText('Audit log');
  await expect(page.locator('.chainline')).toContainText('248 records verified in your browser');
});

for (const hash of ['#/agent/example/demo-full-story', '#/audit/example/demo-full-story', '#/incidents/INC-001/agent']) {
  test(`${hash} fits a 320 px phone without sideways scrolling`, async ({ page }) => {
    const seen = problems(page);
    await page.setViewportSize({ width: 320, height: 800 });
    await mock(page);
    await page.goto('/?snapshot' + hash);
    await expect(page.locator('#main .section:visible, #main .chainline:visible').first()).toBeVisible();
    await page.waitForTimeout(300);
    expect(await page.evaluate(() => { const root = globalThis.document.documentElement; return root.scrollWidth - root.clientWidth; })).toBeLessThanOrEqual(0);
    expect(seen).toEqual([]);
  });
}
