// The pages that show the system: How it works, the rotation map on Overview, and Insights. Served the way Halflife
// serves them, the API answered from fixtures recorded from a real run, so these tests need no sandbox.
import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';

const API = new RegExp(`^http://127\\.0\\.0\\.1:${process.env.HALFLIFE_E2E_PORT || '8811'}/(v1/|stream|leak|healthz)`);
/** @type {Record<string, any>} */
const fixtures = JSON.parse(readFileSync(new URL('./fixtures.json', import.meta.url), 'utf8'));
/** @type {any[]} */
const events = readFileSync(new URL('../../traces/demo-full-story.jsonl', import.meta.url), 'utf8').trim().split('\n').map((l) => JSON.parse(l));

// days and times are local: pin the zone, so "per day" counts are the same on a CI runner in UTC
test.use({ timezoneId: 'Asia/Kolkata', locale: 'en-GB' });

/** Answer the API from the fixtures; `over` replaces a path's body. @param {import('@playwright/test').Page} page @param {Record<string, any>} [over] */
async function mock(page, over = {}) {
  await page.route(API, async (route) => {
    const url = new URL(route.request().url());
    if (over[url.pathname] !== undefined) return route.fulfill({ json: over[url.pathname] });
    if (url.pathname === '/v1/events') return route.fulfill({ json: events });
    if (url.pathname === '/healthz') return route.fulfill({ json: { ok: true, killed: false } });
    const body = fixtures[url.pathname];
    return body === undefined ? route.fulfill({ status: 404, json: { detail: 'Not found' } }) : route.fulfill({ json: body });
  });
}

/** Console errors and uncaught exceptions, which a healthy page has none of. @param {import('@playwright/test').Page} page */
function problems(page) {
  /** @type {string[]} */
  const seen = [];
  page.on('console', (m) => { if (m.type() === 'error') seen.push(m.text()); });
  page.on('pageerror', (e) => seen.push(String(e)));
  return seen;
}

/** How far the page scrolls sideways (0 when everything fits). @param {import('@playwright/test').Page} page */
const sideways = (page) => page.evaluate(() => { const r = globalThis.document.documentElement; return r.scrollWidth - r.clientWidth; });

test('How it works: seven stages, each with a live number and the page it opens', async ({ page }) => {
  const seen = problems(page);
  await mock(page);
  await page.goto('/?snapshot#/how');
  await expect(page.locator('#title')).toHaveText('How it works');
  await expect(page.locator('#rail a[data-route="how"]')).toHaveAttribute('aria-current', 'page');
  const stages = page.locator('.pipeline > li.stage');
  await expect(stages).toHaveCount(7);
  await expect(page.locator('.pipeline .figslot .skel')).toHaveCount(0); // every number has arrived
  await expect(page.locator('.pipeline .figslot b')).toHaveCount(7);
  await expect(stages.filter({ hasText: 'The one door' })).toContainText(`${fixtures['/v1/policy'].length}rules in code`);
  await expect(stages.filter({ hasText: 'The one door' }).locator('.steps-row .mini')).toHaveCount(6);
  await expect(stages.filter({ hasText: 'The agent' }).locator('.steps-row .mini')).toHaveCount(4);
  await expect(stages.filter({ hasText: 'Proof and report' })).toContainText('248records in this run');
  await expect(stages.filter({ hasText: 'Proof and report' })).toContainText('chain intact');
  await expect(stages.filter({ hasText: 'Services' })).toContainText('3 of 3services healthy now');
  const targets = await page.locator('.stage-link').evaluateAll((links) => links.map((a) => a.getAttribute('href')));
  expect(targets).toEqual(['#/connect', '#/incidents', '#/agent', '#/safety', '#/keys', '#/activity', '#/audit']);
  await stages.filter({ hasText: 'The one door' }).locator('.stage-what').click({ force: true }); // anywhere on a stage opens its page
  await expect(page.locator('#title')).toHaveText('Safety');
  expect(seen).toEqual([]);
});

test('How it works: the stages are reachable by keyboard, and a number that fails says so calmly', async ({ page }) => {
  await mock(page);
  await page.route('**/v1/audit', (route) => route.fulfill({ status: 500, body: 'boom' })); // registered last, so it wins
  await page.goto('/?snapshot#/how');
  const proof = page.locator('.stage', { hasText: 'Proof and report' });
  await expect(proof.getByRole('alert')).toContainText('Could not load this number');
  await expect(proof.getByRole('button', { name: 'Try again' })).toBeVisible();
  await page.locator('.stage-link').first().focus();
  await expect(page.locator('.stage').first()).toHaveCSS('outline-style', 'solid'); // the whole stage shows the focus
  await page.keyboard.press('Enter');
  await expect(page.locator('#title')).toHaveText('Connect');
});

test('the rotation map draws each credential, and Table shows the same as a table', async ({ page }) => {
  const seen = problems(page);
  await mock(page);
  await page.goto('/?snapshot#/');
  const maps = page.locator('.rmap .rmap-cred');
  await expect(maps).toHaveCount(2);
  await expect(maps.filter({ hasText: 'orders-cache' }).locator('svg.rmap-svg')).toHaveAttribute('aria-label', /worker on v1 \(old, still valid\)/);
  await expect(maps.filter({ hasText: 'orders-cache' })).toContainText('Waiting for a human');
  await expect(maps.filter({ hasText: 'orders-db' }).locator('svg.rmap-svg')).toHaveAttribute('aria-label', /storefront, worker and cron on v2 \(current\)/);
  await expect(maps.filter({ hasText: 'orders-db' }).locator('.chip.revoked')).toHaveCount(1); // v1, struck through
  await expect(page.locator('.rmap .edge.old')).toHaveCount(1); // worker, still on the old cache key
  await expect(page.locator('.rmap text.note', { hasText: 'not in the inventory' })).toHaveCount(1); // cron

  await page.getByRole('button', { name: 'Table' }).click();
  await expect(page.locator('section[aria-labelledby="h-keys"] table.grid')).toBeVisible();
  await expect(page.locator('.rmap')).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole('button', { name: 'Table' })).toHaveAttribute('aria-pressed', 'true'); // remembered
  await expect(page.locator('section[aria-labelledby="h-keys"] table.grid')).toBeVisible();
  await page.getByRole('button', { name: 'Map' }).click();
  await expect(page.locator('.rmap .rmap-cred')).toHaveCount(2);
  expect(seen).toEqual([]);
});

test('an intruder on the leaked key is drawn in red, then cut off by the revoke', async ({ page }) => {
  const revoke = events.findIndex((e) => e.type === 'tool.done' && e.data.tool === 'revoke');
  await mock(page, { '/v1/events': events.slice(0, revoke - 3) });
  await page.goto('/?snapshot#/');
  const db = page.locator('.rmap-cred', { hasText: 'orders-db' });
  await expect(db).toContainText('external-1');
  await expect(db.locator('.edge.intruder')).toHaveCount(1);
  await expect(db.locator('.cutmark')).toHaveCount(0);

  await page.unrouteAll({ behavior: 'ignoreErrors' });
  await mock(page, { '/v1/events': events.slice(0, revoke + 1) });
  await page.reload();
  const after = page.locator('.rmap-cred', { hasText: 'orders-db' });
  await expect(after.locator('.cutmark')).toHaveCount(1);
  await expect(after.locator('.edge.intruder')).toHaveCount(0);
  await expect(after.locator('svg.rmap-svg')).toHaveAttribute('aria-label', /external-1 on v1, cut off by the revoke/);
});

test('Insights: four charts, each with its takeaway, a tooltip per mark and a table twin', async ({ page }) => {
  const seen = problems(page);
  const ledger = fixtures['insights-ledger'];
  await mock(page, { '/v1/ledger': ledger });
  await page.goto('/?snapshot#/insights');
  await expect(page.locator('#title')).toHaveText('Insights');
  const cards = page.locator('.chartcard');
  await expect(cards).toHaveCount(4);
  await expect(page.locator('.chartcard .chart svg')).toHaveCount(4);
  await expect(cards.nth(0).locator('.takeaway')).toContainText('Median 30 s · 7 of 8 within the 60 s target · 2 not revoked');
  await expect(cards.nth(1).locator('.takeaway')).toContainText('10 incidents over 3 days · 3 breaches');
  await expect(cards.nth(2).locator('.takeaway')).toContainText('Most came from CI logs (3 of 10)');
  await expect(cards.nth(3).locator('.takeaway')).toContainText('₹6.63 in total');
  await expect(page.locator('.chartcard .chart .dot')).toHaveCount(8);

  await page.locator('.chartcard .chart .hit').first().focus();
  await expect(page.locator('#tip')).toBeVisible();
  await expect(page.locator('#tip')).toContainText('to revoke');

  const counts = [8, 3, 6, 3]; // revoked incidents, days, kinds of source, days
  for (let i = 0; i < 4; i++) {
    const toggle = cards.nth(i).getByRole('button', { name: 'Show table' });
    await toggle.focus();
    await page.keyboard.press('Enter');
    await expect(cards.nth(i).getByRole('button', { name: 'Hide table' })).toHaveAttribute('aria-expanded', 'true');
    await expect(cards.nth(i).locator('table tbody tr')).toHaveCount(counts[i]);
  }
  expect(seen).toEqual([]);
});

test('Insights with an empty ledger says what will appear there', async ({ page }) => {
  await mock(page, { '/v1/ledger': { incidents: [], summary: { ...fixtures['insights-ledger'].summary, incidents: 0 } } });
  await page.goto('/?snapshot#/insights');
  await expect(page.getByText('Nothing to chart yet')).toBeVisible();
});

test('the Understand group leads to Insights and How it works, and the pages fit a 320 px phone', async ({ page }) => {
  await mock(page, { '/v1/ledger': fixtures['insights-ledger'] });
  await page.goto('/?snapshot#/');
  await expect(page.locator('#nav-understand')).toHaveText('Understand');
  await page.getByRole('link', { name: 'Insights', exact: true }).click();
  await expect(page.locator('#rail a[data-route="insights"]')).toHaveAttribute('aria-current', 'page');
  await page.setViewportSize({ width: 320, height: 800 });
  for (const hash of ['#/', '#/how', '#/insights']) {
    await page.goto('/?snapshot' + hash);
    await expect(page.locator('#main > *').first()).toBeVisible();
    await page.waitForTimeout(400);
    expect(await sideways(page), `${hash} scrolls sideways`).toBeLessThanOrEqual(0);
  }
});
