// The re-check of a dead key and a failed event delivery, as Activity rows a person can read.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { initial, reduce } from '../../src/halflife/web/js/store.js';

let seq = 0;
/** @param {string} type @param {Record<string, any>} data @returns {import('../../src/halflife/web/js/types.js').AuditEvent} */
const ev = (type, data) => ({ seq: ++seq, ts: 2000 + seq, run: 'watch', type, data });

test('a re-check reads as a second proof, and a failed one says what is wrong', () => {
  const m = initial();
  reduce(m, ev('trigger', { source_id: 'ci-4471', message: 'Scanner alert: source ci-4471 contains a live managed credential (evidence ev_1, key ⟦orders-db@v1⟧). Respond.' }));
  reduce(m, ev('recheck.done', { credential: 'orders-db', key: 'orders-db@v1', still_dead: true, services_ok: true, minutes_after_revoke: 10, incident: 'INC-002' }));
  reduce(m, ev('recheck.done', { credential: 'orders-db', key: 'orders-db@v1', still_dead: false, services_ok: true, minutes_after_revoke: 20 }));
  reduce(m, ev('recheck.done', { credential: 'orders-db', key: 'orders-db@v1', still_dead: true, services_ok: false, minutes_after_revoke: 30, services_not_ok: ['worker', 'cron (unreachable)'] }));
  reduce(m, ev('events_webhook.failed', { event: 'incident.filed', error: 'refused with HTTP 502' }));
  const rows = m.groups[m.groups.length - 1].rows;
  assert.equal(rows[0].text, 'orders-db@v1 still dead: re-checked 10 min after the revoke (INC-002), every service healthy on the new key');
  assert.equal(rows[0].tone, 'good');
  assert.equal(rows[1].text, 'Re-check of orders-db@v1 failed 20 min after the revoke: a login with it WORKS AGAIN. On-call paged');
  assert.equal(rows[1].tone, 'critical');
  assert.match(rows[2].text, /not healthy on the new key: worker and cron \(unreachable\)\. On-call paged$/);
  assert.equal(rows[3].text, 'An event (incident.filed) did not reach your event webhook: refused with HTTP 502');
  for (const r of rows) assert.doesNotMatch(r.text, /undefined|\[object Object\]|NaN/);
});
