// The reducer is run over the real, committed traces: if an event's shape drifts from what the UI expects, this fails.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { initial, reduce } from '../../src/halflife/web/js/store.js';

const TRACES = new URL('../../traces/', import.meta.url);
/** @param {string} name @returns {import('../../src/halflife/web/js/types.js').AuditEvent[]} */
const load = (name) => readFileSync(new URL(name, TRACES), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
/** @param {import('../../src/halflife/web/js/types.js').AuditEvent[]} events */
const run = (events) => { const m = initial(); for (const e of events) reduce(m, e); return m; };

for (const name of readdirSync(TRACES).filter((f) => f.endsWith('.jsonl'))) {
  test(`${name}: every event reduces to rows a person can read`, () => {
    const m = run(load(name));
    assert.ok(m.groups.length >= 1);
    for (const g of m.groups) {
      for (const r of g.rows) {
        assert.ok(r.text.trim(), `empty row for ${r.key}`);
        assert.doesNotMatch(r.text, /undefined|\[object Object\]|NaN/, r.text);
      }
    }
    assert.doesNotMatch(m.headline.title + m.headline.sub, /undefined|\[object Object\]|NaN/);
  });
}

test('the full story: the exposure window matches the filed incident, and the intruder is cut off', () => {
  const events = load('demo-full-story.jsonl');
  const m = run(events);
  const breach = events.find((e) => e.type === 'incident.filed' && e.data.severity === 'breach');
  assert.ok(breach && m.lastWindow?.end);
  assert.ok(Math.abs((m.lastWindow.end - m.lastWindow.t0) - breach.data.time_to_revoke_s) <= 1);
  assert.deepEqual(m.lastWindow.marks.map((k) => k.tone).filter((t) => t !== 'neutral'), ['critical', 'accent', 'good']);
  // the intruder is on screen, cut off, until the next alert starts a new incident
  const strangers = Object.values(run(events.slice(0, events.indexOf(breach) + 1)).strangers);
  assert.equal(strangers.length, 1);
  assert.equal(strangers[0].cut, true);
  assert.deepEqual(m.strangers, {});
  assert.equal(m.headline.title, 'Waiting for a human'); // the story ends on a question nobody has answered
  assert.equal(m.killed, false);
});

test('a reconnect that replays events changes nothing', () => {
  const events = load('demo-full-story.jsonl');
  const m = run(events);
  const before = JSON.stringify(m.groups);
  for (const e of events) assert.equal(reduce(m, e), false);
  assert.equal(JSON.stringify(m.groups), before);
  assert.equal(m.lastId, `${events.at(-1)?.run}:${events.at(-1)?.seq}`);
});

test('the kill switch trace ends stopped', () => {
  const m = run(load('kill-switch.jsonl'));
  assert.equal(m.killed, true);
  assert.equal(m.headline.title, 'Stopped');
});

test('every new record is kept raw, once, and the buffer is bounded', () => {
  const events = load('watch-escalate-queue-resume.jsonl');
  const m = run(events);
  assert.equal(m.raw.length, events.length);
  for (const e of events) reduce(m, e); // a reconnect replays: nothing is kept twice
  assert.equal(m.raw.length, events.length);
  const many = initial();
  for (let i = 1; i <= 3100; i++) reduce(many, { seq: i, ts: i, run: 'r', type: 'watch.tick', data: {} });
  assert.equal(many.raw.length, 3000);
  assert.equal(many.raw[0].seq, 101);
});

test('a rotation order reads as planned maintenance: no leak, no exposure window, then "Rotated"', () => {
  let seq = 0;
  /** @param {string} type @param {Record<string, any>} data */
  const ev = (type, data) => ({ seq: ++seq, ts: 1000 + seq, run: 'watch', type, data });
  const m = run([
    ev('trigger', { source_id: 'order-1', message: 'Rotation order order-1 (requested by an operator): rotate ⟦payments-key@v1⟧ with zero downtime. Order evidence ev_1 authorizes it.' }),
    ev('tool.pending', { call: 1, tool: 'read_source', args: { source_id: 'order-1' } }),
    ev('tool.done', { call: 1, tool: 'read_source', result: { source_id: 'order-1', scanner_findings: [{ kind: 'rotation_order', key: 'payments-key@v1', evidence_id: 'ev_1' }] } }),
  ]);
  const g = m.groups[m.groups.length - 1];
  assert.equal(g.window, null);
  assert.equal(g.title, 'Rotation of payments-key@v1 requested by an operator');
  assert.equal(m.headline.title, 'Rotating payments-key');
  assert.doesNotMatch(m.headline.title + m.headline.sub + g.rows.map((r) => r.text).join(), /leak found|leaked in|still works/i);
  assert.match(g.rows[0].text, /order-1 orders a rotation of payments-key@v1; nothing leaked/);
  for (const e of [ev('tool.pending', { call: 2, tool: 'revoke', args: { credential: 'payments-key' } }),
    ev('tool.done', { call: 2, tool: 'revoke', result: { revoked: true, key: 'payments-key@v1', proved_dead: true, seconds_from_detection: 21 } })]) reduce(m, e);
  assert.equal(m.headline.title, 'Rotated: payments-key@v1 revoked and proven dead');
  assert.doesNotMatch(m.headline.title, /Fixed/);
});
