// The browser's chain check must agree with the server's on every committed trace, and must catch a one-character
// change, a removed record and a reordered one.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { tamper, verifyChain } from '../../src/halflife/web/js/verify.js';

const TRACES = new URL('../../traces/', import.meta.url);
const names = readdirSync(TRACES).filter((f) => f.endsWith('.jsonl'));
/** @param {string} name */
const read = (name) => readFileSync(new URL(name, TRACES), 'utf8');

test('every committed record verifies in the browser', async () => {
  let total = 0;
  for (const name of names) {
    const check = await verifyChain(read(name));
    assert.equal(check.ok, true, `${name}: breaks at ${check.firstBroken}: ${check.records[check.firstBroken ?? 0]?.reason}`);
    assert.equal(check.anchored, false, `${name} starts at record 1`);
    total += check.count;
  }
  assert.ok(total >= 686, `only ${total} records checked`);
});

test('a slice of a log (one incident) verifies from its first record', async () => {
  const lines = read('demo-full-story.jsonl').trim().split('\n');
  const check = await verifyChain(lines.slice(84, 114).join('\n'));
  assert.equal(check.ok, true);
  assert.equal(check.anchored, true);
});

test('one changed character breaks the chain at that record and nowhere before', async () => {
  const text = read('demo-full-story.jsonl');
  const changed = tamper(text, 41);
  assert.ok(changed && changed.before !== changed.after);
  assert.deepEqual([changed.before, changed.after], ['worker', 'aorker']); // the value a person reads, not a slice of JSON
  const check = await verifyChain(changed.text);
  assert.equal(check.ok, false);
  assert.equal(check.firstBroken, 41);
  assert.match(check.records[41].reason, /changed after it was written/);
  assert.ok(check.records.slice(0, 41).every((r) => r.ok && !r.after));
  assert.ok(check.records.slice(42).every((r) => r.after));
});

test('a removed record and a swapped pair are caught as broken links', async () => {
  const lines = read('kill-switch.jsonl').trim().split('\n');
  const removed = await verifyChain([...lines.slice(0, 10), ...lines.slice(11)].join('\n'));
  assert.equal(removed.firstBroken, 10);
  assert.match(removed.records[10].reason, /removed or reordered/);
  const swapped = [...lines];
  [swapped[5], swapped[6]] = [swapped[6], swapped[5]];
  assert.equal((await verifyChain(swapped.join('\n'))).firstBroken, 5);
});

test('an unreadable line is a failure, not a crash', async () => {
  const lines = read('kill-switch.jsonl').trim().split('\n');
  const check = await verifyChain([...lines.slice(0, 3), '{not json', ...lines.slice(3)].join('\n'));
  assert.equal(check.firstBroken, 3);
  assert.match(check.records[3].reason, /not a readable/);
});
