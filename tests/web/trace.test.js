// The agent view reads the committed traces: runs, steps matched to the calls they asked for, the timeline and
// one plain line per record, with nothing a person can't read.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { category, parse, runs, runTitle, stats, steps, summaries, timeline } from '../../src/halflife/web/js/trace.js';

const TRACES = new URL('../../traces/', import.meta.url);
/** @param {string} name */
const load = (name) => parse(readFileSync(new URL(name, TRACES), 'utf8'));
const BAD = /undefined|\[object Object\]|NaN/;

test('the full story splits into its four runs, each with a title', () => {
  const r = runs(load('demo-full-story.jsonl'));
  assert.deepEqual(r.map(runTitle), ['orders-db@v1 leaked in ci-4471', 'New item ticket-208', 'orders-cache@v1 leaked in ticket-207', 'orders-db@v2 leaked in chat-733']);
});

for (const name of readdirSync(TRACES).filter((f) => f.endsWith('.jsonl'))) {
  test(`${name}: every step's calls are the ones the model asked for, in order`, () => {
    for (const run of runs(load(name))) {
      const { steps: list, trigger } = steps(run);
      const responses = run.filter((e) => e.type === 'llm.response');
      assert.equal(list.length, responses.length);
      assert.ok(trigger.length > 0);
      list.forEach((s, i) => {
        const asked = (responses[i].data.tool_calls || []).map((/** @type {any} */ c) => c.name);
        assert.deepEqual(s.calls.filter((c) => !c.byCode).map((c) => c.tool), asked, `${name} step ${s.n}`);
        for (const c of s.calls) {
          assert.doesNotMatch(c.phrase.text, BAD, c.phrase.text);
          if (!c.unmatched && c.endType !== '') assert.ok(c.t1 !== null);
        }
        assert.doesNotMatch(s.told + s.content + s.reasoning, BAD);
      });
      const t = timeline(run);
      assert.equal(t.spans.filter((x) => x.kind === 'model').length, responses.length);
      assert.equal(t.spans.filter((x) => x.lane === 'tool').length, run.filter((e) => e.type === 'tool.pending').length);
      for (const sp of t.spans) assert.ok(sp.t1 >= sp.t0);
    }
    const lines = summaries(load(name));
    for (const l of lines) assert.doesNotMatch(l, /undefined|\[object Object\]|NaN|⟦/, l); // and no raw label markers
  });
}

test('the first run of the full story in numbers', () => {
  const [first] = runs(load('demo-full-story.jsonl'));
  const s = stats(first);
  assert.deepEqual([s.steps, s.actions, s.refusals, s.retries, s.fallbacks], [12, 12, 0, 0, 0]);
  assert.equal(s.cost, 0.7136);
  const { steps: list, finish, after } = steps(first);
  const revoke = list.flatMap((x) => x.calls).find((c) => c.tool === 'revoke');
  assert.match(revoke?.phrase.text || '', /orders-db@v1 revoked; a login with it is refused; external-1 cut off/);
  assert.ok(list.flatMap((x) => x.calls).filter((c) => c.tool === 'roll_consumer').every((c) => c.soaks.length > 0 && c.soaks.every(Boolean)));
  assert.match(finish, /leak was real/);
  assert.ok(after.some((a) => /INC-001, severity BREACH/.test(a)));
});

test('retries, the fallback model and a refusal show up where they happened', () => {
  const [run] = runs(load('fault-fallback-revoke-blocked.jsonl'));
  const { steps: list } = steps(run);
  const notes = list.flatMap((s) => s.notes);
  assert.ok(notes.some((n) => /attempt 1/.test(n)) && notes.some((n) => /backup model/.test(n)));
  const refused = list.flatMap((s) => s.calls).find((c) => c.verdict?.rule === 'revoke.old_key_still_in_use' || /Refused/.test(c.phrase.text));
  assert.ok(refused, 'the refused revoke is on a step');
  assert.equal(stats(run).fallbacks, 1);
});

test('a stop cancels the call in flight, and the records say so', () => {
  const [run] = runs(load('kill-switch.jsonl'));
  const calls = steps(run).steps.flatMap((s) => s.calls);
  assert.ok(calls.some((c) => c.endType === 'cancelled'));
  assert.ok(steps(run).after.some((a) => /Stop pressed/.test(a)));
});

test('records fall into the families the audit log filters by', () => {
  assert.deepEqual(['trigger', 'llm.response', 'tool.done', 'soak.check', 'policy.decision', 'verify.passed', 'incident.filed', 'oncall.paged', 'run.finish', 'kill.engaged']
    .map(category), ['alert', 'model', 'tool', 'tool', 'policy', 'policy', 'incident', 'incident', 'system', 'system']);
});
