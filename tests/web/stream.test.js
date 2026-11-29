// The live connection: its state is always known, and a reconnect asks only for what it missed.
import assert from 'node:assert/strict';
import { afterEach, beforeEach, mock, test } from 'node:test';
import { connect } from '../../src/halflife/web/js/stream.js';

/** @type {FakeSource[]} */
let sources = [];
class FakeSource {
  /** @param {string} url */
  constructor(url) { this.url = url; this.closed = false; sources.push(this); }
  /** @type {(() => void)|null} */ onopen = null;
  /** @type {((m: {data: string}) => void)|null} */ onmessage = null;
  /** @type {(() => void)|null} */ onerror = null;
  close() { this.closed = true; }
}

beforeEach(() => { sources = []; /** @type {any} */ (globalThis).EventSource = FakeSource; mock.timers.enable({ apis: ['setTimeout'] }); mock.method(console, 'error', () => {}); });
afterEach(() => { mock.timers.reset(); delete /** @type {any} */ (globalThis).EventSource; });

/** @returns {any} */
const fakeStore = () => {
  /** @type {any[]} */
  const got = [];
  const store = { model: { lastId: '' }, got, dispatch(/** @type {any} */ e) { got.push(e); store.model.lastId = `${e.run}:${e.seq}`; } };
  return store;
};

test('connecting, live, then a reconnect that resumes after the last event', () => {
  const store = fakeStore();
  /** @type {string[]} */
  const states = [];
  const stop = connect(store, (s) => states.push(s));
  assert.equal(sources[0].url, '/stream');
  sources[0].onopen?.();
  sources[0].onmessage?.({ data: JSON.stringify({ run: 'watch-1', seq: 41, type: 'tool.done', data: {} }) });
  sources[0].onmessage?.({ data: 'not json' }); // one unreadable event never breaks the stream
  assert.equal(store.got.length, 1);

  sources[0].onerror?.();
  assert.equal(sources[0].closed, true);
  assert.equal(sources.length, 1); // it waits before trying again
  mock.timers.tick(1000);
  assert.equal(sources[1].url, '/stream?after=watch-1%3A41');
  sources[1].onopen?.();
  assert.deepEqual(states, ['connecting', 'live', 'reconnecting', 'reconnecting', 'live']);

  stop();
  assert.equal(sources[1].closed, true);
});

test('repeated failures back off, up to 15 seconds', () => {
  connect(fakeStore(), () => {});
  for (let i = 0; i < 8; i++) { sources.at(-1)?.onerror?.(); mock.timers.tick(15000); }
  assert.equal(sources.length, 9);
  sources.at(-1)?.onerror?.();
  mock.timers.tick(14999);
  assert.equal(sources.length, 9);
  mock.timers.tick(1);
  assert.equal(sources.length, 10);
});
