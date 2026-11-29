// The API boundary: every failure becomes a typed ApiError, and a write carries the header another site cannot send.
import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { api, ApiError, request } from '../../src/halflife/web/js/api.js';

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });
/** @param {number} status @param {unknown} body */
const answer = (status, body) => { globalThis.fetch = async () => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status }); };
/** @param {Promise<unknown>} promise @returns {Promise<ApiError>} */
const failure = async (promise) => { try { await promise; } catch (err) { assert.ok(err instanceof ApiError); return err; } throw new Error('did not fail'); };

test('each status maps to one kind, with the server\'s sentence kept', async () => {
  for (const [status, kind] of /** @type {const} */ ([[401, 'auth'], [403, 'auth'], [404, 'not_found'], [409, 'conflict'], [413, 'too_large'], [422, 'invalid'], [500, 'server'], [502, 'server']])) {
    answer(status, { detail: 'note: must not be empty' });
    const err = await failure(request('/v1/x'));
    assert.equal(err.kind, kind);
    assert.equal(err.status, status);
    assert.equal(err.detail, 'note: must not be empty');
  }
});

test('an error page that is not JSON still becomes a calm server error', async () => {
  answer(502, '<html>Bad gateway</html>');
  assert.equal((await failure(request('/v1/x'))).kind, 'server');
});

test('a 200 that is not JSON is a parse error, not a crash', async () => {
  answer(200, '<html>');
  assert.equal((await failure(request('/v1/x'))).kind, 'parse');
});

test('no connection is a network error; too slow is a timeout', async () => {
  globalThis.fetch = async () => { throw new TypeError('Failed to fetch'); };
  assert.equal((await failure(request('/v1/x'))).kind, 'network');
  globalThis.fetch = (_url, init) => new Promise((_resolve, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal?.reason)));
  assert.equal((await failure(request('/v1/x', { timeout: 10 }))).kind, 'timeout');
});

test('a caller that moved on gets its own abort back, not an error to show', async () => {
  globalThis.fetch = (_url, init) => new Promise((_resolve, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal?.reason)));
  const ctrl = new AbortController();
  const pending = request('/v1/x', { signal: ctrl.signal });
  ctrl.abort();
  await assert.rejects(pending, (err) => !(err instanceof ApiError));
});

test('a write sends JSON and the dashboard header; a read sends neither', async () => {
  /** @type {{url: string, init: RequestInit|undefined}[]} */
  const calls = [];
  globalThis.fetch = async (url, init) => { calls.push({ url: String(url), init }); return new Response('{}'); };
  await api.answer('orders db', 'rolled it by hand');
  await api.incidents({ severity: 'breach', limit: 5 });
  const [write, read] = calls;
  assert.equal(write.url, '/v1/escalations/orders%20db/answer');
  assert.equal(write.init?.method, 'POST');
  assert.deepEqual(write.init?.headers, { 'X-Halflife-Client': 'dashboard', 'Content-Type': 'application/json' });
  assert.equal(write.init?.body, '{"note":"rolled it by hand"}');
  assert.equal(read.url, '/v1/incidents?severity=breach&limit=5');
  assert.deepEqual(read.init?.headers, {});
});
