// One helper words every failure: calm when the person cannot fix it, specific when they can, never technical.
import assert from 'node:assert/strict';
import { beforeEach, mock, test } from 'node:test';
import { ApiError } from '../../src/halflife/web/js/api.js';
import { describe } from '../../src/halflife/web/js/errors.js';

beforeEach(() => { mock.method(console, 'error', () => {}); });

test('what the person cannot fix is calm and offers a retry', () => {
  for (const err of [new ApiError('network', 0, 'TypeError: Failed to fetch'), new ApiError('timeout', 0, ''), new ApiError('server', 500, 'Traceback (most recent call last)'), new Error('x is not a function')]) {
    const d = describe(err, 'the incidents');
    assert.equal(d.retry, true);
    assert.doesNotMatch(d.title + d.body, /TypeError|Traceback|fetch|500|function|undefined/);
  }
});

test('what the person can act on stays specific', () => {
  assert.equal(describe(new ApiError('auth', 401, '')).action, 'token');
  assert.equal(describe(new ApiError('invalid', 422, 'note: must not be empty')).body, 'note: must not be empty');
  assert.equal(describe(new ApiError('conflict', 409, '')).retry, false);
  assert.equal(describe(new ApiError('not_found', 404, '')).retry, false);
});

test('the technical detail goes to the console', () => {
  const err = new ApiError('server', 500, 'boom');
  describe(err, 'the keys');
  const calls = /** @type {import('node:test').Mock<typeof console.error>} */ (console.error).mock.calls;
  assert.deepEqual(calls.at(-1)?.arguments, ['[halflife]', 'the keys', err]);
});
