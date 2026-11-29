import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ago, list, money, plural, secs } from '../../src/halflife/web/js/format.js';

const plain = (/** @type {string} */ s) => s.replaceAll(' ', ' ');

test('relative time', () => {
  assert.equal(ago(1000, 1010), 'just now');
  assert.equal(ago(1000, 1000 + 5 * 60), '5 min ago');
  assert.equal(ago(1000, 1000 + 3 * 3600), '3 h ago');
  assert.equal(ago(2000, 1000), 'just now'); // a clock a little ahead never shows a negative time
});

test('durations read at a glance', () => {
  assert.equal(secs(null), '–');
  assert.equal(plain(secs(0)), '0 s');
  assert.equal(plain(secs(21)), '21 s');
  assert.equal(plain(secs(134)), '2 min 14 s');
  assert.equal(plain(secs(7260)), '2 h 1 min');
});

test('lists, counts and money', () => {
  assert.equal(list([]), '');
  assert.equal(list(['a']), 'a');
  assert.equal(list(['a', 'b', 'c']), 'a, b and c');
  assert.equal(plural(1, 'record'), '1 record');
  assert.equal(plural(0, 'breach', 'breaches'), '0 breaches');
  assert.equal(money(0.7), '₹0.70');
});
