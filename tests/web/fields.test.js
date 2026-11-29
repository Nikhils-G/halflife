// A record's values as a person reads them: no JSON, even where the record holds JSON written as text.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { plain, words } from '../../src/halflife/web/js/components/fields.js';

test('values read as words, and tool arguments written as JSON text read as fields', () => {
  assert.equal(plain([{ name: 'read_source', args: '{"source_id": "ci-4471"}' }]), 'name: read_source · args: source id: ci-4471');
  assert.equal(plain('{not json'), '{not json');
  assert.equal(plain({ rolled: true, consumers: [] }), 'rolled: yes · consumers: none');
  assert.deepEqual([words('ms'), words('cost_inr'), words('proved_dead')], ['Took (ms)', 'Cost (₹)', 'Proved dead']);
});
