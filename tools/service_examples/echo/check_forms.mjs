// Test the boundaries between a message, a record and the use of a record.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkBody } from './bodies.mjs';
import { form } from './forms.mjs';
import { raw } from './bytes.mjs';

const name = (s) => raw(Buffer.from(s));
const note = 'urn:example:note/1';
const lookup = {
  type: 'wwap.lookup', version: 1, operation_key: 'order', caller: name('buyer'), audience: name('seller'),
  acceptance_digest: name('purchase'), nonce: 'n', issued_at: '2028-02-29T08:00:00Z',
  signatures: [{ key_id: 'k' + '0'.repeat(32), suite: 'urn:example:placeholder/1', value: 'YQ' }],
};
const read = (change, options) => form({ expected_type: lookup.type, record: { ...lookup, ...change }, ...options });
const accepted = { accepted: true };
const malformed = { error: 'MALFORMED' };

test('the lookup message can be well formed while its record has the wrong type', () => {
  const record = { ...lookup, type: 'wwap.close' };
  const evidence = { identity_records: [], delegations: [], revocations: [] };
  assert.deepEqual(checkBody({ operation: 'lookup', reply: false, body: { record, evidence } }), { body: 'success' });
  assert.deepEqual(read(record), { error: 'BINDING_MISMATCH' });
  assert.deepEqual(read({ version: 2 }), { error: 'UNSUPPORTED_RECORD' });
  assert.deepEqual(read({ version: 0 }), malformed);
});

test('dates, signature spelling and digest names still matter before verifying a signature', () => {
  assert.deepEqual(read({}), accepted);
  assert.deepEqual(read({ issued_at: '2027-02-29T08:00:00Z' }), malformed);
  assert.deepEqual(read({ signatures: [{ ...lookup.signatures[0], value: 'YQ==' }] }), malformed);
  assert.deepEqual(read({ caller: 'future-512:' + 'a'.repeat(128) }), { error: 'UNSUPPORTED_SUITE' });
  assert.deepEqual(read({ caller: lookup.caller.slice(0, -2) }), malformed);
});

test('unknown extension values are opaque, and a critical name needs its matching definition', () => {
  const opaque = { extensions: { [note]: { issued_at: 'a local note', arbitrary: [1, 2] } } };
  assert.deepEqual(read(opaque), accepted);
  const critical_extensions = [note];
  for (const change of [{}, opaque]) {
    assert.deepEqual(read({ ...change, critical_extensions }), { error: 'UNSUPPORTED_CRITICAL' });
  }
  const rule = { replaces: ['WIR-034'], definition: name('one set of terms') };
  const request = { extensions: { [note]: rule }, critical_extensions };
  assert.deepEqual(read(request, { implements: request.extensions }), accepted);
  const other = { ...rule, definition: name('different terms') };
  assert.deepEqual(read(request, { implements: { [note]: other } }), malformed);
});

test('the expanded record fits at exactly 262144 bytes', () => {
  const change = { extensions: { [note]: '~' } };
  const filled = (size) => read(change, { fill: { replace: '~', size } });
  assert.deepEqual(filled(262144), accepted);
  assert.deepEqual(filled(262145), { error: 'TOO_LARGE' });
});
