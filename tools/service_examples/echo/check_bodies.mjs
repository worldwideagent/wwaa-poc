// Short records here. The caller separately checks identity, signatures and payment.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkBody } from './bodies.mjs';
import { raw } from './bytes.mjs';

const evidence = { identity_records: [], delegations: [], revocations: [] };
const read = (operation, body, reply = true) => checkBody({ operation, body, reply });
const success = { body: 'success' };
const malformed = { error: 'MALFORMED' };
const mismatch = { error: 'BINDING_MISMATCH' };

test('a refusal can arrive before the provider holds the acceptance', () => {
  const refusal = {
    operation: { state: 'refused', answer_digest: null }, answer: null, content: null,
    receipt: null, with: [], objects: [], evidence,
  };
  assert.deepEqual(read('lookup', refusal), success);
  assert.deepEqual(read('lookup', { ...refusal, operation: null }), malformed);
  assert.deepEqual(read('lookup', { ...refusal, answer: {} }), mismatch);
  assert.deepEqual(read('lookup', { ...refusal, content: '' }), mismatch);
  assert.deepEqual(read('lookup', { ...refusal, title: 'No place' }), malformed);
  assert.deepEqual(read('close', { ...refusal, answer: {} }), malformed);
});

test('a named file can travel separately on Submit and must travel with the quote', () => {
  const file = Buffer.from('terms');
  const content = { digest: raw(file), media_type: 'text/plain', size: String(file.length) };
  const record = { terms: { documents: [{ title: 'Terms', content }] } };
  const empty = { record, with: [], objects: [], evidence };
  assert.deepEqual(read('submit', empty, false), success);
  assert.deepEqual(read('quote', empty), mismatch);
  const text = file.toString('base64url');
  const offer = { ...empty, objects: [text] };
  assert.deepEqual(read('quote', offer), success);
  assert.deepEqual(read('quote', { ...offer, objects: [text, text] }), malformed);
  assert.deepEqual(read('submit', { ...offer, record: { title: content.digest } }, false), mismatch);
  assert.deepEqual(read('quote', { ...offer, objects: [text + '='] }), malformed);
});

test('an error code is a hint and a signed operation is a separate object', () => {
  const issue = { type: 'about:blank', title: 'Wait', status: 503, code: 'BUSY', other: 'text' };
  assert.deepEqual(read('accept', issue), { body: 'error', code: 'BUSY' });
  assert.deepEqual(read('accept', { ...issue, code: 'FUTURE' }), { body: 'error', code: null });
  assert.deepEqual(read('accept', { ...issue, provider_time: '2026-02-29T00:00:00Z' }), malformed);
  assert.deepEqual(read('accept', { ...issue, status: 200 }), malformed);
  assert.deepEqual(read('accept', { ...issue, missing: ['b', 'a'] }), malformed);
  assert.deepEqual(read('accept', { ...issue, retry_after_seconds: -1 }), malformed);
});
