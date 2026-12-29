// Field comparisons for Core WIR-055, after signature checks.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest, hash, payload } from './bytes.mjs';
import { comparePage } from './lists.mjs';

const question = { caller: 'buyer', audience: 'keeper', nonce: 'first', after: null };
const page = {
  caller: 'buyer', issuer: 'keeper', nonce: 'first', recorded_at: '2026-12-20T10:02:00Z',
  identity_sequence: '9007199254740992', operations: [], other: [], revocations: [], more: false,
};
const purchase = { caller: 'buyer', provider: 'shop', record_keeper: 'keeper', order_digest: null };
const mismatch = { error: 'BINDING_MISMATCH' };

test('continue from the greatest name across both arrays', () => {
  const first = { ...page, operations: [{ ...purchase, acceptance_digest: 'c' }], other: [{ digest: 'b' }], more: true };
  const result = comparePage(question, first, '0', []);
  assert.deepEqual(result, { change_applied: true, ask_after: 'c' });
  const next = { ...question, nonce: 'second', after: result.ask_after };
  const second = { ...page, nonce: 'second', other: [{ digest: 'd' }], more: true };
  assert.deepEqual(comparePage(next, second, '0', []), { change_applied: true, ask_after: 'd' });
  assert.deepEqual(comparePage(next, { ...second, other: [{ digest: 'c' }] }, '0', []), mismatch);
  assert.deepEqual(comparePage(next, { ...second, other: [] }, '0', []), mismatch);
  assert.deepEqual(comparePage(next, first, '0', []), mismatch);
});

test('a list can advance before the issuer has the required keys', () => {
  const report = { ...page, more: true, other: [{ digest: 'd' }] };
  assert.deepEqual(comparePage(question, report, '9007199254740993', []), { change_applied: false, ask_after: 'd' });
});

test('one page can name the same revocation twice without confirming another one', () => {
  const revoked = { type: 'wwap.revocation', version: 1, effective_at: page.recorded_at, delegation_ids: ['first'] };
  const second = { ...revoked, delegation_ids: ['second'] };
  const other = (r) => hash(payload(r), 'test-shake256-512');
  const report = { ...page, revocations: [digest(revoked), other(revoked)] };
  assert.equal(comparePage(question, report, '0', [revoked, second], other).change_applied, false);
  const both = { ...page, revocations: [digest(revoked), other(second)] };
  assert.equal(comparePage(question, both, '0', [revoked, second], other).change_applied, true);
  const earlier = { ...both, recorded_at: '2026-12-20T10:01:59Z' };
  assert.equal(comparePage(question, earlier, '0', [revoked, second], other).change_applied, false);
});
