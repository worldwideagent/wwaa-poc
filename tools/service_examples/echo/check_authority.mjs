// Fresh records exercise the reader without importing the SDK or fixed examples.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest, first, id, raw, signRecord } from './bytes.mjs';
import { identity } from './identity.mjs';
import { manifest, signer } from './authority.mjs';

const at = '2028-04-05T10:00:00Z';
const until = '2028-04-05T11:00:00Z';
const earlier = '2028-04-05T09:00:00Z';
const ok = { accepted: true };
function account(suite = 'ml-dsa-65') {
  const { identity, privateKey } = first(suite);
  const [key] = identity.keys;
  const sign = (r) => signRecord(privateKey, key, r);
  return { key, sign, start: sign({ ...identity, issued_at: earlier }) };
}

function rotate() {
  const a = account('slh-dsa-shake-128f'), b = account();
  const keys = [b.key], threshold = 1;
  const keys_digest = digest({ type: 'wwap.key-set', version: 1, keys, threshold });
  const start = a.sign({ ...a.start, next: { keys_digest, threshold } });
  const name = digest(start);
  function change(issued_at) {
    const r = { ...start, identity: name, previous: name, sequence: '1', next: null, keys, issued_at };
    return { ...r, signatures: [...a.sign(r).signatures, ...b.sign(r).signatures] };
  }
  return { start, name, next: change(at), other: change(earlier), a, b };
}

test('each generation signs the handover and only one history can be current', () => {
  const { start, next, other, name, b } = rotate();
  const read = (opts) => identity({ identity_records: ['start', 'next'], ...opts }, { start, next, other });
  const result = { identity: name, sequence: '1', threshold: 1, key_ids: [b.key.key_id] };
  assert.deepEqual(read(), result);
  assert.deepEqual(read({ confirmed: ['start', 'next'], identity_records: ['start'] }), result);
  assert.deepEqual(read({ confirmed: ['start', 'other'] }), { error: 'IDENTITY_FORKED' });
  const retired = [start.keys[0].suite];
  assert.deepEqual(read({ retired }), { error: 'UNSUPPORTED_SUITE' });
  assert.deepEqual(read({ retired, recorded: ['next'] }), result);
});

function lookup(caller) {
  return { type: 'wwap.lookup', version: 1, caller, audience: raw(Buffer.from('desk')),
    nonce: id(), operation_key: id(), acceptance_digest: raw(Buffer.from('order')), issued_at: at };
}
test('a signed lookup first seen after the handover needs the new keys', () => {
  const { start, next, name, a, b } = rotate();
  const query = lookup(name);
  const old = a.sign(query), recent = b.sign(query);
  assert.equal(digest(old), digest(recent));
  const read = (record, noted) => signer({ expected_type: query.type, at, record, noted,
    held: { identity_records: ['start', 'next'] }, evidence: { identity_records: ['start'] } },
  { start, next, old, recent });
  assert.deepEqual(read('old'), { error: 'SIGNATURE_INVALID' });
  assert.deepEqual(read('old', { record: 'old', identity_sequence: '0' }), ok);
  assert.deepEqual(read('recent'), ok);
});

test('revocation already held by the reader takes effect at its own boundary', () => {
  const owner = account(), worker = account();
  const name = digest(owner.start);
  const grant = owner.sign({ type: 'wwap.delegation', version: 1, identity: name, identity_sequence: '0',
    delegation_id: id(), key: worker.key, purposes: ['ask'], limits: [], not_before: earlier, expires_at: until });
  const revocation = owner.sign({ type: 'wwap.revocation', version: 1, identity: name, identity_sequence: '0',
    delegation_ids: [grant.delegation_id], reason: 'End of shift', effective_at: at });
  const query = worker.sign(lookup(name));
  const read = (when) => signer({ expected_type: query.type, record: 'query', at: when,
    held: { identity_records: ['owner'], revocations: ['revocation'] }, evidence: { delegations: ['grant'] } },
  { owner: owner.start, grant, revocation, query });
  assert.deepEqual(read('2028-04-05T09:59:59Z'), ok);
  assert.deepEqual(read(at), { error: 'NOT_AUTHORIZED' });
  assert.deepEqual(read(until), { error: 'NOT_CURRENT' });
});

test('a public offer can be repeated, advanced or contradicted', () => {
  const { start, key, sign } = account();
  const issuer = digest(start);
  const listing = sign({ type: 'wwap.manifest', version: 1, issuer,
    identity_records: [start], delegations: [], revocations: [], revision: '2', issued_at: earlier, expires_at: until,
    profiles: ['wwap:provider/1'], suites: [key.suite], endpoints: { https: ['https://counter.example'] },
    services: [{ service_id: 'estimate', kind: 'answer', title: 'Estimate', description: 'Estimate the distance',
      input_types: ['text/plain'], output_types: ['text/plain'], rights: ['read'] }],
    limits: { max_body_bytes: '1048576', max_operation_seconds: 60 }, assets: [],
    payment: [{ rail: 'none', record_keeper: issuer }] });
  const read = (change) => manifest({ manifest: 'candidate', held: 'listing', at },
    { listing, candidate: sign({ ...listing, ...change }) });
  const current = { identity: issuer, sequence: '0' };
  assert.deepEqual(read({}), current);
  assert.deepEqual(read({ revision: '3' }), current);
  assert.deepEqual(read({ revision: '1' }), { error: 'NOT_CURRENT' });
  assert.deepEqual(read({ issued_at: at }), { error: 'NOT_CURRENT' });
});
