import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest, first, id, raw, signRecord } from './bytes.mjs';
import { Buyer, evidenceOf } from './exchange.mjs';
import { convert, periodError, requestError } from './offer.mjs';

const at = '2028-02-29T10:00:00Z';
const end = '2028-02-29T10:30:00Z';

test('only a start gets five minutes and the end instant is excluded', () => {
  const q = { type: 'wwap.quote', issued_at: at, expires_at: end };
  assert.equal(periodError(q, '2028-02-29T09:54:59Z'), 'NOT_CURRENT');
  assert.equal(periodError(q, '2028-02-29T09:55:00Z'), null);
  assert.equal(periodError(q, '2028-02-29T10:29:59Z'), null);
  assert.equal(periodError(q, end), 'QUOTE_EXPIRED');
  assert.equal(periodError({ ...q, type: 'wwap.request' }, end), 'NOT_CURRENT');
  for (const issued_at of [end, '0000-01-01T00:00:00Z', '2027-02-29T10:00:00Z', at.replace('Z', '.010Z')]) {
    assert.equal(periodError({ ...q, issued_at }, at), 'MALFORMED');
  }
  assert.equal(periodError({ ...q, expires_at: '2028-05-29T10:00:00Z' }, at, 90), null);
  assert.equal(periodError({ ...q, expires_at: '2028-05-29T10:00:01Z' }, at, 90), 'MALFORMED');
});

test('a free service, a free-only request and an open choice of payment differ', () => {
  const bytes = Buffer.from('a');
  const none = { rail: 'none', record_keeper: 'seller' };
  const paid = { rail: 'clearing', record_keeper: 'bank' };
  const service = { service_id: 'echo', kind: 'answer', input_types: ['text/plain'], rights: ['read'] };
  const manifest = { issuer: 'seller', assets: [], services: [service], payment: [none, paid], profiles: [] };
  const check = (payment, free = false) => requestError(manifest, {
    audience: 'seller', service_id: 'echo', issued_at: at, expires_at: end, payment,
    input: { media_type: 'text/plain', size: '1', digest: raw(bytes) },
    usage: ['read'], required_profiles: [], optional_profiles: [],
  }, bytes, at, free);
  assert.equal(check([]), null);
  assert.equal(check([none]), 'NOT_AVAILABLE');
  assert.equal(check([none], true), null);
  assert.equal(check([none, { ...paid, record_keeper: 'other' }]), 'NOT_AVAILABLE');
  assert.equal(check([none, paid]), null);
  manifest.payment = [none];
  assert.equal(check([paid]), null);
});

test('the bridge changes units only when every digit fits exactly', () => {
  const large = '9'.repeat(38);
  assert.equal(convert(large, 30, 30), large);
  assert.equal(convert('0', 0, 30), '0');
  assert.equal(convert('7' + '0'.repeat(30), 30, 0), '7');
  assert.equal(convert('1', 0, 30), '1' + '0'.repeat(30));
  assert.deepEqual(convert(large, 29, 30), { error: 'ASSET_MISMATCH' });
  assert.deepEqual(convert('1', 30, 29), { error: 'ASSET_MISMATCH' });
  assert.deepEqual(convert('01', 0, 0), { error: 'MALFORMED' });
});

test('the live buyer checks a delegated quote by its own period', () => {
  const seller = first(), desk = first();
  const issuer = digest(seller.identity);
  const buyer = new Buyer(first(), issuer, 'echo', Buffer.from('a'));
  buyer.media = 'text/plain';
  buyer.assets = new Map([['test:credit', 2]]);
  const request = buyer.ask();
  const start = Date.parse(request.record.expires_at) - 1000;
  const time = (seconds) => new Date(start + seconds * 1000).toISOString().replace('.000Z', 'Z');
  const grant = signRecord(seller.privateKey, seller.identity.keys[0], {
    type: 'wwap.delegation', version: 1, delegation_id: id(), identity: issuer,
    identity_sequence: '0', key: desk.identity.keys[0], purposes: ['offer'], limits: [],
    not_before: time(0), expires_at: time(900),
  });
  const record = signRecord(desk.privateKey, desk.identity.keys[0], {
    type: 'wwap.quote', version: 1, quote_id: id(), issuer, caller: buyer.caller, service_id: 'echo',
    request_digest: digest(request.record), issued_at: time(0), expires_at: time(600),
    rail: 'none', record_keeper: issuer, price: { asset_id: 'test:credit', exponent: 2, amount: '0' },
    terms: { rights: ['read'], refund: 'full-if-undelivered', deliver_within_seconds: 60,
      retain_seconds: 86400, payees: [], documents: [] },
    selected_profiles: [],
  });
  const evidence = { ...evidenceOf(seller.identity), delegations: [grant] };
  const terms = (offset) => buyer.terms(request, { record, evidence, with: [], objects: [] }, time(offset));
  assert.throws(() => terms(-301));
  assert.equal(terms(-300), record);
  assert.equal(terms(599), record);
  assert.throws(() => terms(600), /QUOTE_EXPIRED/);
});
