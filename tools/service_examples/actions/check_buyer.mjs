// Local choices and business checks, independent of the Python seller.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest, encode, first, id, now, signRecord } from '../echo/bytes.mjs';
import { Buyer, evidenceOf } from '../echo/exchange.mjs';
import { decision, reservation, status } from './buyer.mjs';

const order = {
  provider: 'shake256-512:' + 'a'.repeat(128),
  service: 'reserve-ride',
  request: { driver: 'pilot-7', pickup: 'library', seats: 2 },
  maximum: 325,
  allowConditional: true,
};

test('a direct order can omit the manifest, a listing names an exact one', () => {
  const manifest = 'shake256-512:' + 'b'.repeat(128);
  assert.equal(reservation(order).policy.manifest, undefined);
  assert.equal(reservation({ ...order, manifest }).policy.manifest, manifest);
  for (const bad of [undefined, null, '', 1, [manifest], manifest.slice(1), manifest.toUpperCase()]) {
    assert.throws(() => reservation({ ...order, manifest: bad }));
  }
  assert.throws(() => reservation({ ...order, manifest, url: 'unlisted' }));
});

test('customer actions name the saved booking and cannot perform a seller step', () => {
  const booking = 'a'.repeat(24);
  const choose = (service, fields) => decision(service, { booking }, { booking, ...fields });
  const change = choose('reserve-stay', { action: 'cancel' });
  assert.equal(change.service, 'manage-stay');
  assert.equal(change.policy.maximum, 0n);
  assert.deepEqual(JSON.parse(change.text), { booking, action: 'cancel' });
  const result = { booking, state: 'cancelled', proof: null };
  assert.deepEqual(change.policy.result(encode(result)), { decision: result });
  assert.throws(() => change.policy.result(encode({ ...result, state: 'reserved' })));
  assert.throws(() => decision('reserve-stay', null, { booking, action: 'cancel' }));
  assert.throws(() => choose('reserve-market', { action: 'ship' }));
  assert.throws(() => choose('reserve-stay', { action: 'check-out' }));
  assert.throws(() => choose('reserve-work', { action: 'grant-refund' }));
  assert.throws(() => choose('reserve-ride', { action: 'cancel', booking: 'b'.repeat(24) }));
  assert.throws(() => choose('reserve-ride', { action: 'cancel', proof: null }));
});

test('a work decision identifies the reviewed submission', () => {
  const booking = 'b'.repeat(24);
  const proof = '1'.repeat(64);
  const choice = { booking, proof, action: 'approve' };
  const choose = (change) => decision('reserve-work', { booking }, { ...choice, ...change });
  const { policy } = choose({});
  const result = { booking, proof, state: 'approved' };
  assert.deepEqual(policy.result(encode(result)), { decision: result });
  assert.throws(() => policy.result(encode({ ...result, proof: '2'.repeat(64) })));
  assert.throws(() => choose({ proof: undefined }));
  assert.throws(() => choose({ proof: 'approved' }));
});

test('only a signed refusal by the keeper for this exact purchase settles it without a receipt', () => {
  const owner = first('ml-dsa-65');
  const issuer = first('ml-dsa-65');
  const keeper = digest(issuer.identity);
  const { policy, service, text, rail } = reservation({ ...order, provider: keeper });
  const buyer = new Buyer(owner, keeper, service, Buffer.from(text), rail, policy);
  // Enter after the quote checks. The two processes may already have lost the reply to Accept.
  buyer.quote = { type: 'wwap.quote', version: 1, record_keeper: keeper };
  const accepted = buyer.signed('acceptance', {
    operation_key: id(), quote_digest: digest(buyer.quote), expires_at: now(60),
    max_total: { asset_id: 'test:credit', amount: '325', exponent: 2 },
  });
  const decision = {
    type: 'wwap.operation', version: 1, operation_id: id(), operation_key: accepted.operation_key,
    issuer: keeper, caller: buyer.caller, acceptance_digest: digest(accepted), state: 'refused',
    revision: '1', recorded_at: now(), answer_digest: null, receipt_digest: null, code: 'NO_CAPACITY',
  };
  function finish(fields = {}, extra = {}) {
    const operation = signRecord(issuer.privateKey, issuer.identity.keys[0], { ...decision, ...fields });
    return buyer.finish(accepted, {
      operation, answer: null, content: null, receipt: null,
      with: [], objects: [], evidence: evidenceOf(issuer.identity), ...extra,
    }, 'lookup');
  }
  const refused = finish();
  assert.equal(refused.state, 'refused');
  assert.equal(refused.charged, '0');
  assert.equal(refused.reservation, null);
  assert.deepEqual(finish({}, { with: [buyer.quote, accepted] }), refused);
  for (const fields of [
    { state: 'unknown' }, { state: 'failed' }, { state: 'ready' }, { state: 'accepted' },
    { operation_key: id() }, { acceptance_digest: digest(buyer.quote) }, { caller: keeper },
    { answer_digest: digest(buyer.quote) }, { receipt_digest: digest(accepted) },
  ]) assert.throws(() => finish(fields, { with: [buyer.quote, accepted] }));
  for (const extra of [
    { answer: {} }, { content: '' }, { receipt: {} }, { with: [accepted] },
    { with: [buyer.quote, { ...accepted, operation_key: id() }] },
    { operation: { ...decision, signatures: [] } },
  ]) assert.throws(() => finish({}, extra));
  buyer.quote.record_keeper = buyer.caller;
  assert.throws(() => finish());
});

test('the buyer allows a conditional offer and chooses an integer limit', () => {
  const { policy } = reservation(order);
  assert.equal(policy.maximum, 325n);
  assert.deepEqual(policy.quoteExtensions, ['subject-to-availability/1']);
  for (const change of [
    { allowConditional: false }, { maximum: '325' }, { maximum: 0 }, { maximum: 3.25 },
    { service: 'manage-ride' }, { request: [] }, { rail: 'other' },
  ]) {
    assert.throws(() => reservation({ ...order, ...change }));
  }
});

test('only the stated availability condition and one payee are understood', () => {
  const { policy } = reservation(order);
  const flag = 'subject-to-availability/1';
  const quote = { extensions: { [flag]: true }, terms: { payees: [{}] } };
  policy.checkQuote(quote);
  for (const extensions of [{}, { [flag]: false }, { [flag]: 1 }, { [flag]: true, other: true }]) {
    assert.throws(() => policy.checkQuote({ ...quote, extensions }));
  }
  assert.throws(() => policy.checkQuote({ ...quote, terms: { payees: [{}, {}] } }));
});

test('a signed response still has to describe the requested reservation', () => {
  const { policy } = reservation(order);
  const reply = { booking: '1'.repeat(24), state: 'booked', details: order.request };
  assert.deepEqual(policy.result(encode(reply)), { reservation: reply });
  for (const change of [
    { booking: '' }, { state: 'completed' }, { details: { ...order.request, seats: 1 } },
    { details: { ...order.request, pickup: 'office' } }, { extra: true },
  ]) {
    assert.throws(() => policy.result(encode({ ...reply, ...change })));
  }
});

test('a status read checks the service, booking, evidence and local refund state', () => {
  const id = '4'.repeat(24);
  const proof = 'a'.repeat(64);
  assert.throws(() => status('reserve-work', null));
  for (const [service, state, refund] of [
    ['ride', 'riding', 'none'],
    ['ride', 'completed', 'none'],
    ['stay', 'cancelled', 'due'],
    ['stay', 'occupied', 'none'],
    ['market', 'returned', 'confirmed'],
    ['work', 'disputed', 'none'],
  ]) {
    const read = status('reserve-' + service, { booking: id });
    assert.equal(read.service, 'status-' + service);
    assert.deepEqual(JSON.parse(read.text), { booking: id });
    assert.equal(read.policy.kind, 'answer');
    assert.equal(read.policy.maximum, 0n);
    const answer = { id, service, state, refund, proof: service === 'work' ? proof : null };
    const check = (changes) => read.policy.result(encode({ ...answer, ...changes }));
    assert.deepEqual(check({}), { status: answer });
    for (const bad of [
      { id: '7'.repeat(24) }, { service: 'other' }, { state: 'paid' },
      { proof: service === 'work' ? null : proof }, { amount: 100 },
      { refund: refund === 'none' ? 'confirmed' : 'none' },
    ]) assert.throws(() => check(bad));
  }
});

test('only a completed stay with a deposit needs a return at checkout', () => {
  const id = '5'.repeat(24);
  const read = (details, refund) => status('reserve-stay', { booking: id, details }).policy.result(
    encode({ id, service: 'stay', state: 'completed', proof: null, refund }));
  for (const refund of ['due', 'confirmed']) {
    assert.equal(read({ deposit_units: 100 }, refund).status.refund, refund);
    assert.throws(() => read({}, refund));
  }
  assert.throws(() => read({ deposit_units: 100 }, 'none'));
  assert.equal(read({}, 'none').status.refund, 'none');
});
