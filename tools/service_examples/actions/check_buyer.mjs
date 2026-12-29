// Local choices and business checks, independent of the Python seller.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encode } from '../echo/bytes.mjs';
import { reservation } from './buyer.mjs';

const order = {
  provider: 'shake256-512:' + 'a'.repeat(128),
  service: 'reserve-ride',
  request: { driver: 'pilot-7', pickup: 'library', seats: 2 },
  maximum: 325,
  allowConditional: true,
};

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
