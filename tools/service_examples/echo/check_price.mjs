// Local policy after signature and operation checks. All amounts in minor test units.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkPrice, checkReceipt } from './price.mjs';

const provider = 'shake256-512:' + 'a'.repeat(128);
const assets = new Map([['test:credit', 2], ['test:other', 2]]);
const money = (amount) => ({ asset_id: 'test:credit', exponent: 2, amount });
const payees = (amount) => [{ identity: provider, role: 'provider', amount }];
const quote = (amount) => ({
  rail: 'test-credit',
  record_keeper: provider,
  price: money(amount),
  terms: { retain_seconds: 86400, payees: payees(amount) },
});
const receipt = {
  rail: 'test-credit',
  revision: '1',
  previous: null,
  status: 'booked',
  charged: money('40'),
  returned: money('0'),
  still_chargeable: money('0'),
  payees: payees('40'),
};

test('the caller chooses the rail and a fixed cap before the request', () => {
  const accept = (q) => checkPrice(q, provider, assets, 'test-credit');
  accept(quote('1'));
  accept(quote('40'));
  assert.throws(() => accept(quote('41')), /exceeds 0.40 test credits/);
  for (const amount of ['0', '9'.repeat(38), '040', '-1', '0.40', '4e1', 40]) {
    assert.throws(() => accept(quote(amount)), assert.AssertionError);
  }
  const q = quote('40');
  assert.throws(() => checkPrice(q, provider, assets, 'none'), assert.AssertionError);
  for (const change of [
    { record_keeper: 'other' },
    { price: { ...q.price, exponent: 1 } },
    { price: { ...q.price, asset_id: 'test:other' } },
    { terms: { ...q.terms, retain_seconds: 86399 } },
    { terms: { ...q.terms, payees: payees('39') } },
  ]) assert.throws(() => accept({ ...q, ...change }), assert.AssertionError);
});

test('the first receipt seen may follow an earlier hold', () => {
  const q = quote('40');
  checkReceipt(q, receipt);
  const previous = 'shake256-512:' + 'b'.repeat(128);
  checkReceipt(q, { ...receipt, revision: '2', previous });
  for (const change of [
    { revision: '0' },
    { revision: '01' },
    { previous },
    { revision: '2' },
    { revision: '2', previous: 'unknown' },
  ]) assert.throws(() => checkReceipt(q, { ...receipt, ...change }), assert.AssertionError);
});

test('a paid result needs a matching receipt and no outstanding hold', () => {
  const q = quote('40');
  assert.throws(() => checkReceipt(q, null), assert.AssertionError);
  for (const change of [
    { rail: 'none' },
    { charged: money('41') },
    { charged: { ...receipt.charged, exponent: 3 } },
    { payees: payees('39') },
    { status: 'reversed' },
    { still_chargeable: money('1') },
    { returned: money('1') },
  ]) assert.throws(() => checkReceipt(q, { ...receipt, ...change }), assert.AssertionError);
});

test('a free echo can omit its receipt, but a supplied one must also have a valid link', () => {
  const q = { ...quote('0'), rail: 'none' };
  const free = { ...receipt, rail: 'none', charged: money('0'), payees: [] };
  checkReceipt(q, null);
  checkReceipt(q, free);
  assert.throws(() => checkReceipt(q, { ...free, revision: '2' }), assert.AssertionError);
});
