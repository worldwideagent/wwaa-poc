// Local policy after signature and operation checks. All amounts in minor test units.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest } from './bytes.mjs';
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
const answer = { type: 'wwap.answer', version: 1 };
const receipt = {
  answer_digest: digest(answer),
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
  assert.throws(() => accept(quote('41')), /price exceeds local limit/);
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
  checkReceipt(q, receipt, answer);
  const previous = 'shake256-512:' + 'b'.repeat(128);
  checkReceipt(q, { ...receipt, revision: '2', previous }, answer);
  for (const change of [
    { revision: '0' },
    { revision: '01' },
    { previous },
    { revision: '2' },
    { revision: '2', previous: 'unknown' },
  ]) assert.throws(() => checkReceipt(q, { ...receipt, ...change }, answer), assert.AssertionError);
});

test('a paid result needs a matching receipt and no outstanding hold', () => {
  const q = quote('40');
  assert.throws(() => checkReceipt(q, null, answer), assert.AssertionError);
  for (const change of [
    { answer_digest: null },
    { answer_digest: provider },
    { rail: 'none' },
    { charged: money('41') },
    { charged: { ...receipt.charged, exponent: 3 } },
    { payees: payees('39') },
    { status: 'reversed' },
    { still_chargeable: money('1') },
    { returned: money('40') },
    { returned: money('41'), status: 'reversed' },
    { returned: money('1'), status: 'reversed' },
    { returned: money('01') },
    { returned: money('-1') },
    { returned: money(1) },
    { returned: { ...money('1'), exponent: 3 } },
  ]) assert.throws(() => checkReceipt(q, { ...receipt, ...change }, answer), assert.AssertionError);
});

test('the first receipt seen can already show a partial or full return', () => {
  const q = quote('40');
  checkReceipt(q, { ...receipt, returned: money('1') }, answer);
  checkReceipt(q, { ...receipt, returned: money('40'), status: 'reversed' }, answer);
});

const reduced = (...amounts) => ({
  ...answer, critical_extensions: ['charge/1'], extensions: { 'charge/1': amounts },
});

test('a release and an accepted zero charge have different evidence', () => {
  const q = quote('40');
  const result = reduced('0');
  const zero = { ...receipt, answer_digest: digest(result), charged: money('0'), payees: [] };
  checkReceipt(q, zero, result);
  checkReceipt(q, { ...zero, payees: payees('0') }, result);
  for (const answer_digest of [null, digest(answer)]) {
    assert.throws(() => checkReceipt(q, { ...zero, answer_digest }, result), assert.AssertionError);
  }
  assert.throws(() => checkReceipt(q, { ...receipt, answer_digest: digest(result) }, result), assert.AssertionError);
});

test('charge/1 follows the payees of the quote and cannot raise the price', () => {
  const q = quote('40');
  const result = reduced('15');
  const lower = { ...receipt, answer_digest: digest(result), charged: money('15'), payees: payees('15') };
  checkReceipt(q, lower, result);
  checkReceipt(q, { ...lower, payees: [...payees('8'), ...payees('7')] }, result);
  for (const payees of [[], [{ ...lower.payees[0], role: 'other' }], [...lower.payees, ...lower.payees]]) {
    assert.throws(() => checkReceipt(q, { ...lower, payees }, result), assert.AssertionError);
  }
  for (const invalid of [
    reduced(), reduced('15', '0'), reduced(15), reduced('015'), reduced('-1'), reduced('41'),
    { ...result, critical_extensions: [] }, { ...answer, critical_extensions: ['charge/1'] },
  ]) {
    const row = { ...lower, answer_digest: digest(invalid) };
    assert.throws(() => checkReceipt(q, row, invalid), assert.AssertionError);
  }
});

test('an unused source cannot receive the provider share even when the total agrees', () => {
  const q = quote('40');
  const source = { identity: provider, role: 'source', amount: '25' };
  q.terms.payees = [...payees('15'), source];
  checkPrice(q, provider, assets, 'test-credit');
  const result = reduced('15', '0');
  const paid = { ...receipt, answer_digest: digest(result), charged: money('15'), payees: payees('15') };
  checkReceipt(q, paid, result);
  const wrong = [{ ...source, amount: '15' }];
  assert.throws(() => checkReceipt(q, { ...paid, payees: wrong }, result), assert.AssertionError);
  assert.throws(() => checkReceipt(q, paid, reduced('0', '15')), assert.AssertionError);
  const raised = reduced('16', '0');
  assert.throws(() => checkReceipt(q, {
    ...paid, answer_digest: digest(raised), charged: money('16'), payees: payees('16'),
  }, raised), assert.AssertionError);
});

test('a free echo can omit its receipt, but a supplied one must also have a valid link', () => {
  const q = { ...quote('0'), rail: 'none' };
  const free = { ...receipt, rail: 'none', charged: money('0'), payees: [] };
  checkReceipt(q, null, answer);
  checkReceipt(q, free, answer);
  checkReceipt(q, { ...free, answer_digest: null }, answer);
  assert.throws(() => checkReceipt(q, { ...free, revision: '2' }, answer), assert.AssertionError);
});
