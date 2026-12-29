import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest } from './bytes.mjs';
import { keeper } from './keeper.mjs';
import { provider } from './provider.mjs';

// Only the fields needed after verification. These are bookkeeping exercises.
const at = (n) => new Date(Date.UTC(2028, 1, 28, 23, 59, 0) + 1000 * n).toISOString().replace('.000Z', 'Z');
const money = (amount) => ({ asset_id: 'test:credit', exponent: 2, amount });
const price = '9007199254740993';
const payees = [{ identity: 'desk', role: 'provider', amount: '9007199254740992' },
  { identity: 'helper', role: 'source', amount: '1' }];
const step = (action, when, fields = {}) => ({ do: action, at: at(when), ...fields });
const buy = (when) => step('accept', when, { acceptance: 'purchase', delegation: null });
const reserve = step('reserve', 10, { acceptance: 'purchase' });
const charge = (when) => step('charge', when, { acceptance: 'purchase', answer: 'answer' });
const read = step('open_operations', 100, { record: 'list' });

function run(decide, steps, amounts = ['0', '1'], prepare = () => {}) {
  const record_keeper = decide === provider ? 'desk' : 'bank';
  const quote = { type: 'wwap.quote', version: 1, issuer: 'desk', caller: 'buyer', record_keeper,
    price: money(price), issued_at: at(1), expires_at: at(60), terms: { payees, deliver_within_seconds: 60, retain_seconds: 1000 } };
  const purchase = { type: 'wwap.acceptance', version: 1, operation_key: 'first', audience: 'desk',
    caller: 'buyer', issued_at: at(2), expires_at: at(50), max_total: quote.price, quote_digest: digest(quote) };
  const answer = { type: 'wwap.answer', version: 1, issuer: 'desk', audience: 'buyer',
    operation_key: 'first', acceptance_digest: digest(purchase), extensions: { 'charge/1': amounts } };
  const list = { audience: record_keeper, caller: 'buyer', issued_at: at(100), nonce: 'today' };
  const inputs = { quotes: ['quote'], balance: price, steps, record_keeper };
  const records = { quote, purchase, answer, list };
  prepare(inputs, records);
  return decide(inputs, records);
}

test('retrying cannot restart delivery or keep the price tied up after the deadline', () => {
  const [first, last, end, account] = run(provider, [buy(10), buy(69), buy(70), read]);
  assert.deepEqual(first, { state: 'accepted' });
  assert.deepEqual(last, first);
  assert.deepEqual(end, { state: 'failed' });
  assert.deepEqual(account.operations, []);
  assert.deepEqual(account.balances, [money(price)]);
});

test('rebuilding the book cannot make a quote dated at the loss new again', () => {
  const steps = [step('restore', 1, { keep: [] }), buy(10), step('rebuild', 11), buy(12)];
  assert.deepEqual(run(provider, steps), [
    { operations: 0 }, { error: 'QUOTE_EXPIRED' }, { operations: 0 }, { error: 'QUOTE_EXPIRED' }
  ]);
});

test('signing the same purchase again keeps the lower spending limit for that key', () => {
  const first = { ...buy(10), delegation: 'low' };
  const same = { ...buy(11), delegation: 'high' };
  const next = { ...buy(12), delegation: 'high', acceptance: 'another' };
  const results = run(provider, [first, same, next], undefined, (inputs, records) => {
    inputs.balance = String(2n * BigInt(price));
    inputs.quotes.push('second');
    records.second = { ...records.quote, issued_at: at(2) };
    records.another = { ...records.purchase, operation_key: 'next', quote_digest: digest(records.second) };
    const grant = (limit) => ({ type: 'wwap.delegation', version: 1, identity: 'buyer', purposes: ['spend'],
      key: { key_id: 'desk-key' }, expires_at: at(100), limits: [{ asset_id: 'test:credit', exponent: 2,
        record_keeper: 'desk', max_total: limit, max_per_operation: price }] });
    records.low = grant(price);
    records.high = grant(inputs.balance);
  });
  assert.deepEqual(results, [{ state: 'accepted' }, { state: 'accepted' }, { error: 'NOT_AUTHORIZED' }]);
});

test('a stored answer can finish later and the unused part returns exactly once', () => {
  const steps = [buy(10), step('store', 69, { answer: 'answer' }), buy(70),
    step('finish', 80, { state: 'ready' }), buy(90), read];
  const [first, saved, waiting, ready, same, account] = run(provider, steps);
  assert.deepEqual(saved, first);
  assert.deepEqual(waiting, first);
  assert.deepEqual(ready, { state: 'ready' });
  assert.deepEqual(same, ready);
  assert.deepEqual(account.balances, [money('9007199254740992')]);
  assert.equal(account.operations.length, 1);
  assert.deepEqual(account.operations[0].still_chargeable, money('0'));
});

test('a separate keeper counts from acceptance expiry and honors the same charge once', () => {
  const [hold, paid, retry, account] = run(keeper, [reserve, charge(78), charge(80), read]);
  assert.deepEqual(hold.still_chargeable, money(price));
  assert.deepEqual(paid.payees, ['0', '1']);
  assert.deepEqual(paid.charged, money('1'));
  assert.deepEqual(retry, paid);
  assert.deepEqual(account.balances, [money('9007199254740992')]);
  assert.deepEqual(run(keeper, [reserve, charge(110)])[1], { error: 'NOT_AUTHORIZED' });
});

test('a zero charge and a release have the same value but record different decisions', () => {
  const close = { acceptance: 'purchase', provider_agrees: true };
  const steps = [reserve, step('copy', 11, { as: 'second' }), charge(12), step('crash', 13),
    step('close', 14, { ...close, copy: 'second' }), step('start', 15), step('close', 16, close)];
  const [hold, , zero, , released, start, last] = run(keeper, steps, ['0', '0']);
  assert.equal(zero.state, 'accepted');
  assert.equal(released.state, 'refused');
  assert.deepEqual(zero.charged, released.charged);
  assert.deepEqual(start, { error: 'BUSY' });
  assert.deepEqual(last, hold);
});
