// Shortened records under the assumptions of the two WIR-005 exercises.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest } from './bytes.mjs';
import { agreement, reach } from './extension.mjs';

const extension = 'https://example.org/return/1';
const change = { critical_extensions: [extension] };
const denied = { allowed: false, error: 'NOT_AUTHORIZED' };
const allowed = { allowed: true };
function purchase(onQuote, onAcceptance) {
  const quote = { type: 'wwap.quote', version: 1, issuer: 'shop', caller: 'buyer', ...onQuote };
  const acceptance = {
    type: 'wwap.acceptance', version: 1, caller: 'buyer', audience: 'shop',
    quote_digest: digest(quote), ...onAcceptance,
  };
  return { quote, acceptance, extension };
}

test('a receipt is in scope even when its signer never agreed to the rule', () => {
  const sale = purchase(change);
  const record = { type: 'wwap.receipt', version: 1, issuer: 'keeper', acceptance_digest: digest(sale.acceptance) };
  assert.equal(reach({ ...sale, record }), 'purchase');
  const check = (loses, receipt) => agreement({ ...sale, loses, signed: [receipt] });
  assert.deepEqual(check(['shop', 'buyer'], record), allowed);
  // The keeper names the acceptance, which names the quote. Only the quote carries the change.
  assert.deepEqual(check(['shop', 'buyer', 'keeper'], record), denied);
  assert.deepEqual(check(['shop', 'buyer', 'keeper'], { ...record, ...change }), allowed);
});

test('an earlier acceptance and a list of operations cannot speak for the seller here', () => {
  const sale = purchase({}, change);
  const another = purchase({}, { ...change, operation_key: 'other' });
  const record = { type: 'wwap.operation', version: 1, issuer: 'shop', acceptance_digest: digest(sale.acceptance) };
  const list = { type: 'wwap.open-operations-list', version: 1, issuer: 'shop', operations: [record] };
  const check = (...signed) => agreement({ ...sale, loses: ['buyer', 'shop'], signed });
  assert.equal(reach({ ...sale, record: list }), 'nothing');
  assert.equal(reach({ ...sale, record: { ...list, ...change } }), 'record');
  assert.deepEqual(check({ ...record, acceptance_digest: digest(another.acceptance) }, { ...list, ...change }), denied);
  assert.deepEqual(check(record), allowed);
});

test('an order consent names the exact order, and the acceptance must bind the parties', () => {
  const order = { type: 'wwap.order', version: 1, caller: 'buyer', issuer: 'shop', ...change };
  const order_digest = digest(order);
  const sale = purchase({ ...change, extensions: { 'order/1': { order_digest } } });
  const consent = { type: 'wwap.order-consent', version: 1, issuer: 'author', order_digest };
  const check = (acceptance, ...signed) => agreement({ ...sale, acceptance, signed, loses: ['author'] });
  assert.deepEqual(check(sale.acceptance, consent), denied);
  assert.deepEqual(check(sale.acceptance, order, consent), allowed);
  for (const other of [{ caller: 'someone' }, { audience: 'someone' }, { quote_digest: order_digest }]) {
    assert.deepEqual(check({ ...sale.acceptance, ...other }, order, consent), denied);
  }
});
