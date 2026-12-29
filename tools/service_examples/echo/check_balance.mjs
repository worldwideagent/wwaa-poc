// Field-level examples only. The objects below are not signed wire records.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest, hash, payload } from './bytes.mjs';
import { position } from './balance.mjs';

const money = (amount) => ({ amount: String(amount), asset_id: 'test:credit', exponent: 2 });
const payee = (amount) => ({ amount: String(amount), identity: 'seller', role: 'provider' });
const mismatch = 'BINDING_MISMATCH';

function purchase(price, cap = price) {
  const quote = {
    type: 'wwap.quote', version: 1, issuer: 'seller', record_keeper: 'keeper', caller: 'buyer',
    price: money(price), terms: { payees: [payee(price)] }, rail: 'test-credit',
  };
  const acceptance = {
    type: 'wwap.acceptance', version: 1, caller: 'buyer', audience: 'seller', operation_key: 'one',
    max_total: money(cap), quote_digest: digest(quote),
  };
  const scope = { version: 1, operation_key: 'one', acceptance_digest: digest(acceptance) };
  const receipt = (paid, held, back = 0) => ({
    ...scope, type: 'wwap.receipt', issuer: 'keeper', caller: 'buyer', provider: 'seller', rail: quote.rail,
    receipt_id: 'a', revision: '1', previous: null, answer_digest: null, payees: [payee(paid)],
    charged: money(paid), returned: money(back), still_chargeable: money(held),
    status: paid && paid === back ? 'reversed' : 'booked',
  });
  const operation = (issuer, state) => ({
    ...scope, type: 'wwap.operation', issuer, caller: 'buyer', state, code: null,
    answer_digest: null, receipt_digest: null,
  });
  return { quote, acceptance, scope, operation, receipt, read: (...rows) => position(quote, acceptance, rows) };
}

test('a second name links the refund and preserves the original for the next correction', () => {
  const { quote, acceptance, receipt } = purchase(12);
  const other = (row) => hash(payload(row), 'test-shake256-512');
  const paid = receipt(12, 0);
  const partial = { ...receipt(12, 0, 4), previous: other(paid), revision: '2' };
  const rest = { ...receipt(12, 0, 12), previous: digest(partial), revision: '3' };
  const rows = [rest, paid, partial, paid];
  const original = structuredClone(rows);
  assert.deepEqual(position(quote, acceptance, rows, other), {
    balance: { spent: '0', held: '0', free: '12' }, conflict: false,
  });
  assert.deepEqual(rows, original);
  assert.equal(position(quote, acceptance, rows).conflict, true);
});

test('a different acceptance stays different even when two names are supported', () => {
  const { quote, acceptance, receipt } = purchase(12);
  const other = (row) => hash(payload(row), 'test-shake256-512');
  const paid = { ...receipt(12, 0), acceptance_digest: other(acceptance) };
  assert.equal(position(quote, acceptance, [paid], other).balance.spent, '12');
  paid.acceptance_digest = other({ ...acceptance, operation_key: 'two' });
  assert.deepEqual(position(quote, acceptance, [paid], other).balance.errors, [mismatch]);
});

test('an exact amount above the safe integer range and a conflict at the keeper', () => {
  const amount = 9007199254740993n;
  const { operation, receipt, read } = purchase(amount, amount + 1n);
  const refused = operation('keeper', 'refused');
  const charged = receipt(amount, 0, 1n);
  assert.equal(read(operation('seller', 'refused')).balance.held, String(amount + 1n));
  assert.equal(read(refused).balance.free, String(amount + 1n));
  assert.deepEqual(read(refused, charged, charged), {
    balance: { spent: String(amount - 1n), held: '0', free: '2' }, conflict: true,
  });
});

test('a free final decision releases even a larger acceptance limit', () => {
  const { operation, read } = purchase(0, 7);
  assert.equal(read(operation('seller', 'unknown')).balance.held, '7');
  assert.equal(read(operation('seller', 'failed')).balance.free, '7');
});

test('a failed correction matters if named but cannot fill a gap', () => {
  const { receipt, read } = purchase(12);
  const first = receipt(12, 0);
  const lower = { ...receipt(0, 0), revision: '2', previous: digest(first) };
  const refund = { ...receipt(12, 0, 12), revision: '3', previous: 'missing' };
  const other = { ...refund, previous: digest(lower) };
  assert.deepEqual(read(refund, lower, first).balance, {
    spent: '0', held: '0', free: '12', errors: [mismatch],
  });
  assert.deepEqual(read(first, lower, other, lower).balance, {
    spent: '12', held: '0', free: '0', errors: [mismatch, mismatch],
  });
});

test('errors keep input order even when the answer comes last', () => {
  const { scope, receipt, read } = purchase(12);
  const answer = {
    ...scope, type: 'wwap.answer', issuer: 'seller', audience: 'buyer', extensions: { 'charge/1': ['7'] },
  };
  const split = { ...receipt(8, 0), answer_digest: digest(answer), payees: [payee(3), payee(5)] };
  const other = { ...receipt(4, 0), returned: { ...money(0), exponent: 3 } };
  assert.equal(read(split).balance.spent, '8');
  assert.deepEqual(read(split, other, answer).balance, {
    spent: '0', held: '12', free: '0', errors: [mismatch, 'ASSET_MISMATCH'],
  });
});
