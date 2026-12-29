// Field-level examples only. The objects below are not signed wire records.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest, hash, payload } from './bytes.mjs';
import { position } from './balance.mjs';
import { reply } from './replies.mjs';
import { newer } from './price.mjs';

const money = (amount) => ({ amount: String(amount), asset_id: 'test:credit', exponent: 2 });
const payee = (amount) => ({ amount: String(amount), identity: 'seller', role: 'provider' });
const mismatch = 'BINDING_MISMATCH';

function purchase(price, cap = price) {
  const quote = {
    type: 'wwap.quote', version: 1, issuer: 'seller', record_keeper: 'keeper', caller: 'buyer',
    price: money(price), terms: { payees: [payee(price)], deliver_within_seconds: 60 }, rail: 'test-credit',
  };
  const acceptance = {
    type: 'wwap.acceptance', version: 1, caller: 'buyer', audience: 'seller', operation_key: 'one',
    max_total: money(cap), quote_digest: digest(quote), expires_at: '2026-12-01T12:00:00Z',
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

test('a return changes the amount owed but the receipt still proves there was a charge', () => {
  const { quote, acceptance, scope, receipt, read } = purchase(12);
  const answer = { ...scope, type: 'wwap.answer', audience: 'buyer', issuer: 'seller' };
  const returned = { ...receipt(12, 0, 12), answer_digest: digest(answer) };
  const compare = (...beside) => reply(quote, acceptance, answer, answer.type, { beside });
  assert.deepEqual(compare(), { accepted: true, counts: false });
  assert.deepEqual(compare({ ...returned, operation_key: 'two' }), { accepted: true, counts: false });
  assert.deepEqual(compare({ ...returned, issuer: 'seller' }), { accepted: true, counts: false });
  assert.deepEqual(compare(returned), { accepted: true, counts: true });
  assert.deepEqual(read(answer, returned).balance, { free: '12', spent: '0', held: '0' });
});

test('a missed return can be followed but a conflicting correction cannot replace the saved line', () => {
  const { quote, acceptance, scope, receipt, operation } = purchase(12);
  const answer = { ...scope, type: 'wwap.answer', audience: 'buyer', issuer: 'seller' };
  const answer_digest = digest(answer);
  const result = (number, row) => ({
    operation: {
      ...operation('seller', 'ready'), operation_id: 'a', revision: String(number),
      answer_digest, receipt_digest: digest(row),
    },
    answer, receipt: row,
  });
  const first = result(2, { ...receipt(12, 0), answer_digest });
  const part = result(3, {
    ...receipt(12, 0, 5), answer_digest, revision: '2', previous: digest(first.receipt),
  });
  const full = result(4, {
    ...receipt(12, 0, 12), answer_digest, revision: '3', previous: digest(part.receipt),
  });
  const advance = (next, ...held) => newer(quote, acceptance, held, next);
  assert.equal(advance(first, first), false);
  assert.equal(advance(part, first), true);
  assert.equal(advance(full, first), true);
  assert.equal(advance(full, first, part), true);
  for (const next of [
    first,
    result(3, full.receipt),
    result(4, { ...full.receipt, receipt_id: 'b' }),
    result(4, { ...full.receipt, previous: digest(first.receipt) }),
    result(4, { ...full.receipt, previous: digest(answer) }),
    result(4, { ...full.receipt, returned: money(4), status: 'booked' }),
  ]) assert.throws(() => advance(next, first, part), assert.AssertionError);
});

test('do not interpret a payment rule the reader does not know', () => {
  const { quote, acceptance, scope, receipt } = purchase(12);
  const answer = {
    ...scope, type: 'wwap.answer', audience: 'buyer', issuer: 'seller',
    extensions: { 'urn:example:gift/1': true }, critical_extensions: ['urn:example:gift/1'],
  };
  const paid = { ...receipt(12, 0), answer_digest: digest(answer) };
  assert.deepEqual(reply(quote, acceptance, paid, paid.type, { answer }), { error: 'UNSUPPORTED_CRITICAL' });
  assert.deepEqual(reply(quote, acceptance, paid, answer.type), { error: mismatch });
});

test('the delivery time runs from the first accepted record and excludes the end instant', () => {
  const { quote, acceptance, scope, operation } = purchase(12);
  const first = { ...operation('seller', 'accepted'), revision: '1', recorded_at: '2026-12-01T11:59:00Z' };
  const answer = {
    ...scope, type: 'wwap.answer', audience: 'buyer', issuer: 'seller', issued_at: '2026-12-01T12:00:00Z',
  };
  const compare = (row, start = first) => reply(quote, acceptance, row, answer.type, { first: start });
  assert.deepEqual(compare(answer), { accepted: true, late_charge: true });
  assert.deepEqual(compare({ ...answer, issued_at: '2026-12-01T11:59:59Z' }), { accepted: true, late_charge: false });
  const free = { ...answer, extensions: { 'charge/1': ['0'] }, critical_extensions: ['charge/1'] };
  assert.deepEqual(compare(free), { accepted: true, late_charge: false });
  assert.deepEqual(compare(answer, { ...first, revision: '2' }), { error: mismatch });
  assert.deepEqual(compare(answer, { ...first, recorded_at: '2026-12-01T12:00:01Z' }), { error: mismatch });
});
