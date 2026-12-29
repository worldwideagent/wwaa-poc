// The offline Core exercise, after record shape, signature and authority checks.
// One quote and acceptance. No book proofs, balances at other keepers or live funds.
import assert from 'node:assert/strict';
import { digest } from './bytes.mjs';

const unit = (a, b) => a.asset_id === b.asset_id && a.exponent === b.exponent;
const pair = (row) => JSON.stringify([row.identity, row.role]);
const mismatch = 'BINDING_MISMATCH';
export const whole = (amount) => typeof amount === 'string' && /^(0|[1-9][0-9]{0,37})$/.test(amount);

// charge/1 follows quote order. Receipt rows may split or reorder the amounts.
export function limits(payees, amounts) {
  if (amounts !== undefined && (!Array.isArray(amounts) || amounts.length !== payees.length)) return null;
  const allowed = new Map();
  for (const [i, row] of payees.entries()) {
    const raw = amounts ? amounts[i] : row.amount;
    if (!whole(raw) || !whole(row.amount)) return null;
    const amount = BigInt(raw);
    if (amount > BigInt(row.amount)) return null;
    const key = pair(row);
    allowed.set(key, (allowed.get(key) ?? 0n) + amount);
  }
  return allowed;
}

export function receiptError(quote, row, allowed) {
  if (row.issuer !== quote.record_keeper || row.provider !== quote.issuer || row.rail !== quote.rail)
    return mismatch;
  const amounts = [row.charged, row.returned, row.still_chargeable];
  if (amounts.some((amount) => !unit(amount, quote.price))) return 'ASSET_MISMATCH';
  const [paid, back, held] = amounts.map((x) => BigInt(x.amount));
  if (back > paid || paid + held > BigInt(quote.price.amount)) return mismatch;
  if ((row.status === 'reversed') !== (paid > 0n && back === paid)) return mismatch;
  if ((row.revision === '1') !== (row.previous === null)) return mismatch;
  return pays(row.payees, allowed, paid) ? null : mismatch;
}

export function pays(payees, allowed, paid) {
  if (!allowed || !Array.isArray(payees)) return false;
  const left = new Map(allowed);
  let sum = 0n;
  for (const p of payees) {
    if (!whole(p.amount)) return false;
    const key = pair(p);
    const part = BigInt(p.amount);
    if (!left.has(key) || part > left.get(key)) return false;
    left.set(key, left.get(key) - part);
    sum += part;
  }
  return sum === paid;
}

function fits(a, b) {
  return a.receipt_id === b.receipt_id &&
    BigInt(a.charged.amount) <= BigInt(b.charged.amount) &&
    BigInt(a.returned.amount) <= BigInt(b.returned.amount) &&
    BigInt(a.charged.amount) + BigInt(a.still_chargeable.amount) >=
      BigInt(b.charged.amount) + BigInt(b.still_chargeable.amount);
}

function latestReceipts(receipts, errors, resolve) {
  const ordered = [...receipts.values()].sort((a, b) => Number(a.revision - b.revision));
  const latest = new Map();
  let revision, before;
  for (const item of ordered) {
    const { row, index, name } = item;
    if (revision !== item.revision) {
      revision = item.revision;
      before = new Map(latest);
    }
    // A refused correction can still prove that the next one broke a rule.
    const previous = resolve(row.previous);
    const named = receipts.get(previous);
    if (named && (named.revision + 1n !== revision || !fits(named.row, row))) {
      errors[index] = mismatch;
      continue;
    }
    if (before.has(previous)) {
      latest.delete(previous);
    } else if (before.size && ![...before.values()].some((r) => r.revision + 1n === revision)) {
      const possible = [...before.values()].filter((r) => fits(r.row, row));
      if (!possible.length) {
        errors[index] = mismatch;
        continue;
      }
      // Across a gap only a unique match can close a line.
      if (possible.length === 1) latest.delete(possible[0].name);
    }
    latest.set(name, item);
  }
  return [...latest.values()].map((item) => item.row);
}

export function position(quote, acceptance, evidence, otherName) {
  // A vector may give the reader a second way of naming each paper (WIR-013).
  // Resolve references only. The original record and its digest never change.
  const names = new Map();
  if (otherName) {
    for (const row of [quote, acceptance, ...evidence]) names.set(otherName(row), digest(row));
  }
  const resolve = (name) => names.get(name) ?? name;
  const provider = quote.issuer;
  const keeper = quote.record_keeper;
  const price = BigInt(quote.price.amount);
  const cap = BigInt(acceptance.max_total.amount);
  assert.equal(resolve(acceptance.quote_digest), digest(quote));
  assert.equal(acceptance.caller, quote.caller);
  assert.equal(acceptance.audience, provider);
  assert(unit(acceptance.max_total, quote.price) && cap >= price);
  assert(!quote.extensions?.['book/1'], 'this exercise does not check book proofs');
  const accepted = digest(acceptance);
  const errors = [];
  const answers = new Map();
  const allowed = limits(quote.terms.payees);
  const receipts = new Map();
  let refused = false, finishedFree = false;

  // A late answer may reduce the payment allowed by a receipt already in hand.
  for (const [i, row] of evidence.entries()) {
    const caller = row.type === 'wwap.answer' ? row.audience : row.caller;
    if (caller !== quote.caller || resolve(row.acceptance_digest) !== accepted ||
        row.operation_key !== acceptance.operation_key) {
      errors[i] = mismatch;
    } else if (row.type === 'wwap.answer') {
      const amounts = limits(quote.terms.payees, row.extensions?.['charge/1']);
      if (row.issuer !== provider || !amounts) errors[i] = mismatch;
      else answers.set(digest(row), amounts);
    } else if (row.type === 'wwap.operation') {
      const { state, issuer } = row;
      const final = ['ready', 'failed', 'refused'].includes(state);
      const needsReceipt = state === 'ready' || (state === 'failed' && keeper === provider);
      if (![provider, keeper].includes(issuer) || (state === 'ready') !== (row.answer_digest !== null) ||
          (row.code !== null && ['accepted', 'ready'].includes(state)) ||
          (price > 0n && needsReceipt && row.receipt_digest === null)) {
        errors[i] = mismatch;
      } else {
        refused ||= issuer === keeper && state === 'refused';
        finishedFree ||= price === 0n && final && issuer === provider;
      }
    } else if (row.type !== 'wwap.receipt') throw Error('unexpected evidence type');
  }
  for (const [i, row] of evidence.entries()) {
    if (row.type !== 'wwap.receipt' || errors[i]) continue;
    const problem = receiptError(quote, row, answers.get(resolve(row.answer_digest)) ?? allowed);
    if (problem) errors[i] = problem;
    else {
      const name = digest(row);
      if (!receipts.has(name)) receipts.set(name, { row, index: i, name, revision: BigInt(row.revision) });
    }
  }
  const latest = latestReceipts(receipts, errors, resolve);
  const charged = latest.some((row) => BigInt(row.charged.amount) > 0n);
  const conflict = latest.length > 1 || (refused && charged);
  let spent = 0n, held = cap;
  if (finishedFree || (refused && !charged)) held = 0n;
  else if (latest.length) {
    held = 0n;
    for (const row of latest) {
      const net = BigInt(row.charged.amount) - BigInt(row.returned.amount);
      const open = BigInt(row.still_chargeable.amount);
      if (net + open > spent + held || (net + open === spent + held && net > spent)) {
        spent = net;
        held = open;
      }
    }
  }
  const balance = { spent: String(spent), held: String(held), free: String(cap - spent - held) };
  if (errors.length) balance.errors = errors.filter(Boolean);
  return { balance, conflict };
}
