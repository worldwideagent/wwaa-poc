// The caller chooses a test credit limit before asking for a price.
import assert from 'node:assert/strict';
import { limits, pays } from './balance.mjs';
import { digest } from './bytes.mjs';

function total(allowed) {
  assert(allowed);
  return [...allowed.values()].reduce((sum, amount) => sum + amount, 0n);
}

export function checkPrice(quote, provider, assets, rail, maximum = 40n) {
  const { price, terms } = quote;
  assert.equal(quote.record_keeper, provider);
  assert.equal(quote.rail, rail);
  assert.deepEqual(Object.keys(price).sort(), ['amount', 'asset_id', 'exponent']);
  assert(typeof price.asset_id === 'string' && /^[a-zA-Z0-9:._-]{3,128}$/.test(price.asset_id));
  assert(Number.isInteger(price.exponent) && price.exponent >= 0 && price.exponent <= 30);
  assert.equal(assets.get(price.asset_id), price.exponent, 'unknown price unit');
  if (rail === 'none') {
    assert.equal(price.amount, '0');
    for (const p of terms.payees) assert.equal(p.amount, '0');
    return;
  }
  assert.equal(rail, 'test-credit');
  assert.equal(price.asset_id, 'test:credit');
  assert.equal(price.exponent, 2);
  assert(typeof price.amount === 'string' && /^[1-9][0-9]{0,37}$/.test(price.amount));
  assert(typeof maximum === 'bigint' && BigInt(price.amount) <= maximum, 'price exceeds local limit');
  assert(Number.isInteger(terms.retain_seconds) && terms.retain_seconds >= 86400);
  // One seller, with at most one optional source of its own.
  assert(Array.isArray(terms.payees) && [1, 2].includes(terms.payees.length));
  for (const [i, p] of terms.payees.entries()) {
    assert.deepEqual(p, { identity: provider, role: i ? 'source' : 'provider', amount: p.amount });
  }
  assert.equal(total(limits(terms.payees)), BigInt(price.amount));
}

export function checkReceipt(quote, receipt, answer) {
  const payees = quote.terms.payees;
  const adjusted = Object.hasOwn(answer.extensions ?? {}, 'charge/1');
  assert.deepEqual(answer.critical_extensions ?? [], adjusted ? ['charge/1'] : []);
  const allowed = limits(payees, answer.extensions?.['charge/1']);
  const due = total(allowed);
  if (receipt === null) {
    assert.equal(quote.rail, 'none', 'a paid answer needs its receipt');
    return;
  }
  // At a positive quoted price a release cannot confirm an answer, even for zero (WIR-041).
  if (quote.rail !== 'none' || receipt.answer_digest !== null) {
    assert.equal(receipt.answer_digest, digest(answer));
  }
  assert.equal(receipt.rail, quote.rail);
  assert(['booked', 'settled'].includes(receipt.status));
  assert.deepEqual(receipt.charged, { ...quote.price, amount: String(due) });
  const zero = { ...quote.price, amount: '0' };
  assert.deepEqual(receipt.returned, zero);
  assert.deepEqual(receipt.still_chargeable, zero);
  // This is the first receipt we have seen. The keeper may already
  // have replaced its initial hold with the charge (WIR-036, WIR-041).
  assert(typeof receipt.revision === 'string' && /^[1-9][0-9]{0,37}$/.test(receipt.revision));
  if (receipt.revision === '1') assert.equal(receipt.previous, null);
  else assert(typeof receipt.previous === 'string' && /^shake256-512:[a-f0-9]{128}$/.test(receipt.previous));
  assert(pays(receipt.payees, allowed, due));
}
