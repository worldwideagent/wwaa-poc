// A single echo. The caller opts into test credits before asking for a price.
import assert from 'node:assert/strict';

export function checkPrice(quote, provider, assets, rail) {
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
  assert(BigInt(price.amount) <= 40n, 'echo exceeds 0.40 test credits');
  assert(Number.isInteger(terms.retain_seconds) && terms.retain_seconds >= 86400);
  // The only supported paid offer has a single payee receiving the full amount.
  assert.deepEqual(terms.payees, [{ identity: provider, role: 'provider', amount: price.amount }]);
}

export function checkReceipt(quote, receipt) {
  if (receipt === null) {
    assert.equal(quote.rail, 'none', 'a paid answer needs its receipt');
    return;
  }
  assert.equal(receipt.rail, quote.rail);
  assert(['booked', 'settled'].includes(receipt.status));
  assert.deepEqual(receipt.charged, quote.price);
  const zero = { ...quote.price, amount: '0' };
  assert.deepEqual(receipt.returned, zero);
  assert.deepEqual(receipt.still_chargeable, zero);
  // This is the first receipt we have seen. The keeper may already
  // have replaced its initial hold with the charge (WIR-036, WIR-041).
  assert(typeof receipt.revision === 'string' && /^[1-9][0-9]{0,37}$/.test(receipt.revision));
  if (receipt.revision === '1') assert.equal(receipt.previous, null);
  else assert(typeof receipt.previous === 'string' && /^shake256-512:[a-f0-9]{128}$/.test(receipt.previous));
  if (quote.rail === 'none') {
    for (const p of receipt.payees) assert.equal(p.amount, '0');
  } else {
    assert.deepEqual(receipt.payees, quote.terms.payees);
  }
}
