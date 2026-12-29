import assert from 'node:assert/strict';
import { test } from 'node:test';
import { balances } from './returns.mjs';

const before = '2030-05-01T11:59:59Z';
const end = '2030-05-01T12:00:00Z';
const after = '2030-05-01T12:00:01Z';

function deposit(digest, amount, waits, at = before) {
  return { do: 'paid_in', at, payment: { digest, amount, reversible_until: end }, waits };
}

function reversal(amount, issued, at) {
  return { do: 'taken_back', at,
    paper: { digest: 'r', name: 'outside:example/r', for: 'p', amount, issued_at: issued } };
}

test('a return cannot use money waiting for a different deposit', () => {
  const back = reversal('8', before, before);
  const answers = balances('0', [
    deposit('p', '7', false), deposit('q', '4', true),
    { do: 'spend', at: before, amount: '5' }, back, { do: 'collect', at: before },
    { do: 'tick', at: end }, { do: 'collect', at: end }, { ...back, at: after },
  ]);
  assert.deepEqual(answers[4], { free: '0', waits: '4', owes: '5', lost: '1',
    listed: [{ digest: 'q', open: '4' }, { digest: 'r', open: '5' }] });
  assert.deepEqual(answers[7], { free: '0', waits: '0', owes: '1', lost: '1',
    listed: [{ digest: 'r', open: '1' }] });
  assert.deepEqual(answers[7], answers[6]);
});

test('every unit is accounted for on either side of the deadline', () => {
  for (const issued of [before, end]) {
    for (let spent = 0n; spent <= 10n; spent++) {
      for (let amount = 1n; amount <= 12n; amount++) {
        const back = reversal(String(amount), issued, after);
        const actions = [deposit('p', '10', true)];
        if (spent) actions.push({ do: 'spend', at: end, amount: String(spent) });
        const rows = balances('0', [...actions, back, back]);
        const result = rows.at(-1);
        assert.deepEqual(result, rows.at(-2));
        const { free, waits, owes, lost } = result;
        assert.equal(BigInt(free) + BigInt(waits) + spent + amount, 10n + BigInt(owes) + BigInt(lost));
        assert.equal(BigInt(lost), issued === end ? amount : amount > 10n ? amount - 10n : 0n);
      }
    }
  }
});
