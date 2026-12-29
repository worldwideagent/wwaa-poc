// A local buyer's choices. The seller supplies a signed quote, never this policy.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { encode, readObject } from '../echo/bytes.mjs';
import { command, purchase } from '../echo/caller.mjs';

const initial = new Map([
  ['reserve-ride', 'booked'],
  ['reserve-stay', 'reserved'],
  ['reserve-market', 'reserved'],
  ['reserve-work', 'commissioned'],
]);
const conditional = 'subject-to-availability/1';

export function reservation(order) {
  const { provider, service, request, maximum } = order;
  assert.deepEqual(Object.keys(order).sort(), ['allowConditional', 'maximum', 'provider', 'request', 'service']);
  assert.equal(order.allowConditional, true, 'capacity is checked at acceptance');
  assert(initial.has(service));
  assert(request && typeof request === 'object' && !Array.isArray(request));
  assert(Number.isSafeInteger(maximum) && maximum > 0);
  return {
    name: provider,
    service,
    text: encode(request).toString('utf8'),
    mode: 'https',
    rail: 'test-credit',
    policy: {
      kind: 'action',
      types: ['application/json'],
      maximum: BigInt(maximum),
      quoteExtensions: [conditional],
      checkQuote(q) {
        assert.deepEqual(q.extensions, { [conditional]: true });
        assert.equal(q.terms.payees.length, 1, 'expected a direct payment to this seller');
      },
      refusal(operation) {
        assert.equal(operation.code, 'NO_CAPACITY');
        return { code: operation.code, reservation: null };
      },
      result(content) {
        const answer = readObject(content);
        const { booking } = answer;
        assert(typeof booking === 'string' && /^[0-9a-f]{24}$/.test(booking));
        assert.deepEqual(answer, { booking, details: request, state: initial.get(service) });
        return { reservation: answer };
      },
    },
  };
}

if (import.meta.main) {
  const [dir, port, action = 'exchange'] = process.argv.slice(2);
  await command(() => {
    assert(['exchange', 'refresh'].includes(action));
    const order = readObject(readFileSync(join(dir, 'order.json')));
    return purchase({ dir, port, action, ...reservation(order) });
  });
}
