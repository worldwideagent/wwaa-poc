// A local buyer's choices. The seller supplies a signed quote, never this policy.
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync } from 'node:fs';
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
  const expected = ['allowConditional', 'maximum', 'provider', 'request', 'service'];
  if (Object.hasOwn(order, 'manifest')) {
    assert.match(order.manifest, /^shake256-512:[a-f0-9]{128}$/);
    expected.push('manifest');
  }
  assert.deepEqual(Object.keys(order).sort(), expected.sort());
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
      manifest: order.manifest,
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

const choices = {
  'reserve-ride': { cancel: 'cancelled' },
  'reserve-stay': { cancel: 'cancelled' },
  'reserve-market': { cancel: 'cancelled', return: 'returned' },
  'reserve-work': { approve: 'approved', dispute: 'disputed' },
};

export function decision(service, reservation, choice) {
  assert(reservation && choice.booking === reservation.booking, 'different booking');
  const { booking, action } = choice;
  assert(typeof action === 'string' && Object.hasOwn(choices[service], action), 'unknown customer action');
  const state = choices[service][action];
  const work = service === 'reserve-work';
  const proof = work ? choice.proof : null;
  if (work) assert(typeof proof === 'string' && /^[0-9a-f]{64}$/.test(proof), 'expected the submitted work digest');
  assert.deepEqual(choice, work ? { booking, action, proof } : { booking, action });
  return {
    service: service.replace('reserve-', 'manage-'),
    text: encode(choice).toString('utf8'),
    policy: {
      kind: 'action',
      types: ['application/json'],
      maximum: 0n,
      result(content) {
        const decision = readObject(content);
        assert.deepEqual(decision, { booking, state, proof });
        return { decision };
      },
    },
  };
}

if (import.meta.main) {
  const [dir, port, action = 'exchange'] = process.argv.slice(2);
  await command(() => {
    assert(['exchange', 'refresh', 'manage'].includes(action));
    const order = readObject(readFileSync(join(dir, 'order.json')));
    const request = { dir, port, ...reservation(order) };
    if (action !== 'manage') return purchase({ ...request, action });
    const choice = readObject(readFileSync(join(dir, 'choice.json')));
    return purchase({
      ...request,
      next(result) {
        const follow = decision(order.service, result.reservation, choice);
        const child = join(dir, 'decision');
        mkdirSync(child, { mode: 0o700, recursive: true });
        return { dir: child, ...follow };
      },
    });
  });
}
