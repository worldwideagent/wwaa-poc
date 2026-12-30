// A local buyer's choices. The seller supplies a signed quote, never this policy.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { encode, readObject } from '../echo/bytes.mjs';
import { command, purchase } from '../echo/caller.mjs';

// The first entry in each list is the original reservation. Status can change later.
const states = new Map([
  ['reserve-ride', ['booked', 'riding', 'completed', 'cancelled']],
  ['reserve-stay', ['reserved', 'occupied', 'completed', 'cancelled']],
  ['reserve-market', ['reserved', 'shipped', 'returned', 'cancelled']],
  ['reserve-work', ['commissioned', 'submitted', 'approved', 'disputed', 'refund-granted']],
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
  assert(states.has(service));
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
        assert.deepEqual(answer, { booking, details: request, state: states.get(service)[0] });
        return { reservation: answer };
      },
    },
  };
}

export function status(service, reservation) {
  assert(reservation && states.has(service), 'no saved reservation');
  const { booking } = reservation;
  const name = service.slice('reserve-'.length);
  return {
    service: 'status-' + name,
    text: encode({ booking }).toString('utf8'),
    policy: {
      kind: 'answer',
      types: ['application/json'],
      maximum: 0n,
      result(content) {
        const answer = readObject(content);
        const { state, proof, refund } = answer;
        assert.deepEqual(answer, { id: booking, service: name, state, proof, refund });
        assert(states.get(service).includes(state), 'unexpected booking state');
        if (name === 'work' && state !== 'commissioned') {
          assert(typeof proof === 'string' && /^[0-9a-f]{64}$/.test(proof));
        } else {
          assert.equal(proof, null);
        }
        const deposit = reservation.details?.deposit_units;
        const returning = ['cancelled', 'returned', 'refund-granted'].includes(state)
          || (name === 'stay' && state === 'completed' && Number.isSafeInteger(deposit) && deposit > 0);
        assert(returning ? ['due', 'confirmed'].includes(refund) : refund === 'none');
        return { status: answer };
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

function customerChoice(dir, service) {
  const choice = readObject(readFileSync(join(dir, 'choice.json')));
  // Recovery checks the choice against the saved signed operation. Only a
  // new decision requires the customer to have the reviewed file at hand.
  if (service === 'reserve-work' && !existsSync(join(dir, 'decision', 'pending'))) {
    const submission = readFileSync(join(dir, 'submission'));
    assert.equal(createHash('sha256').update(submission).digest('hex'), choice.proof, 'different submission');
  }
  return choice;
}

if (import.meta.main) {
  const [dir, port, action = 'exchange', observation, ...extra] = process.argv.slice(2);
  await command(() => {
    assert.equal(extra.length, 0, 'unexpected argument');
    assert(['exchange', 'refresh', 'manage', 'status'].includes(action));
    const reading = action === 'status';
    if (reading) assert.match(observation, /^[1-9][0-9]{0,8}$/, 'choose a positive observation number');
    else assert.equal(observation, undefined);
    const order = readObject(readFileSync(join(dir, 'order.json')));
    const request = { dir, port, ...reservation(order) };
    if (!reading && action !== 'manage') return purchase({ ...request, action });
    return purchase({
      ...request,
      next(result) {
        const follow = reading
          ? status(order.service, result.reservation)
          : decision(order.service, result.reservation, customerChoice(dir, order.service));
        const child = join(dir, reading ? 'status-' + observation : 'decision');
        mkdirSync(child, { mode: 0o700, recursive: true });
        return { dir: child, ...follow };
      },
    });
  });
}
