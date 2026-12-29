import assert from 'node:assert/strict';
import { test } from 'node:test';
import { memories } from './memories.mjs';

const at = (second) => '2028-01-01T10:00:' + String(second).padStart(2, '0') + 'Z';
const grant = (delegation_id, identity_sequence = '0') =>
  ({ delegation_id, identity_sequence, expires_at: '2028-01-02T10:00:00Z' });
const initial = { do: 'receive', at: at(0), sequence: '0', delegations: [grant('desk')] };
const use = (t, spend = false, delegation_id = 'desk') =>
  ({ do: 'use', at: at(t), delegation_id, recent_seconds: 30, spend });
const lost = { do: 'lose', at: at(10) };
const reply = (t, asked) => ({ do: 'receive', at: at(t), asked_at: at(asked) });
const current = { report: 'current' };

test('asking at or before the instant of a restore cannot clear the loss', () => {
  for (const sent of [9, 10, 11]) {
    const answers = memories({ room: 1, steps: [initial, lost, reply(30, sent), use(31), use(31, true)] });
    const stale = { report: 'as-of', time: at(sent) };
    assert.deepEqual(answers.at(-2), sent > 10 ? current : stale);
    assert.deepEqual(answers.at(-1), sent > 10 ? current : { error: 'BUSY' });
  }
});

test('a delayed reply cannot move the age back or make information younger', () => {
  const answers = memories({ room: 1, steps: [
    initial, lost, reply(30, 11), reply(37, 9), use(41), use(42),
  ] });
  assert.equal(answers[3].time, at(11));
  assert.deepEqual(answers.slice(-2), [current, { report: 'as-of', time: at(11) }]);
});

test('no room for a revocation affects older grants even after a change of keys', () => {
  const revocations = ['first', 'second'].map((digest) =>
    ({ digest, identity_sequence: '0', delegation_ids: [digest] }));
  const answers = memories({ room: 1, steps: [
    initial, { do: 'receive', at: at(5), revocations }, lost,
    use(10, true), { ...reply(14, 12), sequence: '1', keeps: ['desk'], delegations: [grant('new', '1')] },
    use(15), use(15, true), use(15, true, 'new'),
  ] });
  const denied = { error: 'NOT_AUTHORIZED' };
  assert.deepEqual(answers[3], denied);
  assert.deepEqual(answers.slice(-3), [{ report: 'as-of', time: at(12) }, denied, current]);
});
