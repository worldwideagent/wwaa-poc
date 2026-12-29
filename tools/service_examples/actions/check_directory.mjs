import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest, encode, first, id, now, raw, signRecord } from '../echo/bytes.mjs';
import { Busy, webReader } from '../echo/binding.mjs';
import { choose, listing, lookup, observe, question } from './directory.mjs';

const [seller, left, right] = Array.from({ length: 3 }, () => first('ml-dsa-65'));
const provider = digest(seller.identity), node = digest(left.identity);
const invite = { provider, mesh: id(), service: 'reserve-ride', topic: '/demo/ride' };
const at = now();
const sign = (who, body) => signRecord(who.privateKey, who.identity.keys[0], body);
const name = raw(Buffer.from('manifest'));
const issued = n => new Date(Date.parse(at) + n * 1000).toISOString().slice(0, 19) + 'Z';

function offer(n, changes = {}) {
  return sign(seller, {
    type: 'wwap.listing', version: 1, issuer: provider, listing_id: invite.service, topics: [invite.topic],
    revision: String(Date.parse(at) / 1000 + n), issued_at: issued(n), expires_at: issued(n + 90 * 86400),
    title: 'Reserve a ride', summary: '', kind: 'action', nodes: [provider], manifest: name, price: null,
    payment: [], availability: 'open', languages: [], places: [], facts: {}, evidence: [],
    withdrawn: false, ...changes,
  });
}

function answer(desk, ask, entry, changes = {}) {
  const item = { name: digest(entry), size: String(encode(entry).length), type: entry.type };
  const suffix = raw(encode([ask.mesh, ask.region, ask.types, null])).split(':')[1].slice(0, 16);
  const record = sign(desk, {
    type: 'wwap.found', version: 1, issuer: digest(desk.identity), query: digest(ask), as_of: at, region: null,
    covers: true, items: [item], next: 'desk.1.' + suffix, more: false, near: [], ...changes,
  });
  const identities = desk === seller ? [seller.identity] : [seller.identity, desk.identity];
  return { record, with: [entry], evidence: { identity_records: identities, delegations: [], revocations: [] } };
}

const ask = question(invite).record;
const older = offer(-2), withdrawal = offer(-1, { withdrawn: true });

test('wait for BUSY, then make a fresh read against the same directory', async () => {
  const nonces = new Set(), delays = [];
  const send = async (where, op, { record }) => {
    assert.equal(where.node, node);
    assert.equal(op, 'find');
    assert(!nonces.has(record.nonce));
    nonces.add(record.nonce);
    if (nonces.size === 3) return answer(left, record, withdrawal);
    const status = nonces.size === 1 ? 429 : 503;
    return webReader(op, status, 'application/problem+json')(encode({
      type: 'about:blank', title: 'Wait', status, code: 'BUSY', retry_after_seconds: nonces.size * 5,
    }));
  };
  assert.deepEqual(await lookup(invite, { node }, send, ms => delays.push(ms)), withdrawal);
  assert.deepEqual(delays, [5000, 10000]);
});

test('only a readable BUSY on find permits a short, bounded retry', async () => {
  const details = { type: 'about:blank', title: 'Wait', status: 429, code: 'BUSY', retry_after_seconds: 1 };
  const type = 'application/problem+json';
  for (const [op, mime, change] of [
    ['put', type, {}], ['accept', type, {}], ['find', 'application/json', {}],
    ['find', type, { code: 'OTHER' }], ['find', type, { status: 503 }],
    ['find', type, { retry_after_seconds: -1 }], ['find', type, { retry_after_seconds: '1' }],
  ]) {
    const wire = encode({ ...details, ...change });
    assert.throws(() => webReader(op, 429, mime)(wire), e => !(e instanceof Busy));
  }
  for (const [seconds, expected] of [[11, []], [5, [5000, 5000]]]) {
    const delays = [];
    const busy = () => { throw new Busy(seconds); };
    await assert.rejects(lookup(invite, { node }, busy, ms => delays.push(ms)), Busy);
    assert.deepEqual(delays, expected);
  }
});

test('the answer needs the invited directory and the listing needs the expected seller', () => {
  const reply = answer(left, ask, older);
  assert.deepEqual(listing(invite, node, ask, reply, at), older);
  assert.throws(() => listing(invite, node, ask, answer(right, ask, older), at));
  assert.throws(() => listing({ ...invite, provider: node }, node, ask, reply, at));
  assert.throws(() => listing(invite, node, question(invite).record, reply, at));
  assert.throws(() => listing(invite, node, ask, { ...reply, with: [] }, at));
  for (const change of [{ covers: false }, { more: true }, { extensions: { 'left-out/1': { count: '1', lists: [] } } }]) {
    assert.throws(() => listing(invite, node, ask, answer(left, ask, older, change), at));
  }
});

test('only the signed directory’s own evidence falls outside the allowance', () => {
  for (const desk of [left, seller]) {
    const bytes = encode(older).length + (desk === seller ? 0 : encode(seller.identity).length);
    function read(size) {
      const q = { ...ask, bytes: size };
      return listing(invite, digest(desk.identity), q, answer(desk, q, older), at);
    }
    assert.deepEqual(read(bytes), older);
    assert.throws(() => read(bytes - 1), /exceeds requested bytes/);
  }
});

test('the newer withdrawal wins in either order and the cached offer cannot reopen it', () => {
  const gone = listing(invite, node, ask, answer(left, ask, withdrawal), at);
  const seen = [digest(older), digest(gone)];
  for (const pair of [[older, gone], [gone, older]]) {
    const mark = pair.reduce(observe, []);
    assert.deepEqual(choose(mark, seen), { listing: digest(gone), withdrawn: true });
    assert.throws(() => choose(mark, [digest(older), digest(older)]), /older revisions/);
    assert.throws(() => choose(mark, [digest(gone)]));
  }
});

test('a contradiction persists until a higher revision arrives', () => {
  const other = offer(-2, { title: 'Another offer' });
  const mark = [older, other, offer(-2, { title: 'A third' })].reduce(observe, []);
  assert.deepEqual(mark, [older, other]);
  assert.throws(() => choose(mark, [digest(older), digest(older)]), /contradictory/);
  const reopened = offer(0);
  const current = observe(mark, reopened);
  assert.deepEqual(choose(current, [digest(older), digest(reopened)]).order,
    { provider, service: invite.service, manifest: name });
  assert.throws(() => choose(current, [digest(reopened), digest(reopened)], reopened.expires_at));
});
