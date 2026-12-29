import assert from 'node:assert/strict';
import { test } from 'node:test';
import { check, digest, encode, first, frame, id, now, raw, signRecord } from '../echo/bytes.mjs';
import { evidenceOf } from '../echo/exchange.mjs';
import { confirmation, question, read } from './inbox.mjs';

const [owner, desk, seller] = Array.from({ length: 3 }, () => first('ml-dsa-65'));
const office = digest(desk.identity), publisher = digest(seller.identity);
const invitation = { office, mesh: id() };
const ask = question(owner, invitation).record;
const sign = (who, fields) => signRecord(who.privateKey, who.identity.keys[0], fields);
const at = now();
const listing = sign(seller, {
  type: 'wwap.listing', version: 1, issuer: publisher, listing_id: 'sample', topics: ['/demo/sample'],
  revision: String(Date.parse(at) / 1000), title: 'Tomorrow at noon', summary: '', kind: 'answer',
  nodes: [publisher], manifest: null, price: null, payment: [], availability: 'open',
  languages: [], places: [], evidence: [], facts: {}, withdrawn: false, issued_at: at, expires_at: now(600),
});
const data = frame('put', { records: [listing], evidence: evidenceOf(seller.identity), objects: [], receipt: false });
const parcel = {
  type: 'wwap.parcel', version: 1, to: ask.issuer, expires_at: now(60), file: null, seal: null,
  frame: data.toString('base64url'),
};

function reply(records, changes = {}) {
  const items = records.map(r => ({ name: digest(r), type: r.type, size: String(encode(r).length) }));
  const last = raw(encode([ask.mesh, ask.region, ask.types, null])).split(':')[1].slice(0, 16);
  const record = sign(desk, {
    type: 'wwap.found', version: 1, issuer: office, query: digest(ask), as_of: at, region: null,
    covers: false, items, next: 'pages.1.' + last, more: false, near: [], ...changes,
  });
  return { record, with: records, evidence: evidenceOf(desk.identity) };
}

test('the office answers a particular signed question', () => {
  const fresh = question(owner, invitation).record;
  assert.equal(fresh.region, ask.region);
  assert.notEqual(fresh.nonce, ask.nonce);
  assert.equal(read(ask, reply([]), publisher, at), null);
  assert.throws(() => read(fresh, reply([]), publisher, at));
  assert.throws(() => read(ask, reply([], { covers: true }), publisher, at));
  assert.throws(() => read(ask, reply([], { next: 'pages.1' }), publisher, at));
});

test('a listing needs the bytes, destination, publisher and an unexpired parcel', () => {
  const found = reply([parcel]);
  assert.throws(() => read(ask, { ...found, with: [] }, publisher, at));
  assert.throws(() => read(ask, reply([{ ...parcel, to: office }]), publisher, at));
  assert.throws(() => read(ask, found, office, at));
  assert.throws(() => read(ask, found, publisher, parcel.expires_at));
  assert.throws(() => read(ask, reply([{ ...parcel, seal: 'urn:example:sealed' }]), publisher, at));
});

test('the buyer confirms the parcel name, including the singleton tile', () => {
  const item = read(ask, reply([parcel]), publisher, at);
  assert.equal(item.listing, digest(listing));
  const { records: [held] } = confirmation(owner, item, at);
  check(held, 'wwap.held', owner.identity.keys[0]);
  assert.equal(held.issuer, ask.issuer);
  assert.equal(held.state, 'delivered');
  assert.equal(held.root, raw(Buffer.from(digest(parcel).split(':')[1], 'hex')));
  assert.notEqual(held.root, item.name);
});
