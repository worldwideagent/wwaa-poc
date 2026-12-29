// One trusted office and one expected publisher. One public inline frame at a time.
import assert from 'node:assert/strict';
import { bytes, digest, encode, hash, id, now, raw, signRecord, unframe } from '../echo/bytes.mjs';
import { Peer, evidenceOf, shape } from '../echo/exchange.mjs';
import { instant, periodError } from '../echo/offer.mjs';
import { standard } from '../echo/standard.mjs';

const schemas = standard('schemas/mesh.schema.json').$defs;
const hex = (name) => name.split(':')[1];
const signed = (owner, fields) => signRecord(owner.privateKey, owner.identity.keys[0], fields);
const maxBytes = 1048576;

export function question(owner, { mesh, office }, room = maxBytes) {
  assert(Number.isInteger(room) && room >= 0 && room <= maxBytes);
  const issuer = digest(owner.identity);
  // MSH-002, MSH-003. The complete destination key, with no prefix truncation.
  const region = hex(hash(Buffer.from('wwap.key/1\0to\0' + issuer, 'ascii'))) + '/512';
  return {
    record: signed(owner, {
      type: 'wwap.find', version: 1, issuer, audience: office, mesh, region, types: ['wwap.parcel'],
      after: null, limit: 1, bytes: room, wait: 0, sign: true, nonce: id(), issued_at: now(),
    }),
    evidence: evidenceOf(owner.identity),
  };
}

function verify(issuer, evidence, record, type, purpose, at) {
  const peer = new Peer(issuer, schemas);
  peer.learn(evidence);
  peer.verify(record, type, purpose, at);
}

// MSH-019 and MSH-022. A signed list binds the names. The attached bytes need their own checks.
function listed(asked, reply, checked) {
  const { record: found, evidence, with: attached } = reply;
  assert.deepEqual(Object.keys(reply).sort(), ['evidence', 'record', 'with']);
  verify(asked.audience, evidence, found, 'found', 'mesh', checked);
  assert.equal(found.query, digest(asked));
  assert(Math.abs(instant(checked) - instant(found.as_of)) <= 300000);
  assert(!found.covers || found.region === '/0', 'only a full-space office in this example');
  const suffix = hex(raw(encode([asked.mesh, asked.region, asked.types, null]))).slice(0, 16);
  assert.match(found.next, /^[A-Za-z0-9_-]{1,32}\.(0|[1-9][0-9]*)\.[0-9a-f]{16}$/);
  assert.equal(found.next.split('.')[2], suffix);
  assert(Array.isArray(found.items) && found.items.length <= 1);
  assert(Array.isArray(attached));
  if (!found.items.length) {
    assert.deepEqual(attached, []);
    assert.equal(found.more, false);
    return null;
  }
  const [item] = found.items;
  assert.deepEqual(item, { name: item.name, type: 'wwap.parcel', size: item.size });
  assert.match(item.name, /^shake256-512:[0-9a-f]{128}$/);
  assert.match(item.size, /^[1-9][0-9]{0,6}$/);
  assert(Number(item.size) <= maxBytes);
  assert.equal(attached.length, Number(item.size) <= asked.bytes ? 1 : 0);
  return item;
}

// MSH-046. A short page still advances next. Repeat from the same position once.
export async function receive(owner, invite, find, room) {
  async function ask(budget) {
    const request = question(owner, invite, budget);
    const reply = await find(request);
    return { record: request.record, reply, checked: now() };
  }
  let page = await ask(room);
  let expected;
  if (page.reply.with.length === 0 && page.reply.record.items.length) {
    expected = listed(page.record, page.reply, page.checked);
    page = await ask(Number(expected.size));
  }
  const item = read(page.record, page.reply, invite.publisher, page.checked);
  if (expected) assert.deepEqual(page.reply.record.items, [expected], 'parcel changed during pickup');
  return { ...page, item };
}

export function read(asked, reply, publisher, checked) {
  const item = listed(asked, reply, checked);
  if (!item) return null;
  assert.equal(reply.with.length, 1);
  const [parcel] = reply.with;
  shape(parcel, 'parcel', [], schemas);
  const name = digest(parcel);
  assert.equal(item.name, name);
  assert.equal(item.size, String(encode(parcel).length));
  assert.equal(parcel.to, asked.issuer);
  assert.equal(parcel.file, null);
  assert.equal(parcel.seal, null);
  const left = instant(parcel.expires_at) - instant(checked);
  assert(left > 0 && left <= 2592300000);

  // MSH-045. The listing inside is a new input from the publisher.
  const data = bytes(parcel.frame);
  assert(data.length <= 190000);
  const { operation, response, body } = unframe(data);
  assert.equal(operation, 41); // MSH-022, put
  assert.equal(response, false);
  const { records: [listing] } = body;
  assert.deepEqual(body, { records: [listing], evidence: body.evidence, objects: [], receipt: false });
  verify(publisher, body.evidence, listing, 'listing', 'offer', checked);
  assert.equal(periodError(listing, checked, 90), null);
  assert.equal(listing.withdrawn, false);
  assert.equal(listing.listing_id, 'sample');
  assert.equal(listing.kind, 'answer');
  assert.deepEqual(listing.topics, ['/demo/sample']);
  assert.equal(typeof listing.title, 'string');
  assert([...listing.title].length <= 200);
  return { name, expires: parcel.expires_at, listing: digest(listing), title: listing.title };
}

// MSH-004, MSH-012. Even a singleton has one tile.
export function delivered(issuer, { name, expires }, issued) {
  return {
    type: 'wwap.held', version: 1, issuer,
    revision: String(instant(issued) / 1000), of: { kind: 'set', name: null },
    root: raw(Buffer.from(hex(name), 'hex')), count: '1', size: null, from: '0', to: '1',
    state: 'delivered', withdrawn: false, issued_at: issued, expires_at: expires,
  };
}

export function confirmation(owner, item, issued) {
  const record = signed(owner, delivered(digest(owner.identity), item, issued));
  return { records: [record], objects: [], receipt: false, evidence: evidenceOf(owner.identity) };
}
