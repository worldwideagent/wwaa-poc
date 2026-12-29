// One trusted office and one expected publisher. One public inline frame at a time.
import assert from 'node:assert/strict';
import { bytes, digest, encode, hash, id, now, raw, signRecord, unframe } from '../echo/bytes.mjs';
import { Peer, evidenceOf, shape } from '../echo/exchange.mjs';
import { instant, periodError } from '../echo/offer.mjs';
import { standard } from '../echo/standard.mjs';

const schemas = standard('schemas/mesh.schema.json').$defs;
const hex = (name) => name.split(':')[1];
const signed = (owner, fields) => signRecord(owner.privateKey, owner.identity.keys[0], fields);

export function question(owner, { mesh, office }) {
  const issuer = digest(owner.identity);
  // MSH-002, MSH-003. The complete destination key, with no prefix truncation.
  const region = hex(hash(Buffer.from('wwap.key/1\0to\0' + issuer, 'ascii'))) + '/512';
  return {
    record: signed(owner, {
      type: 'wwap.find', version: 1, issuer, audience: office, mesh, region, types: ['wwap.parcel'],
      after: null, limit: 1, bytes: 1048576, wait: 0, sign: true, nonce: id(), issued_at: now(),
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
export function read(asked, reply, publisher, checked) {
  const { record: found, evidence, with: attached } = reply;
  assert.deepEqual(Object.keys(reply).sort(), ['evidence', 'record', 'with']);
  verify(asked.audience, evidence, found, 'found', 'mesh', checked);
  assert.equal(found.query, digest(asked));
  assert(Math.abs(instant(checked) - instant(found.as_of)) <= 300000);
  assert(!found.covers || found.region === '/0', 'only a full-space office in this example');
  const suffix = hex(raw(encode([asked.mesh, asked.region, asked.types, null]))).slice(0, 16);
  assert.match(found.next, /^[A-Za-z0-9_-]{1,32}\.(0|[1-9][0-9]*)\.[0-9a-f]{16}$/);
  assert.equal(found.next.split('.')[2], suffix);
  if (!found.items.length) {
    assert.deepEqual(attached, []);
    assert.equal(found.more, false);
    return null;
  }
  assert.equal(attached.length, 1, 'listed without its frame, ask the office again');
  const [parcel] = attached;
  shape(parcel, 'parcel', [], schemas);
  const name = digest(parcel);
  assert.deepEqual(found.items, [{ name, type: parcel.type, size: String(encode(parcel).length) }]);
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
