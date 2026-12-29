// Two local examples. One trusted address per invited node, one initial key per identity.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { Agent } from 'node:https';
import { connect } from 'node:tls';
import { binding } from './echo/binding.mjs';
import { digest, encode, hash, raw } from './echo/bytes.mjs';
import { Peer } from './echo/exchange.mjs';
import { instant } from './echo/offer.mjs';
import { standard } from './echo/standard.mjs';

export const schemas = standard('schemas/mesh.schema.json').$defs;
const hex = name => name.split(':')[1];

// MSH-002, MSH-003. Both examples ask for one complete key.
export function region(kind, value) {
  assert.match(value, /^[\x21-\x7e]+$/);
  return hex(hash(Buffer.from('wwap.key/1\0' + kind + '\0' + value, 'ascii'))) + '/512';
}

export async function post({ address, pins }, op, body) {
  const host = '127.0.0.1';
  assert.match(address, /^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/);
  const port = Number(new URL(address).port || 443);
  assert(Array.isArray(pins) && pins.length);
  // MSH-009. Authenticate this connection using the invited public key.
  // Only hand the socket to HTTPS once its pin matches.
  const socket = connect({ host, port, minVersion: 'TLSv1.3', rejectUnauthorized: false, ALPNProtocols: ['http/1.1'] });
  const agent = new Agent({ keepAlive: false, maxCachedSessions: 0 });
  try {
    socket.setTimeout(15000, () => socket.destroy(new Error('mesh timeout')));
    await once(socket, 'secureConnect');
    const spki = socket.getPeerX509Certificate().publicKey.export({ format: 'der', type: 'spki' });
    assert(pins.includes(raw(spki)), 'mesh pin');
    const protocol = socket.getProtocol(), group = socket.getEphemeralKeyInfo()?.name;
    agent.createConnection = () => socket;
    const reply = await binding('https').send({ host, port, agent }, op, encode(body));
    console.error(protocol, group ?? 'unknown key agreement');
    return reply;
  } finally {
    agent.destroy();
    socket.destroy();
  }
}

export function verify(issuer, evidence, record, type, purpose, at) {
  const peer = new Peer(issuer, schemas);
  peer.learn(evidence);
  peer.verify(record, type, purpose, at);
}

// MSH-019, MSH-022. Both readers require a signed answer. The signer of a
// listing may be different from the node answering the question.
export function checkPage(asked, reply, node, checked) {
  const { record: found, evidence, with: attached } = reply;
  assert.equal(asked.sign, true);
  assert.deepEqual(Object.keys(reply).sort(), ['evidence', 'record', 'with']);
  assert.deepEqual(Object.keys(evidence).sort(), ['delegations', 'identity_records', 'revocations']);
  const groups = new Map();
  let size = 0;
  for (const [kind, records] of Object.entries(evidence)) {
    assert(Array.isArray(records));
    for (const record of records) {
      const signer = record.identity ?? digest(record);
      if (!groups.has(signer)) groups.set(signer, { identity_records: [], delegations: [], revocations: [] });
      groups.get(signer)[kind].push(record);
      if (signer !== node) size += encode(record).length;
    }
  }
  verify(node, groups.get(node), found, 'found', 'mesh', checked);
  assert.equal(found.query, digest(asked));
  assert(Math.abs(instant(checked) - instant(found.as_of)) <= 300000);
  const suffix = hex(raw(encode([asked.mesh, asked.region, asked.types, null]))).slice(0, 16);
  assert.match(found.next, /^[A-Za-z0-9_-]{1,32}\.(0|[1-9][0-9]*)\.[0-9a-f]{16}$/);
  assert.equal(found.next.split('.')[2], suffix);
  assert(Array.isArray(found.items) && found.items.length <= asked.limit);
  assert(Array.isArray(attached) && attached.length <= found.items.length);
  for (const [index, record] of attached.entries()) {
    const length = encode(record).length;
    assert.deepEqual(found.items[index], { name: digest(record), type: record.type, size: String(length) });
    size += length;
  }
  assert(size <= asked.bytes, 'reply exceeds requested bytes');
  return groups;
}
