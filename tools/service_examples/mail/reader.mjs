// Temporary loopback fixture. This folder contains a test signing key.
import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, readFileSync } from 'node:fs';
import { Agent } from 'node:https';
import { join } from 'node:path';
import { connect } from 'node:tls';
import { binding } from '../echo/binding.mjs';
import { check, digest, encode, first, now, raw, readObject } from '../echo/bytes.mjs';
import { command, save } from '../echo/caller.mjs';
import { confirmation, delivered, question, read } from './inbox.mjs';

async function post({ address, pins }, op, body) {
  const host = '127.0.0.1';
  assert.match(address, /^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/);
  const port = Number(new URL(address).port || 443);
  assert(Array.isArray(pins) && pins.length);
  // MSH-009. Authenticate this connection using the invited public key.
  // Only hand the socket to HTTPS once its pin matches.
  const socket = connect({ host, port, minVersion: 'TLSv1.3', rejectUnauthorized: false, ALPNProtocols: ['http/1.1'] });
  const agent = new Agent({ keepAlive: false, maxCachedSessions: 0 });
  try {
    socket.setTimeout(15000, () => socket.destroy(new Error('office timeout')));
    await once(socket, 'secureConnect');
    const spki = socket.getPeerX509Certificate().publicKey.export({ format: 'der', type: 'spki' });
    assert(pins.includes(raw(spki)), 'office pin');
    console.error(socket.getProtocol(), socket.getEphemeralKeyInfo()?.name ?? 'unknown key agreement');
    agent.createConnection = () => socket;
    return await binding('https').send({ host, port, agent }, op, encode(body));
  } finally {
    agent.destroy();
    socket.destroy();
  }
}

async function run(dir, action) {
  const load = (file) => readObject(readFileSync(join(dir, file)));
  if (action === 'create') {
    const { identity, privateKey } = first();
    save(dir, 'owner', encode({ identity, pem: privateKey.export({ format: 'pem', type: 'pkcs8' }) }));
    return { recipient: digest(identity) };
  }
  const { identity, pem } = load('owner');
  const owner = { identity, privateKey: createPrivateKey(pem) };
  const invite = load('invitation');
  if (action === 'read') {
    const request = question(owner, invite);
    const { record } = request;
    const reply = await post(invite, 'find', request);
    const checked = now();
    const item = read(record, reply, invite.publisher, checked);
    if (!item) return { empty: true };
    // Keep the original signed answer. Repeated reads cannot replace it.
    if (!existsSync(join(dir, 'delivery'))) {
      const ack = confirmation(owner, item, checked);
      save(dir, 'delivery', encode({ record, reply, checked, ack }));
      return { saved: true, ...item };
    }
    assert.equal(item.name, digest(load('delivery').reply.with[0]), 'one parcel only');
    return { saved: false, ...item };
  }
  const { record, reply, checked, ack } = load('delivery');
  check(record, 'wwap.find', identity.keys[0]);
  assert.equal(record.issuer, digest(identity));
  assert.equal(record.audience, invite.office);
  assert.equal(record.mesh, invite.mesh);
  const item = read(record, reply, invite.publisher, checked);
  if (action === 'show') return item;
  assert.equal(action, 'confirm');
  const [held] = ack.records;
  check(held, 'wwap.held', identity.keys[0]);
  assert.deepEqual(held, { ...delivered(digest(identity), item, checked), signatures: held.signatures });
  assert(now() < item.expires, 'parcel has expired');
  const result = await post(invite, 'put', ack);
  assert.equal(result.held, null);
  assert.deepEqual(result.results, [{ name: digest(held), status: 'kept', code: null, known: null }]);
  return { confirmed: item.name };
}

if (import.meta.main) await command(() => run(...process.argv.slice(2)));
