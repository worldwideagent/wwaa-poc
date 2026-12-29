// Temporary loopback fixture. This folder contains a test signing key.
import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { check, digest, encode, first, now, readObject } from '../echo/bytes.mjs';
import { command, save } from '../echo/caller.mjs';
import { post } from '../mesh.mjs';
import { confirmation, delivered, read, receive } from './inbox.mjs';

async function run(dir, action, room) {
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
    const { record, reply, checked, item } = await receive(
      owner, invite, request => post(invite, 'find', request), room === undefined ? undefined : Number(room),
    );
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
