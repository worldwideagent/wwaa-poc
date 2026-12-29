// A buyer knows a seller and service, plus two private directories. No seller connection here.
import assert from 'node:assert/strict';
import { existsSync, readFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { Busy } from '../echo/binding.mjs';
import { digest, encode, id, now, readObject } from '../echo/bytes.mjs';
import { command, save } from '../echo/caller.mjs';
import { instant, periodError } from '../echo/offer.mjs';
import { checkPage, post, region, verify } from '../mesh.mjs';

export function question({ mesh, topic }) {
  return {
    record: {
      type: 'wwap.find', version: 1, issuer: null, audience: null, mesh, region: region('topic', topic),
      types: ['wwap.listing'], after: null, limit: 2, bytes: 1048576, wait: 0, sign: true,
      nonce: id(), issued_at: now(),
    },
    evidence: { identity_records: [], delegations: [], revocations: [] },
  };
}

// MSH-041. This example expects exactly one complete, signed listing on the invited topic.
export function listing(expected, node, asked, reply, at) {
  const groups = checkPage(asked, reply, node, at);
  const { record, with: entries } = reply;
  assert.equal(record.covers, true);
  assert.equal(record.more, false);
  assert(!Object.hasOwn(record.extensions ?? {}, 'left-out/1'));
  assert.equal(record.items.length, 1);
  assert.equal(entries.length, 1);
  const [offer] = entries;
  verify(expected.provider, groups.get(expected.provider), offer, 'listing', 'offer', at);
  assert.equal(offer.listing_id, expected.service);
  assert.deepEqual(offer.topics, [expected.topic]);
  assert.equal(periodError(offer, at, 90), null);
  assert.match(offer.revision, /^(0|[1-9][0-9]*)$/);
  assert(Number(offer.revision) <= instant(offer.issued_at) / 1000);
  assert.equal(typeof offer.withdrawn, 'boolean');
  if (offer.withdrawn) assert.equal(instant(offer.expires_at) - instant(offer.issued_at), 90 * 86400000);
  return offer;
}

// MSH-006. Keep both sides of a contradiction until a higher revision arrives.
export function observe(mark, offer) {
  const [first] = mark;
  if (!first) return [offer];
  assert.equal(first.issuer, offer.issuer);
  assert.equal(first.listing_id, offer.listing_id);
  const change = BigInt(offer.revision) - BigInt(first.revision);
  if (change > 0n) return [offer];
  if (change < 0n || mark.length === 2 || digest(first) === digest(offer)) return mark;
  return [first, offer];
}

export function choose(mark, seen, at = now()) {
  assert.equal(seen.length, 2);
  assert.equal(mark.length, 1, 'contradictory records');
  const [offer] = mark;
  const name = digest(offer);
  assert(seen.includes(name), 'only older revisions were returned');
  assert.equal(periodError(offer, at, 90), null); // The first listing could expire during the second read.
  if (offer.withdrawn) return { withdrawn: true, listing: name };
  assert.equal(offer.kind, 'action');
  assert.equal(offer.availability, 'open');
  assert(Array.isArray(offer.nodes) && offer.nodes.includes(offer.issuer));
  assert.match(offer.manifest, /^shake256-512:[0-9a-f]{128}$/);
  return {
    listing: name,
    order: { provider: offer.issuer, service: offer.listing_id, manifest: offer.manifest },
  };
}

export async function lookup(invite, directory, send = post, pause = wait) {
  for (let attempt = 0; ; attempt++) {
    const ask = question(invite);
    try {
      const reply = await send(directory, 'find', ask);
      return listing(invite, directory.node, ask.record, reply, now());
    } catch (error) {
      if (!(error instanceof Busy) || attempt >= 2 || error.seconds > 10) throw error;
      await pause(error.seconds * 1000);
    }
  }
}

async function discover(dir, invite) {
  const { directories } = invite;
  assert(Array.isArray(directories) && directories.length === 2);
  assert.notEqual(directories[0].node, directories[1].node);
  const path = join(dir, 'listing-mark');
  let mark = existsSync(path) ? readObject(readFileSync(path)).records : [];
  const seen = [];
  for (const directory of directories) {
    const offer = await lookup(invite, directory);
    const next = observe(mark, offer);
    if (next !== mark) {
      const temp = id();
      save(dir, temp, encode({ records: next }));
      renameSync(join(dir, temp), path);
      mark = next;
    }
    seen.push(digest(offer));
  }
  return choose(mark, seen);
}

if (import.meta.main) await command(() => discover(process.argv[2], readObject(readFileSync(0))));
