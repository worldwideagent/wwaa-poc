// Test-only caller. A single invitation, one purchase, and a loopback address.
import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import {
  openSync,
  closeSync,
  fsyncSync,
  readFileSync,
  writeFileSync,
  existsSync,
  linkSync,
  unlinkSync,
} from 'node:fs';
import { join } from 'node:path';
import { first, decode, encode, bytes, id, now, check, digest } from './bytes.mjs';
import { binding } from './binding.mjs';
import { Buyer } from './exchange.mjs';

function save(dir, file, b) {
  const temp = join(dir, id());
  writeFileSync(temp, b, { mode: 0o600, flush: true, flag: 'wx' });
  try {
    linkSync(temp, join(dir, file));
  } finally {
    unlinkSync(temp);
  }
  const folder = openSync(dir, 'r');
  try {
    fsyncSync(folder);
  } finally {
    closeSync(folder);
  }
}

export async function purchase({ dir, port, name, service, text, mode, rail, action = 'exchange', policy }) {
  assert(['exchange', 'inspect'].includes(action), 'unknown test action');
  assert(/^shake256-512:[a-f0-9]{128}$/.test(name));
  assert(['none', 'test-credit'].includes(rail), 'unknown test payment');
  const path = (file) => join(dir, file);
  const { pack, send } = binding(mode);
  const call = (op, request) =>
    send({ host: '127.0.0.1', port: Number(port), ca: readFileSync(path('ca.pem')) }, op, request);
  const invitation = [name, service, text];
  if (policy) invitation.push(policy.maximum.toString());
  const resume = existsSync(path('pending'));
  assert(action !== 'inspect' || resume, 'no saved purchase to inspect');
  const done = existsSync(path('result'));
  assert(!done || resume, 'missing signed purchase');
  const saved = resume ? decode(readFileSync(path('pending'))) : null;
  if (saved) {
    assert.deepEqual(invitation, saved.invitation, 'different invitation');
    assert.equal(rail, saved.rail ?? 'none', 'different test payment');
  }
  const owner = saved ? { identity: saved.identity, privateKey: createPrivateKey(saved.pem) } : first();
  check(owner.identity, 'wwap.identity', owner.identity.keys[0]);
  const buyer = new Buyer(owner, name, service, Buffer.from(text), rail, policy);
  let op, request, acceptance;
  if (resume) {
    const prior = binding(saved.binding ?? 'frame-stream').acceptance(bytes(saved.sent));
    acceptance = buyer.restore(saved, prior);
    if (action === 'inspect') {
      const question = buyer.open(acceptance);
      const page = await call('open-operations', pack('open-operations', question));
      return buyer.inspect(acceptance, question.record, page);
    }
    if (done) {
      const { reply, checked, op } = decode(readFileSync(path('result')));
      assert(['accept', 'lookup'].includes(op));
      return { from: 'disk', ...buyer.finish(acceptance, reply, op, checked) };
    }
    // A prior purchase remains recoverable when the offer has disappeared.
    op = 'lookup';
    request = pack(op, buyer.lookup(acceptance));
  } else {
    console.error('Test only. No off-host backup. Losing this directory loses recovery.');
    const manifest = await call('manifest', pack('manifest', {}));
    buyer.manifest(manifest);
    const asking = buyer.ask();
    const quote = await call('quote', pack('quote', asking));
    const checked = now();
    // Only accept while both the published offer and the exact quote are current.
    buyer.manifest(manifest, checked);
    const accepting = buyer.accept(asking, quote, checked);
    acceptance = accepting.record;
    op = 'accept';
    request = pack(op, accepting);
    // WIR-032. The exact frame or HTTPS body exists before the provider can receive any of it.
    const pem = owner.privateKey.export({ format: 'pem', type: 'pkcs8' });
    save(
      dir,
      'pending',
      encode({
        identity: owner.identity,
        pem,
        invitation,
        binding: mode,
        rail,
        sent: request.toString('base64url'),
        checked,
        manifest,
        request: asking,
        quote,
        acceptance_digest: digest(acceptance),
        max_total: acceptance.max_total,
      })
    );
  }
  const reply = await call(op, request);
  const checked = now();
  const result = buyer.finish(acceptance, reply, op, checked);
  save(dir, 'result', encode({ checked, reply, op }));
  return { from: op, ...result };
}
export async function command(run) {
  try {
    console.log(JSON.stringify(await run()));
  } catch (e) {
    // Diagnostics omit the party's private material and message bodies.
    console.error(e.name, e.stack.split('\n').filter((l) => l.startsWith('    at ')).slice(0, 3));
    process.exitCode = 1;
  }
}

if (import.meta.main) {
  const [dir, port, name, service = 'echo', text = 'snow 雪 ☃', mode = 'frame-stream', rail = 'none', action] =
    process.argv.slice(2);
  await command(() => purchase({ dir, port, name, service, text, mode, rail, action }));
}
