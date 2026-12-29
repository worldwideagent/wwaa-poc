// Test-only caller. A single invitation, one purchase, and a loopback address.
import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import {
  openSync,
  closeSync,
  fsyncSync,
  readdirSync,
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
import { newer } from './price.mjs';

export function save(dir, file, b) {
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

export function purchase(options) {
  return exchange(options);
}

async function exchange({ dir, port, name, service, text, mode, rail, action = 'exchange', policy, next }, parent) {
  assert(['exchange', 'inspect', 'refresh'].includes(action), 'unknown test action');
  assert(/^shake256-512:[a-f0-9]{128}$/.test(name));
  assert(['none', 'test-credit'].includes(rail), 'unknown test payment');
  const path = (file) => join(dir, file);
  const { pack, send } = binding(mode);
  const call = (op, request) =>
    send({ host: '127.0.0.1', port: Number(port), ca: readFileSync(join(parent?.dir ?? dir, 'ca.pem')) }, op, request);
  const invitation = [name, service, text];
  if (policy) invitation.push(policy.maximum.toString());
  if (policy?.manifest !== undefined) invitation.push(policy.manifest);
  const resume = existsSync(path('pending'));
  assert(action !== 'inspect' || resume, 'no saved purchase to inspect');
  const done = existsSync(path('result'));
  assert(!next || done, 'a follow-up requires the saved result');
  assert(action !== 'refresh' || (done && rail === 'test-credit'), 'no completed payment to refresh');
  assert(!done || resume, 'missing signed purchase');
  const saved = resume ? decode(readFileSync(path('pending'))) : null;
  if (saved) {
    assert.deepEqual(invitation, saved.invitation, 'different invitation');
    assert.equal(rail, saved.rail ?? 'none', 'different test payment');
  }
  const owner = parent?.owner ?? (saved ? { identity: saved.identity, privateKey: createPrivateKey(saved.pem) } : first());
  if (saved) assert.deepEqual(saved.identity, owner.identity);
  check(owner.identity, 'wwap.identity', owner.identity.keys[0]);
  const buyer = new Buyer(owner, name, service, Buffer.from(text), rail, policy);
  const history = [];
  const resultFile = () => history.length ? 'result.' + history.length : 'result';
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
      // Each file is a complete signed reply. Recheck the original and all corrections.
      const files = readdirSync(dir);
      if (files.some((name) => name.startsWith('review-'))) {
        console.error('Conflicting signed replies need review before using this payment.');
        throw Error('payment under review');
      }
      const corrections = files.filter((name) => /^result\.\d+$/.test(name)).length;
      let latest;
      do {
        const entry = decode(readFileSync(path(resultFile())));
        assert(entry.op === 'lookup' || (!history.length && entry.op === 'accept'));
        latest = buyer.finish(acceptance, entry.reply, entry.op, entry.checked);
        if (history.length) assert(newer(buyer.quote, acceptance, history, entry.reply));
        history.push(entry.reply);
      } while (history.length <= corrections);
      if (next) {
        // The same caller and provider, a separate free operation and one copy of the key.
        return exchange({ ...next(latest), name, port, mode, rail: 'none' }, { owner, dir });
      }
      if (action !== 'refresh') return { from: 'disk', ...latest };
      assert(history.at(-1).receipt, 'no receipt to refresh');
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
    save(
      dir,
      'pending',
      encode({
        identity: owner.identity,
        ...(parent ? {} : { pem: owner.privateKey.export({ format: 'pem', type: 'pkcs8' }) }),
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
  const record = encode({ checked, reply, op });
  if (history.length) {
    if (history.slice(0, -1).some((prior) => digest(prior.operation) === digest(reply.operation))) {
      console.error('The reply repeats an older decision. The newer receipt is still on disk.');
      throw Error('old decision');
    }
    try {
      if (!newer(buyer.quote, acceptance, history, reply)) return { from: op, ...result };
    } catch (error) {
      // Keep both signed statements for the owner. Never replace the earlier decision.
      console.error('The signed reply disagrees with the saved payment. Review both records.');
      const review = 'review-' + digest(reply.operation).split(':')[1];
      if (!existsSync(path(review))) save(dir, review, record);
      throw error;
    }
  }
  save(dir, resultFile(), record);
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
