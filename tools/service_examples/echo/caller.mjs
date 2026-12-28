// Test-only caller. A single invitation, a free echo, and a local WWAP byte stream.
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
import { connect } from 'node:tls';
import { join } from 'node:path';
import {
  first,
  frame,
  headerFor,
  unframe,
  decode,
  encode,
  bytes,
  id,
  now,
  check,
  digest,
} from './bytes.mjs';
import { Echo } from './exchange.mjs';

const [dir, port, name, service = 'echo', text = 'snow 雪 ☃'] = process.argv.slice(2);
assert(/^shake256-512:[a-f0-9]{128}$/.test(name));
const path = (file) => join(dir, file);
function save(file, b) {
  const temp = path(id());
  writeFileSync(temp, b, { mode: 0o600, flush: true, flag: 'wx' });
  try {
    linkSync(temp, path(file));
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
async function call(op, request) {
  const conn = connect({ host: '127.0.0.1', port: Number(port), ca: readFileSync(path('ca.pem')) });
  conn.setTimeout(90000, () => conn.destroy(new Error('timeout')));
  try {
    conn.write(request);
    let buf = Buffer.alloc(12),
      offset = 0;
    for await (const chunk of conn) {
      let rest = chunk;
      if (offset < 12) {
        const n = chunk.copy(buf, offset);
        offset += n;
        if (offset < 12) continue;
        const length = buf.readUInt32BE(8);
        assert(headerFor(op, true, length).equals(buf), 'response header');
        buf = Buffer.concat([buf], 12 + length);
        rest = chunk.subarray(n);
      }
      assert(offset + rest.length <= buf.length);
      offset += rest.copy(buf, offset);
      if (offset < buf.length) continue;
      const { body, error } = unframe(buf);
      assert(!error && body && !Object.hasOwn(body, 'code'), op + ' ' + (error ?? body?.code));
      return body;
    }
    throw Error('reply lost');
  } finally {
    conn.destroy();
  }
}
async function run() {
  const resume = existsSync(path('pending'));
  const done = existsSync(path('result'));
  assert(!done || resume, 'missing signed purchase');
  const saved = resume ? decode(readFileSync(path('pending'))) : null;
  if (saved) assert.deepEqual([name, service, text], saved.invitation, 'different invitation');
  const owner = saved ? { identity: saved.identity, privateKey: createPrivateKey(saved.pem) } : first();
  check(owner.identity, 'wwap.identity', owner.identity.keys[0]);
  const buyer = new Echo(owner, name, service, Buffer.from(text));
  let op, request, acceptance;
  if (resume) {
    const prior = unframe(bytes(saved.sent));
    assert(prior.operation === headerFor('accept', false, 0)[5] && !prior.response);
    acceptance = buyer.restore(saved, prior.body);
    if (done) {
      const { reply, checked, op } = decode(readFileSync(path('result')));
      assert(['accept', 'lookup'].includes(op));
      return { from: 'disk', ...buyer.finish(acceptance, reply, op, checked) };
    }
    // A prior purchase remains recoverable when the offer has disappeared.
    op = 'lookup';
    request = frame(op, buyer.lookup(acceptance));
  } else {
    console.error('Test only. No off-host backup. Losing this directory loses recovery.');
    const manifest = await call('manifest', frame('manifest', {}));
    buyer.manifest(manifest);
    const asking = buyer.ask();
    const quote = await call('quote', frame('quote', asking));
    const checked = now();
    // Only accept while both the published offer and the exact quote are current.
    buyer.manifest(manifest, checked);
    const accepting = buyer.accept(asking, quote, checked);
    acceptance = accepting.record;
    op = 'accept';
    request = frame(op, accepting);
    // WIR-032. The exact frame exists before the provider can receive any of it.
    const pem = owner.privateKey.export({ format: 'pem', type: 'pkcs8' });
    save(
      'pending',
      encode({
        identity: owner.identity,
        pem,
        invitation: [name, service, text],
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
  save('result', encode({ checked, reply, op }));
  return { from: op, ...result };
}
try {
  console.log(JSON.stringify(await run()));
} catch (e) {
  // Diagnostics omit the party's private material and message bodies.
  console.error(
    e.name,
    e.stack
      .split('\n')
      .filter((l) => l.startsWith('    at '))
      .slice(0, 3)
  );
  process.exitCode = 1;
}
