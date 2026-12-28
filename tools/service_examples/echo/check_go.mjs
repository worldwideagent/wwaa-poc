// Run against the node project's Go test peer. No SDK and no public service.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';

test('a Go seller restores the journal before the JavaScript buyer looks up the answer', async () => {
  const binary = process.env.WWAA_CORE_PEER;
  assert(binary, 'Set WWAA_CORE_PEER to the Go test binary');
  const seller = spawn(binary, ['-test.run=^TestCoreHTTPS$', '-test.timeout=180s'], {
    env: { ...process.env, WWAA_CORE_ROLE: 'provider', WWAA_CORE_RAIL: 'none' },
    stdio: ['pipe', 'pipe', 'inherit'],
  });
  const closed = once(seller, 'close');
  const dir = mkdtempSync(join(tmpdir(), 'echo-'));
  try {
    const lines = createInterface({ input: seller.stdout })[Symbol.asyncIterator]();
    const invitation = JSON.parse((await lines.next()).value);
    const address = new URL(invitation.url);
    assert.equal(address.protocol, 'https:');
    assert.equal(address.hostname, '127.0.0.1');
    const ca = new X509Certificate(Buffer.from(invitation.ca, 'base64'));
    writeFileSync(join(dir, 'ca.pem'), ca.toString());
    const text = 'snow 雪 ☃';
    const call = () =>
      spawnSync(
        process.execPath,
        [
          join(import.meta.dirname, 'caller.mjs'),
          dir,
          address.port,
          invitation.identity,
          'echo',
          text,
          'https',
        ],
        { encoding: 'utf8', timeout: 75000 }
      );

    // The Go fixture discards the first reply after storing the answer.
    const lost = call();
    assert.equal(lost.status, 1, lost.stderr);
    const reply = call();
    assert.equal(reply.status, 0, reply.stderr);
    const buyer = JSON.parse(reply.stdout);
    assert.equal(buyer.from, 'lookup');
    assert.equal(buyer.amount, '0');
    assert.equal(buyer.text, text);

    seller.stdin.end();
    const sold = JSON.parse((await lines.next()).value);
    assert.equal((await closed)[0], 0);
    for (const field of ['quote', 'acceptance', 'answer', 'content']) {
      assert.equal(buyer[field], sold[field], field);
    }
    assert.equal(sold.receipt, '');
    assert.deepEqual(JSON.parse(call().stdout), { ...buyer, from: 'disk' });
  } finally {
    if (seller.exitCode === null) seller.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
