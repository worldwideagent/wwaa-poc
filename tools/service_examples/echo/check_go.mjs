// Run against the node project's Go test peer. No SDK and no public service.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';

for (const rail of ['none', 'test-credit']) {
  test('a Go seller restores the journal before lookup on ' + rail, () => exchange(rail));
}

async function exchange(rail) {
  const binary = process.env.WWAA_CORE_PEER;
  assert(binary, 'Set WWAA_CORE_PEER to the Go test binary');
  const seller = spawn(binary, ['-test.run=^TestCoreHTTPS$', '-test.timeout=180s'], {
    env: { ...process.env, WWAA_CORE_ROLE: 'provider', WWAA_CORE_RAIL: rail },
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
    const call = (action = 'exchange') =>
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
          rail,
          action,
        ],
        { encoding: 'utf8', timeout: 75000 }
      );

    // Asking for a list can never start a new purchase.
    assert.equal(call('inspect').status, 1);
    assert(!existsSync(join(dir, 'pending')));

    // The Go fixture discards the first reply after storing the answer.
    const lost = call();
    assert.equal(lost.status, 1, lost.stderr);
    const pending = readFileSync(join(dir, 'pending'));
    const page = call('inspect');
    assert.equal(page.status, 0, page.stderr);
    assert(!existsSync(join(dir, 'result')));
    assert(pending.equals(readFileSync(join(dir, 'pending'))));
    const reply = call();
    assert.equal(reply.status, 0, reply.stderr);
    const buyer = JSON.parse(reply.stdout);
    assert.deepEqual(JSON.parse(page.stdout), {
      operation: buyer.operation, acceptance: buyer.acceptance, state: 'ready', still_chargeable: '0',
    });
    assert.equal(buyer.from, 'lookup');
    assert.equal(buyer.amount, rail === 'none' ? '0' : '40');
    assert.equal(buyer.charged, buyer.amount);
    assert.equal(buyer.text, text);

    seller.stdin.end();
    const sold = JSON.parse((await lines.next()).value);
    assert.equal((await closed)[0], 0);
    for (const field of ['quote', 'acceptance', 'answer', 'content']) {
      assert.equal(buyer[field], sold[field], field);
    }
    if (rail === 'none') {
      assert.equal(buyer.receipt, null);
      assert.equal(sold.receipt, '');
    } else {
      assert(buyer.receipt);
      assert.equal(buyer.receipt, sold.receipt);
      assert.equal(buyer.receipt_revision, '1');
    }
    assert.deepEqual(JSON.parse(call().stdout), { ...buyer, from: 'disk' });
  } finally {
    if (seller.exitCode === null) seller.kill();
    rmSync(dir, { recursive: true, force: true });
  }
}
