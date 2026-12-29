// One purchase and one initial identity. No change or revocation.
import assert from 'node:assert/strict';
import { standard } from './standard.mjs';
import { check, digest, id, now, raw, bytes, signRecord } from './bytes.mjs';
import { checkPrice, checkReceipt } from './price.mjs';
import { comparePage } from './lists.mjs';
const definitions = standard('schemas/core.schema.json').$defs;
const echo = {
  types: ['text/plain; charset=utf-8', 'text/plain'],
  result(content, input) {
    assert(content.equals(input), 'echo differs');
    return { text: content.toString('utf8') };
  },
};
const exact = (got, want) => assert.deepStrictEqual(Object.keys(got).sort(), [...want].sort());
const empty = (x) => assert.deepEqual(x, []);
const type = (name) => 'wwap.' + name;
function shape(r, name, critical = []) {
  const schema = definitions[type(name)];
  assert.equal(r.type, type(name));
  assert.equal(r.version, 1);
  for (const k of schema.required) assert(Object.hasOwn(r, k), name + ' missing ' + k);
  for (const k of Object.keys(r)) assert(Object.hasOwn(schema.properties, k), name + ' unknown ' + k);
  if (name !== 'answer') assert.deepEqual(r.critical_extensions ?? [], critical); // checkReceipt handles charge/1.
}
const instant = (s) => assert.equal(new Date(s).toISOString().replace('.000Z', 'Z'), s);
function period(start, end, at, days = 90) {
  instant(start);
  instant(end);
  instant(at);
  assert(Date.parse(end) - Date.parse(start) <= days * 86400000);
  assert(start <= at && at < end, 'outside period');
}
const info = (b, media_type) => ({ size: String(b.length), media_type, digest: raw(b) });
export const who = (r) => digest(r);
export const evidenceOf = (r) => ({ identity_records: [r], revocations: [], delegations: [] });

// One configured provider name. We only accept its first record and direct grants.
export class Buyer {
  constructor(owner, provider, service, input, rail = 'none', policy = echo) {
    this.owner = owner;
    this.provider = provider;
    this.service = service;
    this.input = input;
    this.policy = policy;
    this.rail = rail;
    this.caller = who(owner.identity);
    this.grants = new Map();
  }
  learn(e) {
    empty(e.revocations);
    assert(e.identity_records.length <= 1);
    for (const first of e.identity_records) {
      shape(first, 'identity');
      assert.equal(first.sequence, '0');
      assert.equal(first.previous, null);
      assert.equal(first.identity, null);
      assert.equal(first.threshold, 1);
      assert.equal(first.keys.length, 1);
      assert.equal(digest(first), this.provider, 'unexpected provider');
      check(first, type('identity'), first.keys[0]);
      this.root = first.keys[0];
    }
    assert(this.root);
    for (const grant of e.delegations) {
      shape(grant, 'delegation');
      assert.equal(grant.identity, this.provider);
      assert.equal(grant.identity_sequence, '0');
      check(grant, type('delegation'), this.root);
      const days = grant.purposes.includes('recover') ? 30 : 400;
      period(grant.not_before, grant.expires_at, grant.not_before, days);
      this.grants.set(digest(grant), grant);
    }
  }
  verify(r, name, purpose, at, critical) {
    shape(r, name, critical);
    assert.equal(r.issuer, this.provider);
    const kid = r.signatures[0].key_id;
    let key = this.root;
    if (kid !== key.key_id) {
      const grant = [...this.grants.values()].find(
        (g) =>
          g.key.key_id === kid && g.purposes.includes(purpose) && g.not_before <= at && at < g.expires_at
      );
      assert(grant, 'no grant for ' + purpose);
      key = grant.key;
    }
    check(r, type(name), key);
  }
  manifest(m, at = now()) {
    shape(m, 'manifest');
    this.learn(m);
    this.verify(m, 'manifest', 'offer', at);
    period(m.issued_at, m.expires_at, at);
    assert(m.suites.includes(this.owner.identity.keys[0].suite));
    this.assets = new Map(m.assets.map((a) => [a.asset_id, a.exponent]));
    assert.equal(this.assets.size, m.assets.length);
    const offers = m.services.filter((s) => s.service_id === this.service);
    assert.equal(offers.length, 1);
    const [s] = offers;
    if (this.policy.kind) assert.equal(s.kind, this.policy.kind);
    this.media = this.policy.types.find((m) => s.input_types.includes(m) && s.output_types.includes(m));
    assert(s.rights.includes('read') && this.media, 'no compatible service');
    assert(m.payment.some((p) => p.rail === this.rail && p.record_keeper === this.provider));
  }
  signed(name, fields) {
    const { privateKey, identity } = this.owner;
    const r = {
      type: type(name),
      version: 1,
      caller: this.caller,
      audience: this.provider,
      issued_at: now(),
      ...fields,
    };
    return signRecord(privateKey, identity.keys[0], r);
  }
  ask() {
    const record = this.signed('request', {
      request_id: id(),
      service_id: this.service,
      input: info(this.input, this.media),
      usage: ['read'],
      payment: [{ rail: this.rail, record_keeper: this.provider }],
      required_profiles: [],
      optional_profiles: [],
      expires_at: now(300),
    });
    return {
      record,
      with: [],
      input: this.input.toString('base64url'),
      evidence: evidenceOf(this.owner.identity),
    };
  }
  terms(request, reply, at) {
    const req = request.record;
    period(req.issued_at, req.expires_at, at);
    check(req, type('request'), this.owner.identity.keys[0]);
    assert.equal(req.caller, this.caller);
    assert.equal(req.audience, this.provider);
    assert.equal(req.service_id, this.service);
    assert.deepEqual(req.input, info(this.input, this.media));
    assert.deepEqual(req.usage, ['read']);
    assert.deepEqual(req.payment, [{ rail: this.rail, record_keeper: this.provider }]);
    empty(req.required_profiles);
    empty(req.optional_profiles);
    exact(reply, ['record', 'evidence', 'with', 'objects']);
    this.learn(reply.evidence);
    const q = reply.record;
    this.verify(q, 'quote', 'offer', at, this.policy.quoteExtensions);
    period(q.issued_at, q.expires_at, at);
    assert.equal(q.caller, this.caller);
    assert.equal(q.request_digest, digest(request.record));
    assert.equal(q.service_id, this.service);
    checkPrice(q, this.provider, this.assets, this.rail, this.policy.maximum);
    this.policy.checkQuote?.(q);
    empty(q.selected_profiles);
    empty(q.terms.documents);
    empty(reply.with);
    empty(reply.objects);
    assert(q.terms.rights.includes('read'));
    this.quote = q;
    return q;
  }
  accept(request, reply, at = now()) {
    const q = this.terms(request, reply, at);
    const record = this.signed('acceptance', {
      operation_key: id(),
      quote_digest: digest(q),
      max_total: q.price,
      issued_at: at,
      expires_at: q.expires_at,
    });
    return { record, with: [], evidence: evidenceOf(this.owner.identity) };
  }
  restore(saved, previous) {
    // This is our private store of previously checked evidence, never peer input.
    const at = saved.checked;
    this.manifest(saved.manifest, at);
    const quote = this.terms(saved.request, saved.quote, at);
    const a = previous.record;
    check(a, type('acceptance'), this.owner.identity.keys[0]);
    assert.equal(a.caller, this.caller);
    assert.equal(a.audience, this.provider);
    assert.equal(a.issued_at, at);
    assert.equal(a.expires_at, quote.expires_at);
    assert.equal(a.quote_digest, digest(quote));
    assert.equal(digest(a), saved.acceptance_digest);
    assert.deepEqual(a.max_total, quote.price);
    assert.deepEqual(a.max_total, saved.max_total);
    return a;
  }
  open(a) {
    // Start one second before the only purchase whose reply may be missing.
    const since = new Date(Date.parse(a.issued_at) - 1000).toISOString().slice(0, 19) + 'Z';
    const record = this.signed('open-operations', { since, after: null, nonce: id() });
    return { record, evidence: evidenceOf(this.owner.identity) };
  }
  inspect(a, question, reply, at = now()) {
    // A fresh buyer made exactly one purchase from a seller that keeps its own book.
    exact(reply, ['record', 'with', 'evidence']);
    this.learn(reply.evidence);
    const page = reply.record;
    this.verify(page, 'open-operations-list', 'serve', at);
    instant(page.recorded_at);
    empty(reply.with);
    empty(page.other);
    empty(page.revocations);
    assert.equal(page.identity_sequence, this.owner.identity.sequence);
    assert.equal(page.more, false);
    assert.deepEqual(comparePage(question, page, this.owner.identity.sequence, []), {
      change_applied: true, ask_after: null,
    });
    assert.deepEqual(page.operations, [{
      operation_key: a.operation_key, acceptance_digest: digest(a), caller: this.caller,
      provider: this.provider, record_keeper: this.provider, order_digest: null, delegation: null,
      state: 'ready', still_chargeable: { ...a.max_total, amount: '0' },
    }]);
    // Only a subsequent lookup can establish the answer and any actual charge.
    const row = page.operations[0];
    return {
      operation: row.operation_key, acceptance: row.acceptance_digest,
      state: row.state, still_chargeable: row.still_chargeable.amount,
    };
  }
  lookup(a) {
    const record = this.signed('lookup', {
      operation_key: a.operation_key,
      acceptance_digest: digest(a),
      nonce: id(),
    });
    return { record, evidence: evidenceOf(this.owner.identity) };
  }
  finish(a, reply, op, at = now()) {
    exact(reply, ['operation', 'answer', 'content', 'receipt', 'with', 'objects', 'evidence']);
    empty(reply.objects);
    this.learn(reply.evidence);
    const { operation: o, answer: r, receipt } = reply;
    this.verify(o, 'operation', 'serve', at);
    assert.equal(o.caller, this.caller);
    assert.equal(o.operation_key, a.operation_key);
    assert.equal(o.acceptance_digest, digest(a));
    assert(Array.isArray(reply.with));
    if ((op === 'lookup' && o.state !== 'refused') || reply.with.length) {
      // An accepted operation has both papers on lookup. No re-signing in this example.
      assert.equal(reply.with.length, 2);
      for (const expected of [this.quote, a]) {
        assert.deepEqual(
          reply.with.find((r) => r.type === expected.type),
          expected
        );
      }
    }
    const purchase = {
      operation: o.operation_key,
      quote: a.quote_digest,
      acceptance: o.acceptance_digest,
      amount: a.max_total.amount,
    };
    if (o.state === 'refused' && this.policy.refusal) {
      // WIR-041. Only the keeper can release the amount set aside.
      assert.equal(o.issuer, this.quote.record_keeper);
      assert.equal(o.answer_digest, null);
      assert.equal(o.receipt_digest, null);
      assert.equal(r, null);
      assert.equal(reply.content, null);
      assert.equal(receipt, null);
      return { ...purchase, state: o.state, charged: '0', receipt: null, ...this.policy.refusal(o) };
    }
    this.verify(r, 'answer', 'serve', at);
    assert.equal(r.audience, this.caller);
    assert.equal(o.state, 'ready');
    assert.equal(o.code, null);
    assert.equal(o.answer_digest, digest(r));
    assert.equal(o.receipt_digest, receipt === null ? null : digest(receipt));
    if (receipt !== null) {
      this.verify(receipt, 'receipt', 'record-payment', at);
      assert.equal(receipt.provider, this.provider);
      assert.equal(receipt.caller, this.caller);
    }
    checkReceipt(this.quote, receipt, r);
    for (const x of receipt ? [r, receipt] : [r]) {
      assert.equal(x.operation_key, a.operation_key);
      assert.equal(x.acceptance_digest, o.acceptance_digest);
    }
    const content = bytes(reply.content);
    assert(content.length <= 2097152);
    assert.deepEqual(info(content, this.media), r.content);
    const charged = receipt?.charged.amount ?? '0';
    const returned = receipt?.returned.amount ?? '0';
    return {
      ...purchase,
      answer: o.answer_digest,
      content: r.content.digest,
      charged,
      returned,
      net: String(BigInt(charged) - BigInt(returned)),
      receipt: o.receipt_digest,
      receipt_revision: receipt?.revision ?? null,
      ...this.policy.result(content, this.input),
    };
  }
}

// Keep the original example import and its default text policy.
export { Buyer as Echo };
