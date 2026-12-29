import fs from 'node:fs';
import { position } from './balance.mjs';
import { comparePage } from './lists.mjs';
import { balances } from './returns.mjs';
import { reply } from './replies.mjs';
import { requestError, quoteError, convert } from './offer.mjs';
import { agreement, reach } from './extension.mjs';
import { memories } from './memories.mjs';
import { provider } from './provider.mjs';
import { keeper } from './keeper.mjs';
import { bytes, encode, readObject, hash, raw, payload, keyId, unframe, good } from './bytes.mjs';
const inputs = JSON.parse(fs.readFileSync(0));
// The live caller and earlier groups need no message schema or error registry.
const bodyReader = inputs['core/bodies'] && (await import('./bodies.mjs')).checkBody;
const formReader = inputs['core/forms'] && (await import('./forms.mjs')).form;
const identities = inputs['core/identities'] && (await import('./identity.mjs')).identity;
const authority = (inputs['core/signers'] || inputs['core/manifests']) && await import('./authority.mjs');
function otherName(c) {
  const other = 'test-shake256-512';
  return c.algorithms?.includes(other) ? (row) => hash(payload(row), other) : undefined;
}
const checked = (error) => error ? { error } : { accepted: true };
const read = {
  'core/identities': (c) => identities(c, inputs['core/identities'].records),
  'core/memories': memories,
  'core/operations': (c) => provider(c, inputs['core/operations'].records),
  'core/record-keepers': (c) => keeper(c, inputs['core/record-keepers'].records),
  'core/manifests': (c) => authority.manifest(c, inputs['core/manifests'].records),
  'core/signers': (c) => authority.signer(c, inputs['core/signers'].records),
  'core/forms': formReader,
  'core/agreements': agreement,
  'core/reaches': reach,
  'core/requests': (c) => {
    const { records } = inputs['core/requests'];
    return checked(requestError(
      records[c.manifest], records[c.request], Buffer.from(c.input, 'hex'), c.at, c.free
    ));
  },
  'core/quotes': (c) => {
    const { records } = inputs['core/quotes'];
    return checked(quoteError(records[c.request], records[c.quote], c.assets, c.at));
  },
  'core/conversions': (c) => convert(c.amount, c.exponent, c.target_exponent),
  'core/bodies': bodyReader,
  'core/replies': (c) => {
    const { records } = inputs['core/replies'];
    return reply(records[c.quote], records[c.acceptance], records[c.record], c.expected_type, {
      otherName: otherName(c),
      content: typeof c.content === 'string' ? Buffer.from(c.content, 'hex') : undefined,
      answer: records[c.answer],
      beside: c.beside?.map((name) => records[name]),
      first: records[c.first],
    });
  },
  'core/balances': (c) => balances(c.free, c.steps),
  'core/lists': (c) => {
    const { records } = inputs['core/lists'];
    const changes = c.revocations.map((name) => records[name]);
    return comparePage(records[c.question], records[c.list], c.identity_sequence, changes, otherName(c));
  },
  'core/set-aside': (c) => {
    const { records } = inputs['core/set-aside'];
    const rows = c.evidence.map((name) => records[name]);
    return position(records[c.quote], records[c.acceptance], rows, otherName(c)).balance;
  },
  'core/signatures': (c) => ({
    valid: good(c.suite, bytes(c.public_key), Buffer.from(c.message, 'hex'), bytes(c.signature)),
  }),
  'core/frames': (c) => unframe(Buffer.from(c.bytes, 'hex')),
  'core/digests': (c) => {
    if (c.record) {
      const p = payload(c.record);
      if (c.algorithm && c.algorithm !== 'test-shake256-512') throw Error('unsupported algorithm');
      const result = { digest: hash(p, c.algorithm) };
      if (!c.algorithm) result.signed_bytes = p.toString('hex');
      return result;
    }
    return c.public_key
      ? { key_id: keyId(c.suite, bytes(c.public_key)) }
      : { digest: raw(Buffer.from(c.bytes, 'hex')) };
  },
  'core/encoding': (c) => ({ canonical: encode(readObject(Buffer.from(c.bytes, 'hex'))).toString('hex') }),
};
const results = {};
for (const [key, { cases }] of Object.entries(inputs)) {
  if (!Object.hasOwn(read, key)) continue;
  results[key] = Object.create(null);
  for (const c of cases) {
    // A missing algorithm or an execution error cannot establish that a signature is invalid.
    if (key !== 'core/frames' && key !== 'core/encoding')
      results[key][c.id] = read[key](c);
    else {
      try {
        results[key][c.id] = read[key](c);
      } catch (e) {
        if (
          !(
            e instanceof SyntaxError ||
            e.code === 'ERR_ASSERTION' ||
            e.code === 'ERR_ENCODING_INVALID_ENCODED_DATA'
          )
        )
          throw e;
        results[key][c.id] = { error: 'MALFORMED' };
      }
    }
  }
}
console.log(JSON.stringify(results));
