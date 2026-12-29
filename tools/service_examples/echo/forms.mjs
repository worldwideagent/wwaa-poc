// core/forms. Check one decoded record before authority, time-of-use and signature checks.
import assert from 'node:assert/strict';
import { isDeepStrictEqual } from 'node:util';
import { encode, bytes, keyId } from './bytes.mjs';
import { instant, names, ordered, profiles } from './offer.mjs';
import { standard } from './standard.mjs';
import { shapeReader } from './shape.mjs';

const defs = standard('schemas/core.schema.json').$defs;
// Where this reader implements each Core extension, and whether it is always critical.
const extensionsHere = new Map([
  ['keep-delegations/1', ['wwap.identity', true]], ['rehash/1', ['wwap.identity', false]],
  ['subject-to-availability/1', ['wwap.quote', true]], ['charge/1', ['wwap.answer', true]],
  ['charge-until/1', ['wwap.receipt', false]], ['reversible-until/1', ['wwap.receipt', false]],
  ['records-lost/1', ['wwap.manifest', false]],
]);
const uri = (s) => /^[a-z][a-z0-9+.-]*:[!-~]+$/.test(s);
const different = (rows) => new Set(rows).size === rows.length;
const binding = 'BINDING_MISMATCH';
class Refusal extends Error {}
function requireForm(condition, code = 'MALFORMED') {
  if (!condition) throw new Refusal(code);
}

function extensions(r, shape, implementsNames, algorithms) {
  const all = r.extensions ?? {};
  const required = r.critical_extensions ?? [];
  requireForm(ordered(required));
  if (r.type === 'wwap.revocation') requireForm(!required.length);
  requireForm(required.every((k) => Object.hasOwn(all, k)), 'UNSUPPORTED_CRITICAL');
  for (const [name, value] of Object.entries(all)) {
    const must = required.includes(name);
    const rule = extensionsHere.get(name);
    if (rule && r.type === rule[0]) {
      requireForm(must === rule[1]);
      if (name === 'rehash/1' && typeof value?.algorithm === 'string' && !algorithms.includes(value.algorithm)) {
        continue;
      }
      requireForm(shape(defs[name], value));
      if (name === 'keep-delegations/1') requireForm(ordered(value));
    } else if (Object.hasOwn(implementsNames, name)) {
      const known = implementsNames[name];
      if (known.replaces?.length) {
        requireForm(must && isDeepStrictEqual(value?.replaces, known.replaces));
        requireForm(value.definition === known.definition);
      }
    } else {
      requireForm(names('extensions').has(name) || uri(name));
      requireForm(!must, 'UNSUPPORTED_CRITICAL');
    }
  }
}

function rules(r, check) {
  for (const s of r.signatures) {
    const known = names('suites').get(s.suite);
    const size = bytes(s.value).length;
    requireForm(!known || known.signature === size);
  }
  if (r.expires_at) {
    const duration = (instant(r.expires_at) - instant(r.not_before ?? r.issued_at)) / 86400000;
    requireForm(duration > 0);
    if (r.type === 'wwap.manifest' || r.type === 'wwap.quote') requireForm(duration <= 90);
    if (r.type === 'wwap.delegation') requireForm(duration <= (r.purposes.includes('recover') ? 30 : 400));
  }
  switch (r.type) {
    case 'wwap.identity':
      requireForm(ordered(r.keys.map((k) => k.key_id)) && r.threshold <= r.keys.length);
      if (r.next) requireForm(r.threshold + r.next.threshold <= 16);
      for (const link of [r.identity, r.previous]) requireForm((link === null) === (r.sequence === '0'), binding);
      break;
    case 'wwap.delegation':
      requireForm(ordered(r.purposes));
      requireForm(ordered(r.limits.map((l) => l.asset_id + '\0' + (l.record_keeper ?? ''))));
      break;
    case 'wwap.revocation':
      requireForm(ordered(r.delegation_ids));
      break;
    case 'wwap.manifest':
      requireForm(BigInt(r.revision) <= BigInt(instant(r.issued_at) / 1000));
      requireForm(BigInt(r.limits.max_body_bytes) >= 1048576n);
      requireForm(profiles(r.profiles) && ordered(r.suites));
      requireForm(different(r.assets.map((a) => a.asset_id)) && different(r.services.map((s) => s.service_id)));
      for (const s of r.services) {
        requireForm(ordered(s.rights));
        if (s.price_hint) {
          const asset = r.assets.find((a) => a.asset_id === s.price_hint.asset_id);
          requireForm(!asset || asset.exponent === s.price_hint.exponent, 'ASSET_MISMATCH');
        }
      }
      for (const name of Object.keys(r.endpoints)) requireForm(names('bindings').has(name) || uri(name));
      break;
    case 'wwap.request':
      requireForm(ordered(r.usage) && profiles(r.required_profiles) && profiles(r.optional_profiles));
      break;
    case 'wwap.quote':
      requireForm(profiles(r.selected_profiles) && ordered(r.terms.rights));
      requireForm(ordered(r.terms.documents.map((d) => d.content.digest)));
      requireForm(r.terms.documents.reduce((sum, d) => sum + BigInt(d.content.size), 0n) <= 2097152n);
      requireForm(r.price.amount === '0' || r.terms.retain_seconds >= 86400);
      break;
    case 'wwap.answer':
      requireForm(BigInt(r.content.size) <= 2097152n);
      break;
    case 'wwap.paid-in':
    case 'wwap.paid-out': {
      const missing = r.account === 'missing';
      if (!missing) check('digest', r.account.replace(/^book:/, ''));
      requireForm(r.book !== null || (!missing && !r.account.startsWith('book:')), binding);
      if (r.type === 'wwap.paid-out') requireForm(missing === (r.for === null), binding);
      break;
    }
    case 'wwap.open-operations-list':
      requireForm(ordered(r.revocations) && ordered(r.operations.map((o) => o.acceptance_digest)));
      requireForm(ordered(r.other.map((o) => o.digest)) && ordered(r.balances.map((b) => b.asset_id)));
      requireForm(r.balances.every((b) => b.amount !== '0'));
      break;
  }
}

// Only the exercise uses a placeholder. Expand it before measuring the canonical bytes.
function expanded(record, { replace, size }) {
  const unit = encode(replace).length - 2;
  const extra = size - encode(record).length;
  requireForm(unit > 0 && extra >= 0 && extra % unit === 0);
  const token = replace.repeat(1 + extra / unit);
  const result = JSON.parse(JSON.stringify(record, (_, v) => v === replace ? token : v));
  requireForm(encode(result).length === size);
  return result;
}

export function form({ record, expected_type, algorithms = ['shake256-512'], implements: known = {}, fill }) {
  function check(name, value) {
    if (name === 'instant') requireForm(Number.isFinite(instant(value)));
    if (name === 'digest') {
      const [algorithm, hex] = value.split(':');
      requireForm(algorithms.includes(algorithm), 'UNSUPPORTED_SUITE');
      requireForm(hex.length === 128);
    }
    if (name === 'key') {
      const key = bytes(value.public_key);
      const size = names('suites').get(value.suite)?.public_key;
      requireForm(!size || key.length === size);
      requireForm(value.key_id === keyId(value.suite, key));
    }
  }
  try {
    const shape = shapeReader(defs, check);
    requireForm(record && typeof record === 'object' && !Array.isArray(record));
    const manifest = record.type === 'wwap.manifest';
    const limit = manifest ? 4194304 : 262144;
    if (fill) requireForm(fill.size <= limit, 'TOO_LARGE');
    const r = fill ? expanded(record, fill) : record;
    const size = encode(r).length;
    requireForm(size <= limit, 'TOO_LARGE');
    requireForm(typeof r.type === 'string' && r.type.length > 0);
    requireForm(Number.isSafeInteger(r.version) && r.version >= 1 && r.version <= 65535);
    requireForm(r.type !== 'wwap.key-set' && r.version === 1 &&
      Object.hasOwn(defs, r.type) && r.type.startsWith('wwap.'), 'UNSUPPORTED_RECORD');
    requireForm(r.type === expected_type, binding);
    requireForm(shape(defs[r.type], r));
    if (manifest) {
      const children = [...r.identity_records, ...r.delegations, ...r.revocations];
      const lengths = children.map((child) => encode(child).length);
      requireForm(lengths.every((n) => n <= 262144) && size - lengths.reduce((a, b) => a + b, 0) <= 262144,
        'TOO_LARGE');
    }
    extensions(r, shape, known, algorithms);
    rules(r, check);
    return { accepted: true };
  } catch (e) {
    if (e instanceof assert.AssertionError) return { error: 'MALFORMED' };
    if (e instanceof Refusal) return { error: e.message };
    throw e;
  }
}
