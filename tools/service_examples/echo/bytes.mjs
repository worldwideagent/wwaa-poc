// Standalone WWAP Core experiment. Node's standard library only.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { standard } from './standard.mjs';

const registry = standard('registries/frame-operations.json');
const prefix = Buffer.from('WWAP\x53');
const operations = new Map(registry.entries.filter((r) => r.status === 'active').map((r) => [r.name, r]));
const lengths = new Map([
  ['slh-dsa-shake-128s', [32, 7856]],
  ['slh-dsa-shake-128f', [32, 17088]],
  ['slh-dsa-shake-256s', [64, 29792]],
  ['slh-dsa-shake-256f', [64, 49856]],
  ['ml-dsa-65', [1952, 3309]],
]);
export const id = () => randomBytes(16).toString('base64url');
export const now = (offset = 0) => new Date(Date.now() + offset * 1000).toISOString().slice(0, 19) + 'Z';
export function bytes(s) {
  const b = Buffer.from(s, 'base64url');
  assert.equal(b.toString('base64url'), s, 'binary spelling');
  return b;
}

// WIR-001/002. Sort by UTF-16 code units, including names that look like numbers.
function json(x, depth = 0) {
  if (typeof x === 'string') assert(x.isWellFormed());
  if (typeof x === 'number') assert(Number.isSafeInteger(x) && !Object.is(x, -0));
  if (x === null || typeof x !== 'object') {
    assert(x !== undefined);
    return JSON.stringify(x);
  }
  assert(depth < 64);
  if (Array.isArray(x)) return '[' + x.map((v) => json(v, depth + 1)).join(',') + ']';
  return (
    '{' +
    Object.keys(x)
      .sort()
      .map((k) => json(k) + ':' + json(x[k], depth + 1))
      .join(',') +
    '}'
  );
}
export const encode = (x) => Buffer.from(json(x));
export function readObject(b) {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);
  let quoted = false,
    depth = 0,
    members = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted && c === '\\') {
      i++;
      continue;
    }
    if (c === '"') quoted = !quoted;
    if (!quoted && c === ':') members++;
    if (!quoted && (c === '[' || c === '{')) assert(++depth <= 64);
    if (!quoted && (c === ']' || c === '}')) depth--;
  }
  const obj = JSON.parse(text, (k, v, ctx) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) members -= Object.keys(v).length;
    if (typeof v === 'number') assert(Number.isSafeInteger(v) && String(v) === ctx.source);
    if (typeof v === 'string') assert(v.isWellFormed());
    assert(k.isWellFormed());
    return v;
  });
  // JSON.parse collapses equal names. Every unquoted colon must have survived.
  assert(members === 0 && obj && typeof obj === 'object' && !Array.isArray(obj));
  return obj;
}
export function decode(b) {
  const x = readObject(b);
  // WIR-045 requires canonical frames. Equality also rejects duplicate keys and number spellings.
  assert(encode(x).equals(b), 'noncanonical frame');
  return x;
}
export function headerFor(operation, reply, length) {
  const entry = operations.get(operation);
  assert(entry && length <= entry.max_body, 'operation or body length');
  const b = Buffer.alloc(12);
  prefix.copy(b);
  b[5] = entry.code;
  b.writeUInt16BE(Number(reply), 6);
  b.writeUInt32BE(length, 8);
  return b;
}
export function frame(operation, body, reply = false) {
  const b = encode(body);
  return Buffer.concat([headerFor(operation, reply, b.length), b]);
}
export function unframe(b) {
  assert(b.length >= 12);
  assert(b.subarray(0, 5).equals(prefix));
  const code = b[5],
    entry = registry.entries.find((e) => e.code === code && e.status === 'active');
  if (!entry) return { error: 'UNSUPPORTED_RECORD' };
  const length = b.readUInt32BE(8),
    flag = b.readUInt16BE(6);
  assert(flag <= 1);
  if (length > entry.max_body) return { error: 'TOO_LARGE' };
  assert.equal(b.length, length + 12);
  return { operation: code, response: flag === 1, body: decode(b.subarray(12)) };
}
const domain = (label, b) => Buffer.concat([Buffer.from(label + '\0'), b]);
export const hash = (p, name = 'shake256-512') =>
  name + ':' + createHash('shake256', { outputLength: 64 }).update(domain(name, p)).digest('hex');
export const raw = (b) => hash(domain('wwap.raw/1', b));
export function signed(expected, record) {
  assert.equal(record.type, expected);
  assert.equal(record.version, 1);
  return payload(record);
}
export function payload({ signatures, ...fields }) {
  return domain(fields.type + '/' + fields.version, encode(fields));
}
export const digest = (r) => hash(signed(r.type, r));
export function keyId(suite, pub) {
  return 'k' + raw(domain(suite, pub)).split(':')[1].slice(0, 32);
}
export function publicOf(suite, pub) {
  assert.equal(pub.length, lengths.get(suite)[0]);
  return createPublicKey({ format: 'raw-public', key: pub, asymmetricKeyType: suite });
}
export function good(suite, pub, message, sig) {
  return sig.length === lengths.get(suite)[1] && verify(null, message, publicOf(suite, pub), sig);
}
export function check(record, expected, key) {
  const b = signed(expected, record);
  const { suite, key_id, public_key } = key;
  const pub = bytes(public_key);
  assert.equal(keyId(suite, pub), key_id);
  assert.equal(record.signatures.length, 1, 'only direct single signatures here');
  const [sig] = record.signatures;
  assert.equal(sig.key_id, key_id);
  assert.equal(sig.suite, suite);
  assert(good(suite, pub, b, bytes(sig.value)), 'signature');
}
export function signRecord(privateKey, key, record) {
  const { suite, key_id } = key;
  const value = sign(null, signed(record.type, record), privateKey).toString('base64url');
  return { ...record, signatures: [{ suite, key_id, value }] };
}
export function first(suite = 'slh-dsa-shake-128f') {
  const pair = generateKeyPairSync(suite);
  const rawKey = pair.publicKey.export({ format: 'raw-public' });
  const key = { suite, key_id: keyId(suite, rawKey), public_key: rawKey.toString('base64url') };
  const identity = signRecord(pair.privateKey, key, {
    type: 'wwap.identity',
    version: 1,
    sequence: '0',
    identity: null,
    previous: null,
    keys: [key],
    threshold: 1,
    next: null,
    issued_at: now(),
    nonce: id(),
  });
  return { privateKey: pair.privateKey, identity };
}
