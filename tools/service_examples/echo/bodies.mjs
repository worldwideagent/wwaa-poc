// WIR-043. Check one decoded Core message before checking any signed records inside it.
import assert from 'node:assert/strict';
import { bytes, digest, raw } from './bytes.mjs';
import { standard } from './standard.mjs';

const bodies = standard('schemas/bodies.schema.json').$defs;
const core = standard('schemas/core.schema.json').$defs;
const codes = new Set(
  standard('registries/errors.json').entries.filter((r) => r.status === 'active').map((r) => r.code)
);
const object = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);

// Only the forms used by bodies.schema.json. Embedded records are objects here.
function shape(schema, value) {
  if (schema.$ref) {
    const key = schema.$ref.split('/').at(-1);
    return shape(bodies[key] ?? core[key], value);
  }
  if (schema.anyOf) return schema.anyOf.some((part) => shape(part, value));
  switch (schema.type) {
    case 'null':
      return value === null;
    case 'object':
      if (!object(value)) return false;
      if (!schema.properties) return true;
      return (
        schema.required.every((k) => Object.hasOwn(value, k)) &&
        Object.entries(value).every(([k, v]) =>
          Object.hasOwn(schema.properties, k) ? shape(schema.properties[k], v) : schema.additionalProperties !== false
        )
      );
    case 'array':
      return (
        Array.isArray(value) && value.length >= schema.minItems && value.length <= schema.maxItems &&
        (!schema.uniqueItems || new Set(value).size === value.length) &&
        value.every((v) => shape(schema.items, v))
      );
    case 'string':
      return (
        typeof value === 'string' &&
        (!schema.maxLength || value.length <= schema.maxLength || [...value].length <= schema.maxLength) &&
        (!schema.pattern || new RegExp(schema.pattern).test(value))
      );
    case 'integer':
      return Number.isSafeInteger(value) && value >= schema.minimum && value <= schema.maximum;
    default:
      throw Error('Unexpected message schema');
  }
}

function problem(body) {
  assert(shape(bodies['body.error'], body));
  if (Object.hasOwn(body, 'provider_time')) {
    const stamp = Date.parse(body.provider_time);
    assert(Number.isFinite(stamp) && new Date(stamp).toISOString() === body.provider_time.replace('Z', '.000Z'));
  }
  const missing = body.missing ?? [];
  for (let i = 1; i < missing.length; ++i) assert(missing[i - 1] < missing[i]);
  return { body: 'error', code: codes.has(body.code) ? body.code : null };
}

// A file can be named by a content descriptor or in the evidence of a Trade event.
function collect(value, names) {
  if (Array.isArray(value)) {
    for (const part of value) collect(part, names);
  } else if (object(value)) {
    if (typeof value.digest === 'string') names.add(value.digest);
    if (Array.isArray(value.evidence)) {
      for (const name of value.evidence) names.add(name);
    }
    for (const part of Object.values(value)) collect(part, names);
  }
}

const mismatch = { error: 'BINDING_MISMATCH' };

function read(op, reply, body) {
  if (reply && object(body) && Object.hasOwn(body, 'code')) return problem(body);
  const schema = bodies['body.' + op + (reply ? '-reply' : '')];
  assert(schema && shape(schema, body));
  if (Object.hasOwn(body, 'input')) bytes(body.input);
  if (Object.hasOwn(body, 'operation')) {
    assert(body.operation || body.receipt);
    if (body.content !== null) {
      bytes(body.content);
      if (body.answer === null) return mismatch;
    }
    if (body.answer && (body.operation?.state !== 'ready' || body.operation.answer_digest !== digest(body.answer)))
      return mismatch;
  }
  const files = new Map();
  for (const text of body.objects ?? []) {
    const file = bytes(text);
    files.set(raw(file), file.length);
  }
  if (files.size) {
    const named = new Set();
    collect([body.record, body.records, body.with, body.answer, body.operation, body.receipt], named);
    for (const name of files.keys()) if (!named.has(name)) return mismatch;
  }
  // WIR-030. All files of the offer must arrive together. Submit may carry them in parts.
  if (reply && op === 'quote') {
    const listed = body.record.terms?.documents ?? [];
    assert(Array.isArray(listed));
    const docs = listed.map((d) => d?.content);
    const order = body.record.extensions?.['order/1'];
    if (order) {
      const signed = body.with.find((r) => r.type === 'wwap.order' && digest(r) === order.order_digest);
      if (!signed) return mismatch;
      docs.push(signed.goods);
    }
    let total = 0;
    for (const doc of docs) {
      assert(object(doc));
      const n = files.get(doc.digest);
      if (n === undefined || String(n) !== doc.size) return mismatch;
      total += n;
    }
    assert(total <= 2097152);
  }
  return { body: 'success' };
}

export function checkBody({ operation, reply, body }) {
  try {
    return read(operation, reply, body);
  } catch (error) {
    if (error.code === 'ERR_ASSERTION') return { error: 'MALFORMED' };
    throw error;
  }
}
