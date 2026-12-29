// WIR-043 and WIR-045. The same signed records travel over either binding.
import assert from 'node:assert/strict';
import { request as https } from 'node:https';
import { connect } from 'node:tls';
import { encode, decode, readObject, frame, headerFor, unframe } from './bytes.mjs';

const paths = {
  manifest: '/wwap/manifest',
  quote: '/wwap/v1/quotes',
  accept: '/wwap/v1/consultations',
  lookup: '/wwap/v1/operations/lookup',
  'open-operations': '/wwap/v1/operations/open',
  find: '/wwap/v1/mesh/find',
  put: '/wwap/v1/mesh/put',
};

export function binding(mode) {
  if (mode === 'https')
    return { pack: (op, body) => (op === 'manifest' ? null : encode(body)), acceptance: decode, send: web };
  assert.equal(mode, 'frame-stream');
  return {
    pack: frame,
    send: stream,
    acceptance: (sent) => {
      const prior = unframe(sent);
      assert(prior.operation === headerFor('accept', false, 0)[5] && !prior.response);
      return prior.body;
    },
  };
}

export class Busy extends Error {
  constructor(seconds) {
    super('BUSY');
    this.seconds = seconds;
  }
}

export function webReader(op, status, type) {
  // WIR-046. Only a find may ask this example to wait. HTTP status alone is insufficient.
  if (op === 'find' && (status === 429 || status === 503) && type === 'application/problem+json') {
    return bytes => {
      const problem = readObject(bytes);
      const seconds = problem.retry_after_seconds;
      assert.equal(problem.code, 'BUSY');
      assert.equal(problem.status, status);
      for (const text of [problem.type, problem.title]) assert(typeof text === 'string' && text.length <= 2048);
      assert(Number.isSafeInteger(seconds) && seconds >= 0 && seconds <= 31536000);
      throw new Busy(seconds);
    };
  }
  assert.equal(status, 200, op);
  assert.equal(type, 'application/json');
  return readObject;
}

async function web(address, op, body) {
  const headers = body ? { 'Content-Type': 'application/json', 'Content-Length': body.length } : {};
  const res = await new Promise((resolve, reject) => {
    const req = https(
      { agent: false, ...address, method: body ? 'POST' : 'GET', path: paths[op], headers },
      resolve
    );
    req.on('error', reject);
    req.setTimeout(90000, () => req.destroy(new Error('timeout')));
    req.end(body);
  });
  try {
    // Only a completed call. No redirects or asynchronous delivery in this example.
    const type = res.headers['content-type']?.split(';')[0].trim().toLowerCase();
    const read = webReader(op, res.statusCode, type);
    const chunks = [];
    let size = 0;
    for await (const chunk of res) {
      size += chunk.length;
      assert(size <= 4194304);
      chunks.push(chunk);
    }
    return read(Buffer.concat(chunks));
  } finally {
    res.destroy();
  }
}

async function stream(address, op, request) {
  const conn = connect(address);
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
