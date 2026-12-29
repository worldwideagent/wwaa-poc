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
    assert.equal(res.statusCode, 200, op);
    assert.equal(res.headers['content-type']?.split(';')[0].trim().toLowerCase(), 'application/json');
    const chunks = [];
    let size = 0;
    for await (const chunk of res) {
      size += chunk.length;
      assert(size <= 4194304);
      chunks.push(chunk);
    }
    return readObject(Buffer.concat(chunks));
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
