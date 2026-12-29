// Read a single identity history and return the newest verified key set.
import { bytes, digest, good, hash, payload } from './bytes.mjs';
import { form } from './forms.mjs';
import { names } from './offer.mjs';

const binding = 'BINDING_MISMATCH';
const invalid = 'SIGNATURE_INVALID';
const suite = 'UNSUPPORTED_SUITE';
export class Refusal extends Error {
  constructor(code, endsPrevious = false) {
    super(code);
    this.endsPrevious = endsPrevious;
  }
}
export function need(condition, code = binding) {
  if (!condition) throw new Refusal(code);
}
export function answer(check) {
  try {
    return check();
  } catch (e) {
    if (e instanceof Refusal) return { error: e.message };
    throw e;
  }
}

// WIR-016. A signature counts once in each set the key belongs to.
export function signatures(record, sets, grants = [], retired = []) {
  const keys = new Map();
  for (const { keys: list } of sets) for (const key of list) keys.set(key.key_id, key);
  for (const { key } of grants) keys.set(key.key_id, key);
  const verified = new Set(), skipped = new Set();
  const message = payload(record);
  for (const sig of record.signatures) {
    const id = sig.key_id;
    const key = keys.get(id);
    if (!key && record.version !== 1) continue;
    if (!names('suites').has(sig.suite) || retired.includes(sig.suite)) {
      skipped.add(id);
      continue;
    }
    need(key?.suite === sig.suite && good(key.suite, bytes(key.public_key), message, bytes(sig.value)), invalid);
    verified.add(id);
  }
  for (const id of verified) skipped.delete(id);
  const missing = sets.map(({ keys, threshold }) => threshold - keys.filter((k) => verified.has(k.key_id)).length);
  if (missing.every((count) => count <= 0)) return [];
  const working = grants.filter((d) => verified.has(d.key.key_id));
  if (working.length) return working;
  const possible = missing.every((count, i) =>
    [...skipped].filter((id) => !keys.has(id) || sets[i].keys.some((k) => k.key_id === id)).length >= count);
  throw new Refusal(possible ? suite : invalid);
}

const current = 'shake256-512';
const method = (text) => text.split(':')[0];
const same = (record, text) => hash(payload(record), method(text)) === text;
function transition(history, record, algorithms, retired) {
  const index = Number(record.sequence);
  const prior = history[index - 1];
  const { error } = form({ record, expected_type: 'wwap.identity', algorithms });
  // WIR-019. A successor can end the old keys even when we cannot read it in full.
  const unreadable = ['UNSUPPORTED_RECORD', 'UNSUPPORTED_CRITICAL', suite].includes(error);
  need(!error || unreadable, error);
  need(record.type === 'wwap.identity' && index <= history.length);
  const sets = [];
  if (index) {
    need(prior && record.identity === digest(history[0]) && record.previous);
    if (algorithms.includes(method(record.previous))) need(same(prior, record.previous));
    sets.push(prior);
    if (record.version === 1) {
      need(prior.issued_at <= record.issued_at);
      const { keys, threshold } = record;
      const next = prior.next;
      need(next && next.threshold === threshold &&
        same({ type: 'wwap.key-set', version: 1, keys, threshold }, next.keys_digest), 'NOT_AUTHORIZED');
    }
  }
  if (record.version === 1) sets.push(record);
  else need(prior, 'UNSUPPORTED_RECORD');
  try {
    signatures(record, sets, [], retired);
  } catch (fault) {
    // Showing the committed set is enough when only a suite is missing.
    if (prior && record.version === 1 && fault instanceof Refusal && fault.message === suite)
      throw new Refusal(suite, true);
    throw fault;
  }
  if (error) throw new Refusal(error, Boolean(prior));
  const upgrade = record.extensions?.['rehash/1'];
  if (upgrade && algorithms.includes(upgrade.algorithm)) {
    need(upgrade.digests.length === index && upgrade.digests.every((d, n) =>
      method(d) === upgrade.algorithm && same(history[n], d)));
  }
  if (index === history.length) history.push(record);
  else need(digest(history[index]) === digest(record), 'IDENTITY_FORKED');
}

// WIR-051. A later record already verified and noted before retirement
// also vouches for earlier ones when its new keys use an accepted suite.
function vouches(r, retired) {
  const message = payload(r);
  return r.keys.filter((k) => names('suites').has(k.suite) && !retired.includes(k.suite) &&
    r.signatures.some((s) => s.suite === k.suite && s.key_id === k.key_id &&
      good(k.suite, bytes(k.public_key), message, bytes(s.value)))).length >= r.threshold;
}

export function historyOf(records, confirmed = [], options = {}) {
  const { algorithms = [current], retired = [], recorded = [] } = options;
  const history = [...confirmed];
  const earlier = [...confirmed, ...recorded];
  const noted = new Set(earlier.map(digest));
  let previous;
  for (const record of records) {
    const index = Number(record.sequence);
    if (previous) {
      need(index >= Number(previous.sequence) &&
        (index !== Number(previous.sequence) || hash(payload(record)) !== hash(payload(previous))), 'MALFORMED');
      need(index <= Number(previous.sequence) + 1);
    }
    const known = retired.length && (noted.has(hash(payload(record))) || earlier.some((r) =>
      r.identity === (record.identity ?? hash(payload(record))) &&
      BigInt(r.sequence) > BigInt(record.sequence) && vouches(r, retired)));
    transition(history, record, algorithms, known ? [] : retired);
    previous = record;
  }
  need(history.length);
  if (retired.includes(current)) {
    // WIR-052. Changing digest requires the rehash and the first record after it.
    const bridge = history.some((record, i) => {
      const update = record.extensions?.['rehash/1'];
      if (!update || !algorithms.includes(update.algorithm) || retired.includes(update.algorithm)) return false;
      return noted.has(digest(record)) && (!history[i + 1] || noted.has(digest(history[i + 1]))) &&
        history.slice(i + 1).every((r) => method(r.previous) === update.algorithm &&
          (!r.next || method(r.next.keys_digest) === update.algorithm));
    });
    need(bridge, suite);
  }
  return history;
}

export function identity(c, records) {
  const expand = (list = []) => list.map((id) => records[id]);
  return answer(() => {
    const chain = historyOf(expand(c.identity_records), expand(c.confirmed), {
      algorithms: c.algorithms, recorded: expand(c.recorded), retired: c.retired,
    });
    const { sequence, threshold, keys } = chain.at(-1);
    return { identity: digest(chain[0]), sequence, threshold, key_ids: keys.map((k) => k.key_id) };
  });
}
