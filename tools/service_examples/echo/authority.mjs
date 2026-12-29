// Check a statement against the records it carries and those the receiver already holds.
import { digest, hash, payload } from './bytes.mjs';
import { answer, historyOf, need, Refusal, signatures } from './identity.mjs';
import { form } from './forms.mjs';
import { names, periodError } from './offer.mjs';

const denied = 'NOT_AUTHORIZED';
function structure(record, type) {
  const { error } = form({ record, expected_type: type });
  need(!error, error);
}

// WIR-024. Check ordering before checking the links of each independent history.
function grouped(records) {
  const groups = new Map();
  let last;
  for (const r of records) {
    const id = r.identity ?? hash(payload(r));
    if (id !== last) {
      need(!groups.has(id), 'MALFORMED');
      groups.set(id, []);
      last = id;
    }
    const list = groups.get(id);
    need(!list.length || BigInt(list.at(-1).sequence) <= BigInt(r.sequence), 'MALFORMED');
    list.push(r);
  }
  return groups;
}

function histories(signer, held, seen, incoming) {
  const known = new Map(), ended = new Map();
  function receive(name, records, earlierMessage = false) {
    try {
      const chain = historyOf(records, known.get(name));
      known.set(name, chain);
      if (chain.length > ended.get(name)?.index) ended.delete(name);
    } catch (error) {
      if (!(error instanceof Refusal)) throw error;
      if (error.message === 'IDENTITY_FORKED' && signer !== name) return;
      if (!earlierMessage) throw error;
      if (error.endsPrevious) ended.set(name, { index: Number(records.at(-1).sequence), error });
    }
  }
  for (const [id, list] of grouped(held)) receive(id, list);
  for (const r of seen) receive(r.identity, [r], true);
  for (const [id, list] of grouped(incoming)) receive(id, list);
  if (ended.has(signer)) throw ended.get(signer).error;
  need(known.has(signer));
  return known;
}

function authorized(d, chain, at, revocations, purpose) {
  const changes = chain.slice(Number(d.identity_sequence) + 1);
  if (changes.some((r) => !r.extensions?.['keep-delegations/1']?.includes(digest(d)))) return denied;
  const period = periodError(d, at);
  if (period) return period;
  if (revocations.some((r) => r.identity === d.identity && r.effective_at <= at &&
    BigInt(r.identity_sequence) >= BigInt(d.identity_sequence) && r.delegation_ids.includes(d.delegation_id))) {
    return denied;
  }
  return d.purposes.includes(purpose) ? null : denied;
}

function verify(record, type, at, evidence, held = {}, seen = [], noted) {
  structure(record, type);
  const { signer, purpose } = names('record-types').get(type);
  const id = record[signer];
  const known = histories(id, held.identity_records ?? [], seen, evidence.identity_records);
  const delegations = [...(held.delegations ?? []), ...evidence.delegations];
  const revocations = [...(held.revocations ?? []), ...evidence.revocations];
  for (const [kind, items] of [['wwap.delegation', delegations], ['wwap.revocation', revocations]]) {
    for (const grant of items) {
      structure(grant, kind);
      const authority = known.get(grant.identity)?.[grant.identity_sequence];
      need(authority);
      signatures(grant, [authority]);
    }
  }
  let chain = known.get(id);
  if (noted && digest(record) === digest(noted.record)) {
    need(chain[noted.identity_sequence]);
    chain = chain.slice(0, Number(noted.identity_sequence) + 1);
  }
  const signedBy = signatures(record, [chain.at(-1)], purpose ? delegations.filter((d) => d.identity === id) : []);
  if (signedBy.length) {
    const faults = signedBy.map((d) => authorized(d, chain, at, revocations, purpose));
    need(faults.includes(null), faults[0]);
  }
  return { identity: id, sequence: chain.at(-1).sequence };
}

export function manifest(c, records) {
  return answer(() => {
    const r = records[c.manifest], before = records[c.held];
    const result = verify(r, 'wwap.manifest', c.at, r, before);
    need(r.identity_records[0]?.sequence === '0' && digest(r.identity_records[0]) === r.issuer);
    need(r.identity_records.slice(1).every((entry) => entry.identity === r.issuer));
    need(r.identity_records.at(-1).sequence === result.sequence);
    const period = periodError(r, c.at, 90);
    need(!period, period);
    if (before) {
      need(r.issuer === before.issuer);
      need(BigInt(r.revision) > BigInt(before.revision) || digest(r) === digest(before), 'NOT_CURRENT');
    }
    return result;
  });
}

export function signer(c, records) {
  const expand = (e = {}) => ({
    identity_records: (e.identity_records ?? []).map((k) => records[k]),
    delegations: (e.delegations ?? []).map((k) => records[k]),
    revocations: (e.revocations ?? []).map((k) => records[k]),
  });
  return answer(() => {
    const noted = c.noted && { ...c.noted, record: records[c.noted.record] };
    verify(records[c.record], c.expected_type, c.at, expand(c.evidence), expand(c.held),
      (c.seen ?? []).map((k) => records[k]), noted);
    return { accepted: true };
  });
}
