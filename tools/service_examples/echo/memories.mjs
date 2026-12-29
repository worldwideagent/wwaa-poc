// WIR-021/023. The exercise supplies verified changes for one identity.
// Grant labels stand in for unique records here. Real changes must name their digests.
import { instant } from './offer.mjs';

export function memories({ room, steps }) {
  const grants = new Map(), changes = [];
  let sequence = null, time = null, missing = -1n, lost, last;
  let stopped = [];
  const max = (a, b) => a > b ? a : b;
  const later = (a, b) => BigInt(a) > BigInt(b);
  const covers = (r, id, n) => !later(n, r.identity_sequence) && r.delegation_ids.includes(id);
  const ended = (id, n) => changes.some((r) => later(r.sequence, n) && !r.keeps.includes(id));

  function needed(r, at) {
    return r.delegation_ids.some((id) => {
      const grant = grants.get(id);
      if (!grant) return !ended(id, r.identity_sequence);
      return grant.expires_at > at && covers(r, id, grant.identity_sequence) &&
        !ended(id, grant.identity_sequence);
    });
  }
  function retain(r, at) {
    if (!needed(r, at)) return;
    if (r.delegation_ids.every((id) => stopped.some((s) => covers(s, id, r.identity_sequence)))) return;
    if (stopped.length < room) stopped.push(r);
    else missing = max(missing, BigInt(r.identity_sequence));
  }
  function receive({ at, asked_at, sequence: n, keeps = [], delegations = [], revocations = [] }) {
    time ??= at;
    if (asked_at) {
      time = max(time, asked_at);
      if (lost && asked_at > lost) lost = undefined;
    }
    if (n !== undefined && (sequence === null || later(n, sequence))) {
      sequence = n;
      changes.push({ sequence, keeps });
    }
    for (const grant of delegations) grants.set(grant.delegation_id, grant);
    stopped = stopped.filter((r) => needed(r, at));
    for (const r of revocations) retain(r, at);
  }
  function tidy(at) {
    const held = stopped.length;
    stopped = stopped.filter((r) => needed(r, at));
    if (held) last = at;
    if (stopped.length || !last) return;
    let idle = last;
    for (const d of grants.values()) {
      if (!ended(d.delegation_id, d.identity_sequence)) idle = max(idle, d.expires_at);
    }
    if (instant(at) - instant(idle) < 400 * 86400000) return;
    sequence = time = null;
    missing = -1n;
    lost = undefined;
    changes.length = 0;
    grants.clear();
  }
  function use({ at, delegation_id: id, spend, recent_seconds }) {
    const d = grants.get(id);
    const refused = { error: 'NOT_AUTHORIZED' };
    if (!d) return { error: 'SIGNATURE_INVALID' };
    if (ended(id, d.identity_sequence)) return refused;
    if (at >= d.expires_at) return { error: 'NOT_CURRENT' };
    if (stopped.some((r) => covers(r, id, d.identity_sequence))) return refused;
    const gap = missing >= BigInt(d.identity_sequence);
    if (spend && gap) return refused;
    if (spend && lost) return { error: 'BUSY' };
    if (gap || lost || instant(at) - instant(time) > recent_seconds * 1000) return { report: 'as-of', time };
    return { report: 'current' };
  }
  return steps.map((step) => {
    if (step.do === 'use' || step.do === 'receive') last = step.at;
    switch (step.do) {
      case 'receive': receive(step); break;
      case 'lose': lost = step.at; break;
      case 'use': return use(step);
      case 'tidy': tidy(step.at); break;
      default: throw Error('Unknown memory step');
    }
    return { sequence, revocations: stopped.map((r) => r.digest).sort(), time };
  });
}
