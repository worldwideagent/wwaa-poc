// Offline decisions after signature checks. Times are instants in the supplied messages.
import { digest, hash, payload } from './bytes.mjs';
import { instant } from './offer.mjs';
import { limits } from './balance.mjs';

export const binding = 'BINDING_MISMATCH';
export const denied = 'NOT_AUTHORIZED';
export const conflict = 'OPERATION_KEY_CONFLICT';
export const missing = 'OPERATION_NOT_FOUND';
export const stale = 'NOT_CURRENT';
export const seconds = (s) => instant(s) / 1000;
export const utc = (t) => new Date(t * 1000).toISOString().replace('.000Z', 'Z');
export const scope = (a) => JSON.stringify([a.audience, a.caller, a.operation_key]);
export const matches = (r, text) => hash(payload(r), text.split(':')[0]) === text;
export const total = (amounts) => amounts.reduce((v, n) => v + BigInt(n), 0n);
export class DecisionError extends Error {}
export function requireRule(ok, code = binding) {
  if (!ok) throw new DecisionError(code);
}
export function decisions(steps, run) {
  return steps.map((step) => {
    try {
      return run(step);
    } catch (error) {
      if (error instanceof DecisionError) return { error: error.message };
      throw error;
    }
  });
}
export function question(used, r, at, audience) {
  requireRule(r.audience === audience);
  const tag = JSON.stringify([r.caller, r.nonce]);
  const now = seconds(at);
  requireRule(Math.abs(now - seconds(r.issued_at)) <= 300 && !(used.get(tag) >= now - 300), stale);
  used.set(tag, now);
}

export function charge(q, a, answer, different = binding) {
  if (answer) {
    requireRule((answer.critical_extensions ?? []).every((k) => k === 'charge/1'), 'UNSUPPORTED_CRITICAL');
    requireRule(answer.operation_key === a.operation_key && answer.audience === a.caller && answer.issuer === a.audience);
    requireRule(matches(a, answer.acceptance_digest), different);
  }
  const rows = q.terms.payees;
  const amounts = answer?.extensions?.['charge/1'] ?? rows.map((p) => p.amount);
  requireRule(limits(rows, amounts));
  return amounts;
}

function allowance(d, q) {
  const rows = d.limits.filter((v) => v.asset_id === q.price.asset_id && v.exponent === q.price.exponent);
  return rows.find((v) => v.record_keeper === q.record_keeper) ?? rows.find((v) => v.record_keeper === null);
}
// The exercises supply verified delegations. One key may have several at once.
export function remember(known, grant) {
  if (!grant) return [];
  const key = grant.key.key_id;
  if (!known.has(key)) known.set(key, new Map());
  const all = known.get(key);
  all.set(digest(grant), grant);
  return all.values();
}
export function checkPurchase(a, q, at, grants, previous, free, keep) {
  requireRule(q && q.issuer === a.audience && q.caller === a.caller && a.expires_at <= q.expires_at);
  requireRule(!previous.some((x) => x.state !== 'refused' && digest(x.q) === digest(q)), conflict);
  requireRule(a.max_total.asset_id === q.price.asset_id && a.max_total.exponent === q.price.exponent,
    'ASSET_MISMATCH');
  const price = BigInt(q.price.amount);
  requireRule(BigInt(a.max_total.amount) >= price, 'LIMIT_TOO_LOW');
  for (const grant of grants) {
    if (grant.expires_at <= at) continue;
    requireRule(grant.identity === a.caller && grant.purposes.includes('spend'), denied);
    const limit = allowance(grant, q);
    if (BigInt(a.max_total.amount) > 0n) {
      requireRule(limit && BigInt(a.max_total.amount) <= BigInt(limit.max_per_operation), denied);
      if (keep) {
        const related = previous.filter((x) => x.state !== 'refused' &&
          x.keys.has(grant.key.key_id) &&
          x.a.caller === a.caller && allowance(grant, x.q) === limit);
        requireRule(total(related.map((x) => x.cost)) + price <= BigInt(limit.max_total), denied);
      }
    }
  }
  requireRule(at < a.expires_at && seconds(a.issued_at) <= seconds(at) + 300, stale);
  requireRule(!keep || free === undefined || price <= free, 'FUNDS_NOT_AVAILABLE');
  return price;
}
