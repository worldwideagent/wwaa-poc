// Compare a verified request to the offered service, then a quote to the request.
import { digest, raw } from './bytes.mjs';
import { whole } from './balance.mjs';
import { standard } from './standard.mjs';

const mismatch = 'BINDING_MISMATCH';
const unsupported = 'UNSUPPORTED_CRITICAL';
const offers = (list, pair) => list.some(
  (p) => p.rail === pair.rail && p.record_keeper === pair.record_keeper
);
const includes = (list, names) => names.every((name) => list.includes(name));
const duplicate = (items) => new Set(items).size !== items.length;
export const ordered = (names) => names.every(
  (name, i) => !i || Buffer.compare(Buffer.from(names[i - 1]), Buffer.from(name)) < 0
);
export const profiles = (names) => ordered(names) && names.every((p) => /\/[1-9][0-9]*$/.test(p));

// Only the offline exercises use the additional registries.
const registries = new Map();
export function names(registry) {
  if (!registries.has(registry)) {
    const rows = standard('registries/' + registry + '.json').entries;
    registries.set(registry, new Map(rows.map((r) => [r.name, r])));
  }
  return registries.get(registry);
}

export function instant(s) {
  if (typeof s !== 'string' || s.length !== 20 || s.startsWith('0000')) return NaN;
  const time = Date.parse(s);
  return Number.isFinite(time) && new Date(time).toISOString().replace('.000Z', 'Z') === s ? time : NaN;
}

// WIR-008 and WIR-009. Only a start gets the five-minute allowance.
export function periodError(record, now, days = Infinity) {
  const start = instant(record.not_before ?? record.issued_at);
  const end = instant(record.expires_at);
  const at = instant(now);
  if (!Number.isFinite(at) || !(end > start) || end - start > days * 86400000) return 'MALFORMED';
  if (start > at + 300000) return 'NOT_CURRENT';
  if (at >= end) return record.type === 'wwap.quote' ? 'QUOTE_EXPIRED' : 'NOT_CURRENT';
  return null;
}

export function requestError(manifest, req, bytes, at, free) {
  if (duplicate(manifest.services.map((s) => s.service_id)) ||
      duplicate(manifest.assets.map((a) => a.asset_id)) ||
      !profiles(req.required_profiles) || !profiles(req.optional_profiles) ||
      !ordered(req.usage)) return 'MALFORMED';
  const time = periodError(req, at);
  if (time) return time;
  const service = manifest.services.find((s) => s.service_id === req.service_id);
  if (req.audience !== manifest.issuer || !service ||
      !service.input_types.includes(req.input.media_type) ||
      req.input.size !== String(bytes.length) || req.input.digest !== raw(bytes)) return mismatch;
  if (!names('service-kinds').has(service.kind) || req.usage.some((name) => !names('uses').has(name))) return unsupported;
  if (!includes(manifest.profiles, req.required_profiles)) return 'UNSUPPORTED_PROFILE';
  if (!includes(service.rights, req.usage)) return 'USE_NOT_OFFERED';
  // Only a priced service needs a common way to pay. An empty list states no preference.
  const paid = manifest.payment.filter((p) => p.rail !== 'none');
  if (!free && paid.length && req.payment.length && !req.payment.some((p) => offers(paid, p))) return 'NOT_AVAILABLE';
  return null;
}

export function quoteFor(req, q, at) {
  const { terms, selected_profiles: selected } = q;
  if (!profiles(selected) || !ordered(terms.rights)) return 'MALFORMED';
  const time = periodError(q, at, 90);
  if (time) return time;
  if (q.issuer !== req.audience || q.caller !== req.caller || q.service_id !== req.service_id ||
      q.request_digest !== digest(req) || !includes(terms.rights, req.usage)) return mismatch;
  if (!includes(selected, req.required_profiles) ||
      !includes([...req.required_profiles, ...req.optional_profiles], selected)) return 'UNSUPPORTED_PROFILE';
  return null;
}

// The live buyer instead enforces its own narrower price and payment policy.
export function quoteError(req, q, assets, at) {
  const { terms, price } = q;
  if (!whole(price.amount) || terms.payees.some((p) => !whole(p.amount))) return 'MALFORMED';
  const error = quoteFor(req, q, at);
  if (error) return error;
  if (!assets.some((a) => a.asset_id === price.asset_id && a.exponent === price.exponent)) return 'ASSET_MISMATCH';
  if (!names('refund-rules').has(terms.refund) ||
      terms.payees.some((p) => !names('payee-roles').has(p.role))) return unsupported;
  const keeper = names('rails').get(q.rail)?.record_keeper;
  if (keeper === 'provider') {
    if (q.record_keeper !== q.issuer) return mismatch;
  } else if (keeper === 'neither the provider nor the caller') {
    if ([q.issuer, q.caller].includes(q.record_keeper)) return mismatch;
  } else return unsupported;
  if (q.rail === 'none') {
    if (price.amount !== '0') return mismatch;
  } else if (req.payment.length && !offers(req.payment, q)) return mismatch;
  if (price.amount !== '0' && terms.retain_seconds < 86400) return 'MALFORMED';
  if (terms.payees.reduce((sum, p) => sum + BigInt(p.amount), 0n) !== BigInt(price.amount)) return mismatch;
  return null;
}

// WIR-042. Only for a bridge. A WWAP receiver never rescales a price.
export function convert(amount, exponent, target) {
  if (!whole(amount) || ![exponent, target].every((n) => Number.isInteger(n) && n >= 0 && n <= 30)) {
    return { error: 'MALFORMED' };
  }
  const numerator = BigInt(amount) * 10n ** BigInt(target);
  const denominator = 10n ** BigInt(exponent);
  const units = String(numerator / denominator);
  if (numerator % denominator || !whole(units)) return { error: 'ASSET_MISMATCH' };
  return units;
}
