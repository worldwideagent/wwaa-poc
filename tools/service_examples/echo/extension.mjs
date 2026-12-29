// WIR-005. These exercises supply shortened records with signatures already checked.
import { digest } from './bytes.mjs';

const carries = (record, name) => record.critical_extensions?.includes(name) ?? false;

function purchase(quote, acceptance) {
  const offer = digest(quote);
  const order = quote.extensions?.['order/1']?.order_digest;
  const accepted = digest(acceptance);
  if (acceptance.quote_digest !== offer || acceptance.caller !== quote.caller ||
      acceptance.audience !== quote.issuer) return null;
  return function member(record) {
    switch (record.type) {
      case 'wwap.quote': return digest(record) === offer;
      case 'wwap.acceptance': return digest(record) === accepted;
      case 'wwap.receipt':
      case 'wwap.operation':
        return record.acceptance_digest === accepted;
      case 'wwap.order': return digest(record) === order;
      case 'wwap.order-consent': return !!order && record.order_digest === order;
      default: return false;
    }
  };
}

export function reach({ quote, acceptance, record, extension }) {
  const member = purchase(quote, acceptance);
  if (member?.(record) && (carries(quote, extension) || carries(acceptance, extension))) return 'purchase';
  return carries(record, extension) ? 'record' : 'nothing';
}

export function agreement({ quote, acceptance, signed, extension, loses }) {
  const denied = { allowed: false, error: 'NOT_AUTHORIZED' };
  const member = purchase(quote, acceptance);
  if (!member) return denied;
  const records = [quote, acceptance, ...signed].filter(member);
  // A direct reference counts. Do not follow a chain of other people's references.
  const changed = new Set(records.filter((r) => carries(r, extension)).map(digest));
  const missing = new Set(loses);
  for (const r of records) {
    const direct = [r.quote_digest, r.acceptance_digest, r.order_digest, r.extensions?.['order/1']?.order_digest];
    if (carries(r, extension) || direct.some((d) => changed.has(d))) {
      missing.delete(r.type === 'wwap.acceptance' ? r.caller : r.issuer);
    }
  }
  return missing.size ? denied : { allowed: true };
}
