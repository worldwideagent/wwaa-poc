// One Core comparison after checking shapes, signatures and authority.
// The saved quote and acceptance are trusted. No order or book proofs here.
import { position } from './balance.mjs';
import { digest, raw } from './bytes.mjs';

const mismatch = { error: 'BINDING_MISMATCH' };
const answer = 'wwap.answer';
const operation = 'wwap.operation';
const receipt = 'wwap.receipt';

function supported(row) {
  return (row.critical_extensions ?? []).every((name) =>
    Object.hasOwn(row.extensions ?? {}, name) &&
    ((row.type === answer && name === 'charge/1') || (row.type === receipt && name === 'charge-until/1'))
  );
}

export function reply(quote, acceptance, row, expected, options = {}) {
  const { otherName, content, beside, first } = options;
  if (row.type !== expected || (options.answer && options.answer.type !== answer)) return mismatch;
  if (!supported(row) || (options.answer && !supported(options.answer))) return { error: 'UNSUPPORTED_CRITICAL' };

  // Share the checks for parties, names, amounts and payees with WIR-041.
  const check = (...papers) => position(quote, acceptance, papers, otherName).balance.errors?.[0];
  const error = options.answer ? check(options.answer, row) : check(row);
  if (error) return { error };
  if (row.type === operation && row.issuer !== quote.issuer && row.state !== 'refused') return mismatch;
  if (row.type !== answer) return { accepted: true };
  if (content && (String(content.length) !== row.content.size || raw(content) !== row.content.digest))
    return mismatch;

  // WIR-050. The buyer can hold the two records from separate replies.
  if (beside) {
    const counts = beside.some((paper) => {
      if (![operation, receipt].includes(paper.type) || !supported(paper)) return false;
      const name = paper.answer_digest;
      if (name !== digest(row) && (!otherName || name !== otherName(row))) return false;
      if (check(row, paper)) return false;
      if (paper.type === operation) return paper.issuer === quote.issuer && paper.state === 'ready';
      return BigInt(paper.charged.amount) > 0n;
    });
    return { accepted: true, counts };
  }

  // WIR-034. A pause at the keeper cannot move the provider's delivery time.
  if (first) {
    if (first.type !== operation || first.issuer !== quote.issuer || first.state !== 'accepted' ||
        first.revision !== '1' || first.recorded_at > acceptance.expires_at || !supported(first) || check(first))
      return mismatch;
    const until = Date.parse(first.recorded_at) + 1000 * quote.terms.deliver_within_seconds;
    const amounts = row.extensions?.['charge/1'] ?? quote.terms.payees.map((p) => p.amount);
    const asks = amounts.some((value) => BigInt(value) > 0n);
    return { accepted: true, late_charge: asks && Date.parse(row.issued_at) >= until };
  }
  return { accepted: true };
}
