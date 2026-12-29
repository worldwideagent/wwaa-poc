// Core WIR-055. The records and signatures have already been checked.
import { digest } from './bytes.mjs';

export function comparePage(question, page, sequence, revoked, otherName) {
  const mismatch = { error: 'BINDING_MISMATCH' };
  if (page.caller !== question.caller || page.issuer !== question.audience || page.nonce !== question.nonce)
    return mismatch;
  for (const row of page.operations) {
    if (page.issuer !== row.provider && page.issuer !== row.record_keeper) return mismatch;
    if (page.caller !== row.caller && page.caller !== row.provider && row.order_digest === null) return mismatch;
  }

  // Two sorted arrays share one place to resume. Balances have no part in it.
  const names = [...page.operations.map((row) => row.acceptance_digest), ...page.other.map((row) => row.digest)];
  if (page.more && !names.length) return mismatch;
  if (question.after !== null && names.some((name) => name <= question.after)) return mismatch;
  const next = page.more ? names.reduce((a, b) => (a > b ? a : b)) : null;

  const listed = new Set(page.revocations);
  const current = BigInt(page.identity_sequence) >= BigInt(sequence);
  const applied = revoked.every(
    (r) => r.effective_at <= page.recorded_at && (listed.has(digest(r)) || (otherName && listed.has(otherName(r)))),
  );
  return { change_applied: current && applied, ask_after: next };
}
