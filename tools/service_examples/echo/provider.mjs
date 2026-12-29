// Decisions by one provider. Signatures and the authority of the evidence are inputs.
import { digest } from './bytes.mjs';
import { limits, receiptError } from './balance.mjs';
import { checkPurchase, charge, conflict, decisions, denied, matches, missing, question,
  remember, requireRule, scope, seconds, stale, total } from './decision.mjs';

const busy = 'BUSY';
const zero = { state: 'refused' };
const summary = (x) => ({ state: x.state });
const final = (x) => ['ready', 'failed', 'refused'].includes(x.state);
const own = (q) => q.issuer === q.record_keeper;
function forBuyer(x, signed) {
  requireRule(signed.operation_key === x.a.operation_key && matches(x.a, signed.acceptance_digest));
  requireRule(signed.caller === x.a.caller && signed.issuer === x.q.record_keeper);
}

function checkReceipt(x, receipt, answer) {
  forBuyer(x, receipt);
  const allowed = limits(x.q.terms.payees, answer?.extensions?.['charge/1']);
  const error = receiptError(x.q, receipt, allowed);
  requireRule(!error, error);
  if (answer) requireRule(receipt.answer_digest && matches(answer, receipt.answer_digest));
}

function expire(x, at) {
  if (x.wait || final(x) || x.saved || seconds(at) < x.end) return;
  if (x.state === 'unknown' && !x.open) return;
  if (x.state === 'accepted') x.state = 'failed';
  x.cost = x.open = 0n;
  x.time = at;
}
function listing(request, c, rows, when, room, sequence, revocations, free) {
  const items = [];
  const add = (key, type, row) => {
    if (!request.after || key > request.after) items.push({ key, type, row });
  };
  for (const x of rows) {
    if (x.state === 'refused' || ![x.a.caller, x.q.issuer].includes(request.caller)) continue;
    const content = x.state === 'ready' && seconds(when) < seconds(x.time) + x.q.terms.retain_seconds;
    if (final(x) && !content && !x.open && (!request.since || x.time < request.since)) continue;
    add(digest(x.a), 'operations', { state: x.state, caller: x.a.caller, provider: x.q.issuer,
      record_keeper: x.q.record_keeper, operation_key: x.a.operation_key, acceptance_digest: digest(x.a),
      still_chargeable: { ...x.q.price, amount: String(x.open) },
      delegation: x.grant ? digest(x.grant) : null, order_digest: null });
  }
  for (const row of c.other ?? []) add(row.digest, 'other', row);
  for (const row of c.payments ?? []) {
    if (request.since && request.since <= row.booked_at) {
      add(row.digest, 'other', { type: 'wwap.payment', digest: row.digest, open: { ...row.amount, amount: '0' } });
    }
  }
  const result = { operations: [], other: [], balances: free, more: items.length > room,
    identity_sequence: sequence, revocations: [...revocations].sort() };
  items.sort((a, b) => a.key < b.key ? -1 : 1);
  for (const { type, row } of items.slice(0, room)) result[type].push(row);
  return result;
}

export function provider(c, records) {
  const quotes = c.quotes.map((id) => records[id]);
  const home = quotes[0].issuer, used = new Map(), shown = new Set();
  const known = new Map();
  let book = new Map(), backup, missingRows, restored, announced, sequence = '0';
  const current = () => [...book.values()];
  const count = () => ({ operations: book.size });
  const free = (caller) => BigInt(c.balance) -
    total(current().filter((x) => x.q && x.a.caller === caller && own(x.q)).map((x) => x.cost));
  function reopen() {
    missingRows = announced = undefined;
    for (const x of current()) x.wait = false;
  }
  return decisions(c.steps, (step) => {
    const { do: action, at } = step;
    const r = records[step.record];
    const answer = records[step.answer], receipt = records[step.receipt], newest = records[step.newest];
    if (announced && seconds(at) >= seconds(announced) + 90 * 86400) reopen();
    if (action === 'pause') return count();
    if (action === 'back_up') {
      backup = structuredClone(book);
      return count();
    }
    if (action === 'restore') {
      // The exercise supplies the old decisions through rebuild, never through a lookup.
      missingRows = structuredClone(book);
      book = step.keep ? new Map(step.keep.map((k) => {
        const key = scope(records[k]);
        return [key, book.get(key)];
      })) : structuredClone(backup);
      for (const x of current()) {
        x.wait = !final(x) || (x.cost > 0n && own(x.q));
        x.recheck = x.q && !own(x.q);
      }
      restored = at;
      announced = undefined;
      return count();
    }
    if (action === 'announce') {
      announced = r.issued_at;
      return count();
    }
    if (action === 'rebuild') {
      for (const [key, row] of missingRows) if (!book.has(key)) book.set(key, row);
      reopen();
      return count();
    }
    if (action === 'give_back') {
      const request = records[step.lookup];
      question(used, request, at, home);
      requireRule(request.caller === r.caller, denied);
      requireRule(request.operation_key === r.operation_key &&
        request.acceptance_digest === r.acceptance_digest && r.issuer === home);
      const a = Object.values(records).find((item) =>
        item.type === 'wwap.acceptance' && matches(item, r.acceptance_digest));
      requireRule(a && (!r.receipt_digest || receipt && matches(receipt, r.receipt_digest)));
      const q = quotes.find((q) => matches(q, a.quote_digest));
      requireRule(q);
      const previous = book.get(scope(a));
      const open = BigInt(receipt?.still_chargeable.amount ?? (r.state === 'accepted' ? q.price.amount : '0'));
      const returned = BigInt(receipt?.returned.amount ?? 0);
      const cost = BigInt(receipt?.charged.amount ?? 0) + open - returned;
      const entry = { keys: new Set(), ...previous, a, q, state: r.state, time: r.recorded_at, wait: false,
        end: previous?.end ?? seconds(r.recorded_at) + q.terms.deliver_within_seconds,
        receipt, open, cost, returned, recheck: !own(q) };
      if (receipt) checkReceipt(entry, receipt);
      book.set(scope(a), entry);
      return summary(entry);
    }
    if (action === 'sign_again') {
      const name = digest(r);
      if (r.type === 'wwap.quote') {
        requireRule(quotes.some((item) => digest(item) === name));
        requireRule(at < r.expires_at, 'QUOTE_EXPIRED');
      } else requireRule(current().some((x) => x.stored?.includes(name)));
      return { digest: name };
    }
    if (action === 'accept') {
      const a = records[step.acceptance], grant = records[step.delegation];
      const grants = remember(known, grant);
      const key = scope(a), prior = book.get(key);
      if (prior) {
        requireRule(prior.a ? digest(prior.a) === digest(a) : matches(a, prior.id), conflict);
        // A retry uses the same purchase, including its original delivery deadline.
        expire(prior, at);
        if (grant) prior.keys?.add(grant.key.key_id);
        return summary(prior);
      }
      const q = quotes.find((item) => matches(item, a.quote_digest));
      requireRule(q);
      requireRule(!restored || q.issued_at > restored, 'QUOTE_EXPIRED');
      requireRule(!missingRows || !own(q) || !BigInt(q.price.amount), busy);
      const older = current();
      for (const x of older) expire(x, at);
      const price = checkPurchase(a, q, at, grants, older, free(a.caller), own(q));
      const keys = new Set(grant ? [grant.key.key_id] : []);
      const accepted = { a, q, grant, keys, state: 'accepted', time: at, cost: price, open: price,
        returned: 0n, end: seconds(at) + q.terms.deliver_within_seconds };
      book.set(key, accepted);
      return summary(accepted);
    }
    if (action === 'open_operations') {
      requireRule(!missingRows, busy);
      question(used, r, at, home);
      for (const key of step.evidence ?? []) {
        const doc = records[key];
        if (doc.type === 'wwap.identity' && BigInt(doc.sequence) > BigInt(sequence)) {
          sequence = doc.sequence;
        }
        if (doc.type === 'wwap.revocation') shown.add(digest(doc));
      }
      for (const x of current()) expire(x, at);
      const amount = free(r.caller);
      const balances = amount ? [{ ...quotes[0].price, amount: String(amount) }] : [];
      return listing(r, c, current(), at, step.room ?? 1024, sequence, shown, balances);
    }
    if (['lookup', 'close', 'show_receipt'].includes(action)) {
      if (action === 'close') {
        requireRule(r.audience === home);
        requireRule(seconds(r.issued_at) <= seconds(at) + 300, stale);
      } else question(used, r, at, home);
      const key = scope(r), found = book.get(key);
      if (!found) {
        requireRule(!missingRows, busy);
        requireRule(action === 'close', missing);
        if (quotes.some((q) => q.caller === r.caller && seconds(q.expires_at) + 600 >= seconds(at)))
          book.set(key, { ...zero, id: r.acceptance_digest });
        return zero;
      }
      requireRule(found.a ? matches(found.a, r.acceptance_digest) : r.acceptance_digest === found.id, conflict);
      expire(found, at);
      if (action === 'show_receipt') return { receipt: found.receipt ? digest(found.receipt) : null };
      return summary(found);
    }

    const x = step.of ? book.get(scope(records[step.of])) : current()[0];
    requireRule(x, missing);
    requireRule(!x.wait, busy);
    if (action === 'refund') {
      requireRule(x.state === 'ready', denied);
      requireRule(!x.recheck || newest, busy);
      if (newest) checkReceipt(x, newest);
      const already = BigInt(newest?.returned.amount ?? x.returned);
      const amount = BigInt(step.amount);
      requireRule(amount >= already && amount <= BigInt(x.q.price.amount));
      x.receipt = receipt ?? newest ?? x.receipt;
      x.cost -= amount - x.returned;
      x.returned = amount;
      x.time = at;
      return { returns: String(amount - already) };
    }
    if (action === 'charge_refused') {
      if (newest) checkReceipt(x, newest);
      const stop = records[step.refusal];
      if (stop) {
        forBuyer(x, stop);
        requireRule(stop.state === 'refused');
      }
      if (stop && !newest?.answer_digest && !BigInt(newest?.charged.amount ?? 0)) {
        Object.assign(x, { time: at, state: 'failed', cost: 0n, open: 0n });
      }
      return summary(x);
    }
    expire(x, at);
    if (action === 'store') {
      if (seconds(at) >= x.end) return summary(x);
      requireRule(!final(x));
      if (answer) charge(x.q, x.a, answer);
      x.saved = true;
      x.answer = answer;
      return summary(x);
    }
    requireRule(action === 'finish');
    const { state } = step;
    requireRule(!final(x) && ['unknown', 'ready', 'failed'].includes(state));
    if (state === 'ready') {
      const result = answer ?? x.answer;
      const bill = charge(x.q, x.a, result);
      const paid = total(bill);
      requireRule(x.saved || seconds(at) < x.end || (!paid && x.state === 'unknown'), denied);
      requireRule(!x.recheck || newest, busy);
      // A reservation observed on recovery precedes the new charge.
      const reserved = x.recheck && newest && newest.still_chargeable.amount === x.q.price.amount;
      if (reserved) checkReceipt(x, newest);
      const proof = reserved ? receipt : newest ?? receipt;
      if (proof) {
        checkReceipt(x, proof, result);
        requireRule(proof.answer_digest && proof.still_chargeable.amount === '0');
      }
      x.answer = result;
      x.open = 0n;
      x.cost = paid;
    } else if (state === 'failed') x.cost = x.open = 0n;
    x.state = state;
    x.receipt = receipt ?? newest;
    x.stored = (step.stored ?? []).map((k) => digest(records[k]));
    x.time = at;
    expire(x, at);
    return summary(x);
  });
}
