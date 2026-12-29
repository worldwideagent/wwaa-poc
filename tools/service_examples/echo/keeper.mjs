// WIR-041 and WIR-054. The keeper holds the price and never supplies an answer.
import { digest } from './bytes.mjs';
import { checkPurchase, charge, conflict, decisions, denied, matches, missing, question,
  remember, requireRule, scope, seconds, total, utc } from './decision.mjs';

function checkOrder(q, order, keeper) {
  requireRule(q?.record_keeper === keeper);
  requireRule((q.critical_extensions ?? []).every((n) => n === 'order/1'), 'UNSUPPORTED_CRITICAL');
  const sale = q.extensions?.['order/1'];
  if (sale) {
    requireRule(order?.record_keeper === keeper && matches(order, sale.order_digest));
    requireRule(order.issuer === q.issuer && order.caller === q.caller && order.rail === q.rail);
    requireRule(total(q.terms.documents.map((row) => row.content.size)) + BigInt(order.goods.size) <= 2097152n,
      'MALFORMED');
  }
}
function visible(x, caller) {
  return [x.a.caller, x.a.audience, x.order?.arbiter].includes(caller) ||
    x.order?.slices.some((s) => s.payee === caller || s.event_by === caller);
}
function report(x) {
  const money = (amount) => x.q ? { ...x.q.price, amount: String(amount) } : null;
  const result = { state: x.state,
    charged: money(total(x.amounts ?? [])),
    still_chargeable: money(x.open), payees: x.amounts ?? x.q?.terms.payees.map(() => '0') ?? [] };
  if (x.open && x.moved) result.charge_until = utc(x.until);
  return result;
}

function listing(book, request, owner) {
  const operations = [];
  for (const x of book.rows.values()) {
    if (x.state === 'refused' || !visible(x, request.caller)) continue;
    if (!x.open && (!request.since || request.since > x.time)) continue;
    const acceptance_digest = digest(x.a);
    if (request.after && request.after >= acceptance_digest) continue;
    operations.push({ acceptance_digest, operation_key: x.a.operation_key, state: x.state,
      caller: x.a.caller, provider: x.a.audience, record_keeper: x.q.record_keeper,
      order_digest: x.order ? digest(x.order) : null, delegation: x.grant ? digest(x.grant) : null,
      still_chargeable: { ...x.q.price, amount: String(x.open) } });
  }
  operations.sort((a, b) => a.acceptance_digest < b.acceptance_digest ? -1 : 1);
  const balances = owner.caller === request.caller && book.free ?
    [{ ...owner.price, amount: String(book.free) }] : [];
  return { identity_sequence: '0', revocations: [], operations, balances, other: [], more: false };
}

// A short interruption moves nothing. One extension hour per date in a rolling day.
function moveDeadline(x, step) {
  if (x.order || !x.open || x.begins === step.begins) return;
  const start = seconds(step.begins), end = seconds(step.at);
  if (start > x.until || end - start <= 300) return;
  x.until += end - start;
  if (!x.bonus || end >= x.bonus + 86400) {
    x.until += 3600;
    x.bonus = end;
  }
  x.begins = step.begins;
  x.time = step.at;
  x.moved = true;
}

export function keeper(c, records) {
  const keeper = c.record_keeper, quotes = c.quotes.map((key) => records[key]);
  const initial = { free: c.balance === undefined ? undefined : BigInt(c.balance),
    rows: new Map(), used: new Map(), notes: [0], known: new Map() };
  const copies = new Map([['first', initial]]);
  let note = 0, serial = 0;
  return decisions(c.steps, (step) => {
    const { at, do: action } = step;
    const label = step.copy ?? 'first';
    const book = copies.get(label);
    function commit(mutate) {
      if (book.notes.at(-1) !== note) book.stopped = true;
      requireRule(!book.stopped, 'BUSY');
      // A crash step can cut the write between changing the book and publishing the note.
      book.before = structuredClone(book.rows);
      mutate();
      note = ++serial;
      book.notes.push(note);
    }
    // One note survives outside every copy. Only the changes through that note count.
    switch (action) {
      case 'copy':
        copies.set(step.as, structuredClone(book));
        return { copies: copies.size };
      case 'lose_note':
        note = null;
        return { operations: book.rows.size };
      case 'crash':
        book.pending = true;
        note = book.notes.at(-2);
        return { operations: book.rows.size };
      case 'start': {
        book.stopped = !book.notes.includes(note);
        if (!book.stopped) {
          note = book.notes.at(-1);
          book.pending = false;
        }
        return book.stopped ? { error: 'BUSY' } : { operations: book.rows.size };
      }
    }
    if (book.stopped && !['lookup', 'close'].includes(action)) requireRule(false, 'BUSY');
    const a = records[step.acceptance], record = records[step.record];
    const key = a && scope(a);
    const rows = [...book.rows.values()];
    // WIR-053. A stopped copy may show only what it had confirmed.
    const row = (book.pending ? book.before : book.rows).get(key);
    if (action === 'pause') {
      commit(() => {
        for (const x of rows) if (!a || row === x) moveDeadline(x, step);
      });
      return row ? report(row) : { operations: rows.length };
    }
    if (action === 'sign_again') {
      const name = digest(record);
      requireRule(rows.some((x) => x.receipts?.includes(name)));
      return { digest: name };
    }
    if (action === 'open_operations') {
      question(book.used, record, at, keeper);
      return listing(book, record, quotes[0]);
    }
    if (action === 'reserve') {
      const grant = records[step.delegation], grants = remember(book.known, grant);
      if (row) {
        requireRule(digest(row.a) === digest(a), row.state === 'refused' ? denied : conflict);
        if (grant && row.keys && !row.keys.has(grant.key.key_id)) commit(() => row.keys.add(grant.key.key_id));
        return report(row);
      }
      const q = quotes.find((q) => matches(q, a.quote_digest));
      const order = records[step.order];
      checkOrder(q, order, keeper);
      const price = checkPurchase(a, q, at, grants, rows, book.free, true);
      const keys = new Set(grant ? [grant.key.key_id] : []);
      const value = { a, q, order, grant, keys, state: 'accepted', cost: price, open: price, time: at,
        until: seconds(a.expires_at) + q.terms.deliver_within_seconds,
        receipts: (step.stored ?? []).map((key) => digest(records[key])) };
      commit(() => {
        book.rows.set(key, value);
        if (book.free !== undefined) book.free -= price;
      });
      return report(value);
    }
    if (action === 'charge') {
      requireRule(row && row.state !== 'refused', denied);
      requireRule(digest(row.a) === digest(a), conflict);
      if (row.amounts) return report(row);
      requireRule(seconds(at) < row.until, denied);
      const amounts = charge(row.q, a, records[step.answer], conflict);
      commit(() => {
        const cost = total(amounts);
        if (book.free !== undefined) book.free += row.open - cost;
        Object.assign(row, { time: at, amounts, cost, open: 0n });
      });
      return report(row);
    }
    if (action === 'lookup') {
      question(book.used, record, at, keeper);
      requireRule(row && matches(row.a, record.acceptance_digest) && visible(row, record.caller),
        book.stopped ? 'BUSY' : missing);
      if (row.a.audience !== record.caller) return report(row);
    } else if (action !== 'close') throw Error('Unknown record keeper step');
    if (!row) {
      const refused = { state: 'refused', a, time: at, cost: 0n, open: 0n };
      commit(() => book.rows.set(key, refused));
      return report(refused);
    }
    requireRule(digest(row.a) === digest(a), conflict);
    if (!book.stopped && row.open && !row.order && (step.provider_agrees || seconds(at) >= row.until)) {
      commit(() => {
        if (book.free !== undefined) book.free += row.open;
        Object.assign(row, { time: at, state: 'refused', open: 0n, cost: 0n });
      });
    }
    return report(row);
  });
}
