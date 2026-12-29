// WIR-059. One owner and one asset at a keeper without a book.
// Input consists of already checked records in the exported Core exercise.
const smaller = (a, b) => a < b ? a : b;
// Exported timestamps use UTC and whole seconds, so they sort chronologically.
const reversible = (deposit, at) => deposit.until === null || at < deposit.until;

export function balances(start, steps) {
  let free = BigInt(start), lost = 0n;
  const deposits = new Map(), returns = new Map(), debts = new Map();

  function release(p) {
    free += p.held;
    p.held = 0n;
  }

  function takeBack(paper, at) {
    const previous = returns.get(paper.name);
    if (previous !== undefined) return previous === paper.digest ? undefined : 'OPERATION_KEY_CONFLICT';
    const payment = deposits.get(paper.for);
    if (!payment) return 'BINDING_MISMATCH';
    returns.set(paper.name, paper.digest);

    const amount = BigInt(paper.amount);
    // An earlier signature can reach us after the owner has spent the money.
    const timely = reversible(payment, paper.issued_at ?? at) ? smaller(amount, payment.left) : 0n;
    lost += amount - timely;
    payment.left -= timely;
    const held = smaller(timely, payment.held);
    payment.held -= held;
    const paid = smaller(timely - held, free);
    free -= paid;
    const debt = timely - held - paid;
    if (debt > 0n) debts.set(paper.digest, debt);
  }

  function apply(step) {
    const { at, payment } = step;
    for (const p of deposits.values()) if (!reversible(p, at)) release(p);
    switch (step.do) {
      case 'tick':
        break;
      case 'paid_in': {
        if (deposits.has(payment.digest)) break;
        const amount = BigInt(payment.amount);
        const p = { left: amount, held: amount, until: payment.reversible_until };
        deposits.set(payment.digest, p);
        if (!step.waits || !reversible(p, at)) release(p);
        break;
      }
      case 'let_use':
        if (!deposits.has(payment)) return 'BINDING_MISMATCH';
        release(deposits.get(payment));
        break;
      case 'taken_back':
        return takeBack(step.paper, at);
      case 'spend': {
        const amount = BigInt(step.amount);
        if (free < amount) return 'FUNDS_NOT_AVAILABLE';
        free -= amount;
        break;
      }
      case 'collect':
        // The example collects in order of arrival when asked.
        for (const [id, due] of debts) {
          const paid = smaller(free, due);
          free -= paid;
          if (paid === due) debts.delete(id);
          else debts.set(id, due - paid);
        }
        break;
      default:
        throw new Error('Unknown balance step');
    }
  }

  return steps.map(step => {
    const error = apply(step);
    if (error) return { error };
    let waits = 0n, owes = 0n;
    const listed = [];
    for (const [digest, p] of deposits) {
      waits += p.held;
      if (p.left > 0n && reversible(p, step.at)) listed.push({ digest, open: String(p.held) });
    }
    for (const [digest, due] of debts) {
      owes += due;
      listed.push({ digest, open: String(due) });
    }
    listed.sort((a, b) => a.digest < b.digest ? -1 : a.digest > b.digest ? 1 : 0);
    return { free: String(free), waits: String(waits), owes: String(owes), lost: String(lost), listed };
  });
}
