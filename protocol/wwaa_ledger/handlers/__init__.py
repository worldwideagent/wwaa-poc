"""One handler per frozen ledger operation.

Importing this package does not register anything. ``register_all`` does,
and ``wwaa_ledger.apply`` calls it once when that module is first imported.
``apply`` itself does not register again, so a test can clear the table and
observe a closed dispatch.
"""

from __future__ import annotations

from wwaa_ledger.txtypes import LedgerOp, register_handler, reset_handlers


def register_all() -> None:
    """Register the handler for every operation. A second call replaces the table."""
    from wwaa_ledger.handlers import bond, clock, decision, hold, issue, policy, sweep

    reset_handlers()
    handlers = {
        LedgerOp.ISSUE_FIXTURE: issue.apply_issue,
        LedgerOp.BOND_POST: bond.apply_post,
        LedgerOp.BOND_RELEASE: bond.apply_release,
        LedgerOp.HOLD_OPEN: hold.apply_open,
        LedgerOp.HOLD_SETTLE: hold.apply_settle,
        LedgerOp.HOLD_RELEASE: hold.apply_release,
        LedgerOp.HOLD_REFUND_BREACH: hold.apply_refund,
        LedgerOp.HOLD_FREEZE_SLICE: hold.apply_freeze,
        LedgerOp.HOLD_DISPOSE: hold.apply_dispose,
        LedgerOp.DEMURRAGE_SWEEP: sweep.apply_sweep,
        LedgerOp.BOND_FREEZE: bond.apply_freeze,
        LedgerOp.BOND_SLASH: bond.apply_slash,
        LedgerOp.BOND_UNFREEZE: bond.apply_unfreeze,
        LedgerOp.CLOCK_ADVANCE: clock.apply_clock,
        LedgerOp.DECISION_RECORD: decision.apply_decision,
        LedgerOp.POLICY_UPDATE: policy.apply_policy,
    }
    missing = set(LedgerOp) - set(handlers)
    if missing:
        raise RuntimeError(f"missing handlers: {sorted(op.value for op in missing)}")
    for op, handler in handlers.items():
        register_handler(op, handler)


__all__ = ["register_all"]
