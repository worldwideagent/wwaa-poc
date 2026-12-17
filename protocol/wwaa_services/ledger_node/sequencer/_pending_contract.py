"""Pending contract stand-ins for ledger service rules awaiting Amendment 3.

Only two contract gaps remain after Amendment 2 (Ruling 11):
1. ``terms.holds[].settle_slot`` (Ruling 12, finding 3): not yet in the frozen
   ``terms`` hold-line record. Until the contract package adds optional
   ``settle_slot``, a hold line with ``default_action == "settle"`` takes the
   terms' first declared ``observation_slots[0]``, and a hold line with
   ``default_action == "release"`` has no settle slot and cannot be settled by
   an observation at all.
2. Mandate reference on ``signed.context`` / ``wwap.envelope`` (Ruling 12,
   finding 20): neither frozen record carries a ``mandate_id`` or
   ``mandate_digest`` field yet. Until added, when a payer has registered
   cold-signed ``auth.mandate`` record(s) with the ledger, the ledger selects
   the active matching mandate for ``PAY_HOLD`` (preferring any mandate whose
   ``mandate_id`` matches ``ctx.authority_id``) and binds its
   ``budget_authority_id`` and ``budget_cap`` onto every ``HOLD_OPEN``.

Both items are filed under CHANGE REQUESTS in the LEDGER round 2 report.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import parse_index
from wwaa_core.errors import ReasonCode


def resolve_hold_settle_slot(
    terms: Mapping[str, Any],
    hold_line: Mapping[str, Any],
) -> str | None:
    """Return the observation slot that may settle ``hold_line``, or ``None``.

    Ruling 12 stand-in until ``settle_slot`` is added to frozen ``terms.holds[]``:
    - If ``settle_slot`` is present on ``hold_line``, it must appear in
      ``terms["observation_slots"]``.
    - Otherwise, a line whose pinned ``default_action`` is ``"settle"`` takes
      the first declared slot in ``terms["observation_slots"]`` (or ``None`` if
      no slots were declared).
    - A line whose pinned ``default_action`` is ``"release"`` has no settle
      slot and cannot be settled by an observation at all.
    """
    declared_slots = tuple(str(s) for s in terms.get("observation_slots", ()))
    explicit = hold_line.get("settle_slot")
    if explicit is not None:
        slot = str(explicit)
        if slot not in declared_slots:
            return None
        return slot
    default_action = str(hold_line.get("default_action", "release"))
    if default_action == "settle":
        return declared_slots[0] if declared_slots else None
    return None


def resolve_mandate_for_terms(
    *,
    signer_id: str,
    ctx: Mapping[str, Any],
    payee_id: str,
    asset_id: str,
    ledger_epoch: int,
    active_policy_root: str,
    registered_mandates: Mapping[str, Mapping[str, Any]],
) -> tuple[str | None, str | None, ReasonCode | None, str | None]:
    """Resolve ``(budget_authority_id, budget_cap, error_reason, detail)`` for ``HOLD_OPEN``.

    Returns ``(None, None, None, None)`` when ``signer_id`` has registered no
    mandates with the ledger (preserving backward compatibility for callers
    that do not yet register mandates). When ``signer_id`` HAS registered one
    or more mandates, enforces that an active, unexpired mandate matching the
    current ``active_policy_root``, ``PAY_HOLD`` action, and ``payee_id``
    authorises the hold and supplies its ``budget_authority_id`` and cap.
    """
    account_mandates = [
        m for m in registered_mandates.values() if str(m.get("principal_id")) == signer_id
    ]
    if not account_mandates:
        return None, None, None, None

    # Prefer a mandate explicitly named by ctx.authority_id when present.
    auth_id = str(ctx.get("authority_id", ""))
    candidates = [m for m in account_mandates if str(m.get("mandate_id")) == auth_id]
    if not candidates:
        candidates = account_mandates

    last_reason: ReasonCode = ReasonCode.ACTION_NOT_IN_MANDATE
    last_detail: str = "no registered mandate authorises PAY_HOLD"

    for mandate in candidates:
        if str(mandate["policy_digest"]) != active_policy_root:
            last_reason = ReasonCode.POLICY_EPOCH_SUPERSEDED
            last_detail = "registered mandate policy_digest does not match current active_policy_root"
            continue
        if ledger_epoch > parse_index(mandate["expires_at"]):
            last_reason = ReasonCode.MANDATE_EXPIRED
            last_detail = "registered mandate has expired at current ledger epoch"
            continue
        if ActionKind.PAY_HOLD.value not in mandate["allowed_actions"]:
            last_reason = ReasonCode.ACTION_NOT_IN_MANDATE
            last_detail = "registered mandate does not allow PAY_HOLD"
            continue
        recipients = mandate.get("recipient_rules", [])
        if recipients and payee_id not in recipients:
            last_reason = ReasonCode.RECIPIENT_NOT_ALLOWED
            last_detail = f"registered mandate does not allow recipient {payee_id!r}"
            continue
        cap_str: str | None = None
        for limit in mandate.get("per_asset_limits", []):
            if str(limit["asset_id"]) == asset_id:
                cap_str = str(limit["max_amount"])
                break
        if cap_str is None:
            last_reason = ReasonCode.BUDGET_EXCEEDED
            last_detail = f"registered mandate defines no per_asset_limit for {asset_id!r}"
            continue
        return str(mandate["budget_authority_id"]), cap_str, None, None

    return None, None, last_reason, last_detail


__all__ = [
    "resolve_hold_settle_slot",
    "resolve_mandate_for_terms",
]
