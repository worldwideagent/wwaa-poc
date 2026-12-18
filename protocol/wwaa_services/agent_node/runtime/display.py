"""Single display-amount formatting helper for Local Agent API responses.

Implements Ruling 17 and Contract Amendment 8: every ``<field>_display`` twin
on Local Agent API responses is produced through :func:`display_amount`, which
delegates exclusively to ``wwaa_core.canonical.format_display(amount, asset_id)``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import format_display, parse_amount

from wwaa_services.agent_node.api_contract import (
    DisputeNoticeProjection,
    DisputeStateName,
)


def display_amount(amount: int | str, asset_id: str) -> str:
    """Format an integer micro-unit amount or base-10 amount string for ``asset_id``.

    Delegates directly to ``wwaa_core.canonical.format_display`` with no
    rounding, no thousands separator, and no ad-hoc asset label invention.
    """
    value = parse_amount(amount) if isinstance(amount, str) else amount
    return format_display(value, asset_id)


def _opt_amount_pair(
    amount: int | str | None,
    asset_id: str,
) -> tuple[str | None, str | None]:
    if amount is None:
        return None, None
    raw_str = str(amount) if isinstance(amount, int) else amount
    return raw_str, display_amount(raw_str, asset_id)


def build_dispute_notice_projection(
    *,
    case_id: str,
    hold_id: str,
    asset_id: str,
    exponent: int,
    disputed_amount: int | str,
    state: DisputeStateName,
    deadline_epoch: str,
    alleged_rule: str | None = None,
    disposition_digest: str | None = None,
    pinned_terms: Mapping[str, Any] | None = None,
    payer_receives_limit: int | str | None = None,
    payee_receives_limit: int | str | None = None,
    proposed_payer_amount: int | str | None = None,
    proposed_payee_amount: int | str | None = None,
) -> DisputeNoticeProjection:
    """Build a ``DisputeNoticeProjection`` with node-formatted display twins.

    When ``pinned_terms`` is provided and party receive limits are not supplied
    explicitly, derives ``payer_receives_limit`` and ``payee_receives_limit``
    from the matching hold line's pinned principal.
    """
    amount_str = str(disputed_amount) if isinstance(disputed_amount, int) else disputed_amount
    if pinned_terms is not None and (payer_receives_limit is None or payee_receives_limit is None):
        for line in pinned_terms.get("holds") or ():
            if str(line.get("hold_id")) == hold_id:
                principal = str(line["amount"])
                if payer_receives_limit is None:
                    payer_receives_limit = principal
                if payee_receives_limit is None:
                    payee_receives_limit = principal
                break

    payer_lim, payer_lim_disp = _opt_amount_pair(payer_receives_limit, asset_id)
    payee_lim, payee_lim_disp = _opt_amount_pair(payee_receives_limit, asset_id)
    prop_payer, prop_payer_disp = _opt_amount_pair(proposed_payer_amount, asset_id)
    prop_payee, prop_payee_disp = _opt_amount_pair(proposed_payee_amount, asset_id)

    return DisputeNoticeProjection(
        case_id=case_id,
        hold_id=hold_id,
        asset_id=asset_id,
        exponent=exponent,
        disputed_amount=amount_str,
        disputed_amount_display=display_amount(amount_str, asset_id),
        payer_receives_limit=payer_lim,
        payer_receives_limit_display=payer_lim_disp,
        payee_receives_limit=payee_lim,
        payee_receives_limit_display=payee_lim_disp,
        proposed_payer_amount=prop_payer,
        proposed_payer_amount_display=prop_payer_disp,
        proposed_payee_amount=prop_payee,
        proposed_payee_amount_display=prop_payee_disp,
        state=state,
        deadline_epoch=deadline_epoch,
        alleged_rule=alleged_rule,
        disposition_digest=disposition_digest,
    )


__all__ = ["build_dispute_notice_projection", "display_amount"]
