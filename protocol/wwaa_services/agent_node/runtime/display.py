"""Single display-amount formatting helper for Local Agent API responses.

Implements Ruling 17 and Contract Amendment 8: every ``<field>_display`` twin
on Local Agent API responses is produced through :func:`display_amount`, which
delegates exclusively to ``wwaa_core.canonical.format_display(amount, asset_id)``.
"""

from __future__ import annotations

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
) -> DisputeNoticeProjection:
    """Build a ``DisputeNoticeProjection`` with its node-formatted display twin."""
    amount_str = str(disputed_amount) if isinstance(disputed_amount, int) else disputed_amount
    return DisputeNoticeProjection(
        case_id=case_id,
        hold_id=hold_id,
        asset_id=asset_id,
        exponent=exponent,
        disputed_amount=amount_str,
        disputed_amount_display=display_amount(amount_str, asset_id),
        state=state,
        deadline_epoch=deadline_epoch,
        alleged_rule=alleged_rule,
        disposition_digest=disposition_digest,
    )


__all__ = ["build_dispute_notice_projection", "display_amount"]
