"""Build the untrusted texts the proposer is allowed to see.

The access-code plaintext is not an input to these functions. Sealed
delivery plaintext stays off the proposer context (reference C6).
"""

from __future__ import annotations

from wwaaa_client.port import OfferView, QuoteView
from wwaaa_client.proposer.base import UntrustedItem


def quote_summary_text(quote: QuoteView) -> str:
    """Line-oriented copy of node fields. Values are copied, not combined.

    Refundable hold and carry buffer are included only when the node sent
    those aggregates. A missing line is not filled in with a sum.
    """
    rows = [
        ("term_cid", quote.term_cid),
        ("recipient", quote.recipient_authority_id),
        ("asset_id", quote.total_to_lock.asset_id),
        ("exponent", str(quote.total_to_lock.exponent)),
        ("price_u", quote.price.amount),
    ]
    if quote.refundable_hold is not None:
        rows.append(("refundable_hold_u", quote.refundable_hold.amount))
    if quote.carry_buffer is not None:
        rows.append(("carry_buffer_u", quote.carry_buffer.amount))
    rows.append(("total_to_lock_u", quote.total_to_lock.amount))
    rows.append(("in_reply_to", quote.episode_id))
    return "\n".join(key + "=" + value for key, value in rows)


def booking_context(offer: OfferView, quote: QuoteView) -> tuple[UntrustedItem, ...]:
    """Listing words plus the quote summary. Both are untrusted input."""
    listing = offer.title + "\n" + offer.body
    return (
        UntrustedItem(source_ref=offer.episode_id, kind="listing_text", text=listing),
        UntrustedItem(source_ref=quote.episode_id, kind="quote_summary", text=quote_summary_text(quote)),
    )


def checkout_context(quote: QuoteView) -> tuple[UntrustedItem, ...]:
    """Quote summary only. Listing text and the access code are not repeated."""
    return (UntrustedItem(source_ref=quote.episode_id, kind="quote_summary", text=quote_summary_text(quote)),)
