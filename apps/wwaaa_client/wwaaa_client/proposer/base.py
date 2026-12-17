"""Proposer interface.

The proposer turns a goal plus texts the app has already seen into one
unsigned draft. It has no key, no digest and no money arithmetic. The node
gate, not this object, decides ALLOW, DENY or INDETERMINATE (spec p.110,
p.366).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol


@dataclass(frozen=True)
class Goal:
    """User intent plus the pinned quote's typed asset id and exponent for money-bearing goals."""

    goal_id: str
    text: str
    booking_ref: str | None = None
    asset_id: str | None = None
    exponent: int | None = None


@dataclass(frozen=True)
class UntrustedItem:
    """Text the app has seen and did not write.

    ``kind`` matches appendix Q: listing text, a quote summary the app copied
    from node fields, or an inbound message. ``text`` is capped at 4 KiB by
    the scripted proposer.
    """

    source_ref: str
    kind: Literal["listing_text", "quote_summary", "inbound_message"]
    text: str


@dataclass(frozen=True)
class ProposerResult:
    """One proposal. ``draft`` is None when there is nothing safe to submit.

    ``raw`` is the draft text for the collapsed panel, at most 8 KiB.
    ``mode`` is ``deterministic`` or ``live``. A live model name is ``model``.
    """

    draft: dict[str, object] | None
    raw: str
    mode: str
    model: str | None
    error: str | None


class Proposer(Protocol):
    """One unsigned draft per call. Implementations must not sign or hash."""

    mode: str

    def propose(self, goal: Goal, context: tuple[UntrustedItem, ...] | list[UntrustedItem]) -> ProposerResult:
        """Build a draft from ``goal`` and the untrusted texts, or explain why not."""
        ...
