"""Application-side models mirroring Local Agent API concepts.

The API shapes follow the reconciled design for drafts, terms drafts and operation
stages (public specification pp. 367, 369 and 431). The listing and calendar read
models are PoC application projections; the public protocol does not define them.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


@dataclass(frozen=True, slots=True)
class DisplayAmount:
    """A node-written display string and its exact response provenance."""

    display: str
    route: str
    pointer: str


@dataclass(frozen=True, slots=True)
class TermsValue:
    """Pass-through integer terms input; the app never formats or computes it."""

    asset_id: str
    exponent: int
    amount: str


class OperationStage(StrEnum):
    """Frozen workflow stage names from the Local Agent API contract."""

    DRAFT = "DRAFT"
    ELIGIBLE = "ELIGIBLE"
    RESERVED = "RESERVED"
    DISPATCHED = "DISPATCHED"
    UNKNOWN = "UNKNOWN"
    CONFIRMED = "CONFIRMED"
    SETTLED = "SETTLED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"


class Decision(StrEnum):
    """The three possible gate decisions for an unsigned draft."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True, slots=True)
class HoldTerms:
    """Provider terms for one generic hold line."""

    hold_id: str
    amount: TermsValue
    amount_display: DisplayAmount
    release_rule_digest: str
    max_hold_epochs: str
    default_action: str | None = None
    claim_window_epochs: str | None = None
    settle_slot: str | None = None


@dataclass(frozen=True, slots=True)
class OfferTerms:
    """Typed economic fields sent to the node for terms construction."""

    price: TermsValue
    price_display: DisplayAmount
    holds: tuple[HoldTerms, ...]
    observation_slots: tuple[str, ...]
    completion_predicate_digest: str
    dispute_policy_digest: str
    bond_ref: str | None


@dataclass(frozen=True, slots=True)
class AppTerms:
    """Digest-bound application data that the node does not interpret."""

    app_schema_cid: str
    body: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class TermsDraft:
    """Unsigned input for the node's terms-draft endpoint."""

    protocol_terms: OfferTerms
    app_terms: AppTerms


@dataclass(frozen=True, slots=True)
class Terms:
    """Node-issued terms reference and all-in preview."""

    term_cid: str
    all_in_total: DisplayAmount


@dataclass(frozen=True, slots=True)
class Listing:
    """The host application's current offer projection, or an empty fresh-node state."""

    title: str
    description: str
    coarse_region: str
    terms_draft: TermsDraft | None
    revision: str
    memory_status: str | None
    term_cid: str | None
    all_in_total: DisplayAmount | None
    published: bool
    has_mandate: bool = True


@dataclass(frozen=True, slots=True)
class ApprovalCard:
    """Owner-console hand-off returned by the node. The app does not sign it."""

    url: str
    digest: str


@dataclass(frozen=True, slots=True)
class DraftIntent:
    """The application-authored subset of an unsigned Local Agent API draft."""

    action_kind: str
    term_cid: str
    in_reply_to: str | None
    app_terms: AppTerms
    recipient_authority_id: str | None = None
    expires_at: str | None = None


@dataclass(frozen=True, slots=True)
class SealedDeliveryRequest:
    """Plaintext input for the owner node, which performs any actual sealing."""

    recipient_authority_id: str
    term_cid: str
    in_reply_to: str | None
    plaintext: str
    valid_not_before: str | None = None
    valid_expires_at: str | None = None


@dataclass(frozen=True, slots=True)
class Operation:
    """A node's status projection for one original operation."""

    operation_id: str
    stage: OperationStage
    decision: Decision
    sub_state: str | None
    reason_codes: tuple[str, ...]
    original_operation_id: str
    action_intent_digest: str | None
    term_cid: str | None
    exposure: DisplayAmount | None
    receipts: tuple[str, ...]
    next_poll_ms: int | None


@dataclass(frozen=True, slots=True)
class EventFigure:
    """A labelled display string from one event payload."""

    label: str
    amount: DisplayAmount


@dataclass(frozen=True, slots=True)
class Event:
    """One durable event-feed entry with application-safe display data."""

    seq: int
    event_id: str
    kind: str
    operation_id: str | None
    episode_id: str | None
    verification: str
    app_schema_cid: str
    deadline: str | None
    counterparty_authority_id: str | None
    counterparty_text: str
    term_cid: str | None = None
    sealed_id: str | None = None
    payload: Mapping[str, Any] = field(default_factory=dict)
    response_index: int = 0
    display_amounts: tuple[EventFigure, ...] = ()


@dataclass(frozen=True, slots=True)
class EventFeed:
    """A page of durable events and the cursor for the next poll."""

    events: tuple[Event, ...]
    next_cursor: str


@dataclass(frozen=True, slots=True)
class CalendarEntry:
    """One application-level reservation, keyed by the original operation."""

    calendar_entry_id: str
    operation_id: str
    title: str
    starts_at: str
    ends_at: str
    status: str


@dataclass(frozen=True, slots=True)
class Calendar:
    """The host application's calendar projection."""

    entries: tuple[CalendarEntry, ...]


@dataclass(frozen=True, slots=True)
class HoldView:
    """Node-reported hold state for display."""

    hold_id: str
    term_cid: str
    amount: DisplayAmount
    state: str
    release_label: str


@dataclass(frozen=True, slots=True)
class LienView:
    """Node-reported bond encumbrance for display."""

    lien_id: str
    hold_id: str
    amount: DisplayAmount
    state: str


@dataclass(frozen=True, slots=True)
class PostingView:
    """A labelled display string supplied by the node's event feed."""

    label: str
    amount: DisplayAmount
    state: str


@dataclass(frozen=True, slots=True)
class Earnings:
    """Node-reported balances, holds, liens and settled amounts."""

    spendable: DisplayAmount | None
    bond: DisplayAmount | None
    settled_total: DisplayAmount | None
    holds: tuple[HoldView, ...]
    liens: tuple[LienView, ...]
    postings: tuple[PostingView, ...]
