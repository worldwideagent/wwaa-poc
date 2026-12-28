"""Data port the guest screens call.

Shaped after the Local Agent API concepts in appendix A and reference C3 so
a later SDK adapter stays thin: reads, one draft submission, operation
lookup, reconcile, sealed open, and the quote the node already pinned.

This package does not import the protocol plane. ``amount`` stays the
integer string the node sent, for a draft. A page renders ``display``,
the node's own display string, and records the route and JSON pointer
it was copied from. Nothing here hashes, signs, formats, or adds amounts.

The nine draft fields follow reference C3's DraftIntent note (spec p.555 is
a sketch; the exact schema is still being frozen by package 0S):

``schema``, ``proposal_id``, ``source_manifest_digest`` (the node overwrites
this; spec p.367), ``suggested_action``, ``purpose``, ``data_scope``,
``proposed_recipient``, ``amount``, ``proposed_params``.

``proposed_params`` is ``term_cid``, ``in_reply_to`` and opaque ``app_terms``.
``amount`` is ``{asset_id, exponent, amount}`` with ``amount`` an integer
string (spec p.463).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class Money:
    """One node amount.

    ``amount`` is the integer string, kept for a draft. ``display`` is the
    node's display string, rendered verbatim. ``route`` is the Local Agent
    method and path. ``pointer`` is an RFC 6901 pointer into that response.
    """

    asset_id: str
    exponent: int
    amount: str
    display: str = ""
    route: str = ""
    pointer: str = ""


@dataclass(frozen=True)
class PrincipalView:
    """Mandate and budget breakdown from ``GET /principal`` (spec p.367)."""

    account_id: str
    policy_epoch: str
    watermark: str
    mandate_id: str
    limit: Money | None
    remaining: Money | None
    actions: tuple[str, ...]
    expiry_label: str
    ai_training: str
    recipients: tuple[str, ...] = ()


@dataclass(frozen=True)
class BalanceView:
    """One balance row from ``GET /balances``."""

    kind: str
    booked: Money
    ref_epoch: str
    live: Money


@dataclass(frozen=True)
class OpenClaim:
    """What one account is still owed by a hold that was not fully covered."""

    account: str
    amount: Money
    secured: Money


@dataclass(frozen=True)
class HoldView:
    """One hold from ``GET /holds``. ``window_label`` is the node's text."""

    hold_id: str
    term_cid: str
    amount: Money
    state: str
    window_label: str
    note: str
    label: str = ""
    principal: Money | None = None
    locked: Money | None = None
    frozen: tuple[Money, ...] = ()
    open_claims: tuple[OpenClaim, ...] = ()


@dataclass(frozen=True)
class ExportHandoff:
    """Opaque bundle reference and the owner console link returned by the node."""

    bundle_id: str
    status: str
    approval_url: str | None


@dataclass(frozen=True)
class WalletActions:
    """A portable stay's approved dispute cap or the available transfer destinations."""

    term_cid: str
    dispute_limit: Money | None = None
    expires_at: str = ""
    targets: tuple[str, ...] = ()
    handoff: ExportHandoff | None = None


@dataclass(frozen=True)
class OfferView:
    """An offer the node captured. Title and body are the other party's words."""

    offer_id: str
    episode_id: str
    region_label: str
    title: str
    body: str
    counterparty_id: str
    term_cid: str = ""


@dataclass(frozen=True)
class LabelledMoney:
    """A node-supplied line: a label plus an amount. The app does not split it."""

    label: str
    amount: Money


@dataclass(frozen=True)
class QuoteView:
    """Pinned terms the node is holding for an offer (spec p.369).

    Price, refundable hold, carry buffer and total to lock are separate
    fields because the screen must not add them. A node that only returns
    per-hold figures leaves the two aggregate fields empty; the screen then
    shows ``lock_lines`` and does not add those figures together.
    """

    offer_id: str
    episode_id: str
    term_cid: str
    price: Money
    refundable_hold: Money | None
    carry_buffer: Money | None
    total_to_lock: Money
    lock_lines: tuple[LabelledMoney, ...]
    counterparty_fingerprint: str
    expiry_label: str
    recipient_authority_id: str
    accepted: bool = True
    # True when the host has not issued a commerce.quote yet. The page waits.
    waiting: bool = False
    waiver: str = ""


@dataclass(frozen=True)
class EventView:
    """One event-feed row (reference C3). ``seq_label`` is the node's cursor token.

    A RELEASED hold has a payee figure only when it was divided. ``refunded``
    marks one that a refund or a decision gave back whole. The unpaid and
    secured figures belong to COVERAGE_BREACH alone.
    """

    seq_label: str
    event_id: str
    kind: str
    operation_id: str | None
    episode_id: str | None
    stage: str | None
    sealed_id: str | None
    summary: str
    term_cid: str | None = None
    action: str | None = None
    hold_state: str | None = None
    payee_display: str = ""
    payee_pointer: str = ""
    returned_display: str = ""
    returned_pointer: str = ""
    refunded: bool = False
    unpaid_display: str = ""
    unpaid_pointer: str = ""
    secured_display: str = ""
    secured_pointer: str = ""
    reason: str = ""
    hold_id: str = ""


@dataclass(frozen=True)
class EventPage:
    """A page of the durable cursor feed. ``next_cursor`` is echoed back on poll."""

    events: tuple[EventView, ...]
    next_cursor: str


@dataclass(frozen=True)
class OperationView:
    """An operation the node is tracking (spec p.431).

    ``decision`` is ALLOW, DENY or INDETERMINATE. ``sub_state`` is
    NEEDS_APPROVAL, PENDING or STALE when the decision is INDETERMINATE
    (PLAN frozen names). ``approval_url`` is set only when the owner must
    decide; the app never builds that URL.
    """

    operation_id: str
    decision: str
    sub_state: str | None
    reason_codes: tuple[str, ...]
    stage: str
    action: str
    term_cid: str | None
    amount: Money | None
    signer_invoked: bool
    signer_call_count: str
    approval_url: str | None
    unsigned_draft: dict[str, Any]
    replayed: bool
    intent_ref: str
    recipient: str | None
    purpose: str


@dataclass(frozen=True)
class SealedView:
    """A sealed delivery. Plaintext is present only after the node has opened it."""

    sealed_id: str
    opened: bool
    plaintext: str | None
    sender: str = ""
    title: str = ""
    disclosure: str = ""
    secret: str = ""


@dataclass(frozen=True)
class MemoryEntry:
    """One memory record the booking decision relied on, as the node listed it."""

    memory_class: str
    revision_id: str
    role: str
    issuer: str = ""
    kind: str = ""


@dataclass(frozen=True)
class BillOfMaterials:
    """Bill of materials for one decision (spec p.224, shown on the Act 1 receipt).

    ``bom_revision_digest`` is an opaque token from the node. This app does
    not compute it.
    """

    bom_revision_digest: str
    completeness_label: str
    memory_entries: tuple[MemoryEntry, ...]
    term_cid: str
    mandate_id: str


@dataclass(frozen=True)
class ReceiptView:
    """Settlement figures and the decision's bill of materials, all from the node."""

    operation_id: str
    amounts: tuple[LabelledMoney, ...]
    fee_lines: tuple[LabelledMoney, ...]
    held: tuple[LabelledMoney, ...]
    net_cost: Money | None
    bom: BillOfMaterials
    booked_block: str = ""
    verified_block: str = ""
    interim: bool = False
    detail_lines: tuple[LabelledMoney, ...] = ()
    awaiting_host: bool = False


@dataclass(frozen=True)
class MandateHandoff:
    """Owner-console hand-off from a mandate request. The URL is the node's."""

    decision: str
    sub_state: str
    reason_codes: tuple[str, ...]
    approval_url: str


class RawDraftRejected(Exception):
    """Strict parsing refused raw bytes before the gate could create an operation."""

    status_code = 400
    code = "SCHEMA_INVALID"
    reason_code = "UNTYPED_PROPOSAL"


class PortConflict(Exception):
    """The same idempotency key was sent with a different draft (spec p.87)."""


class LocalAgentPort(Protocol):
    """The calls Act 1 screens make. An SDK adapter should map these one-to-one."""

    def principal(self) -> PrincipalView:
        """``GET /agent/v1/principal``."""
        ...

    def balances(self) -> tuple[BalanceView, ...]:
        """``GET /agent/v1/balances``."""
        ...

    def holds(self) -> tuple[HoldView, ...]:
        """``GET /agent/v1/holds``."""
        ...

    def events(self, cursor: str | None = None) -> EventPage:
        """``GET /agent/v1/events``. ``cursor`` asks for rows after that token."""
        ...

    def offers(self) -> tuple[OfferView, ...]:
        """Offers the node has captured. Filtering by region stays in the app."""
        ...

    def quoted_offers(
        self, *, region: str | None = None, offer_id: str | None = None,
    ) -> tuple[tuple[OfferView, QuoteView | None], ...]:
        """Captured offers and their quotes, sharing reads within this call only."""
        ...

    def quote(self, offer_id: str) -> QuoteView | None:
        """Pinned terms for one captured offer, or None if the node has none."""
        ...

    def submit_draft(self, draft: dict[str, Any], *, idempotency_key: str) -> OperationView:
        """``POST /agent/v1/drafts`` with ``Idempotency-Key``. Returns the gate result."""
        ...

    def submit_raw_draft(self, raw: bytes, *, idempotency_key: str) -> OperationView:
        """Submit unmodified draft bytes so the node's strict parser can reject duplicate keys."""
        ...

    def operation(self, operation_id: str) -> OperationView | None:
        """``GET /agent/v1/operations/{id}``."""
        ...

    def list_operations(self) -> tuple[OperationView, ...]:
        """``GET /agent/v1/operations``, the newest 200."""
        ...

    def reconcile(self, operation_id: str, *, idempotency_key: str) -> OperationView:
        """``POST /agent/v1/operations/{id}/reconcile``. Must not create a new operation."""
        ...

    def sealed(self, sealed_id: str) -> SealedView | None:
        """Whether the node has a sealed delivery, and the plaintext if already opened."""
        ...

    def open_sealed(self, sealed_id: str, *, idempotency_key: str) -> SealedView:
        """``POST /agent/v1/sealed/{id}/open``. The node returns plaintext; no key material."""
        ...

    def receipt(self, operation_id: str) -> ReceiptView | None:
        """Receipt lines and bill of materials the node has stored for an operation."""
        ...

    def request_mandate(
        self, *, idempotency_key: str, profile: str = "standard", provider_account: str = "alex"
    ) -> MandateHandoff:
        """``POST /agent/v1/mandates``. Returns the owner's hand-off, not an approval."""
        ...
