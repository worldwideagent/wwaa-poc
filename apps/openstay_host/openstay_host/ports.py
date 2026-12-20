"""The complete node data port used by the Act 1 screens."""

from typing import Protocol

from .models import (
    ApprovalCard,
    AppTerms,
    Calendar,
    DraftIntent,
    Earnings,
    EventFeed,
    HoldView,
    Listing,
    Operation,
    SealedDeliveryRequest,
    Terms,
    TermsDraft,
)


class HostDataPort(Protocol):
    """Node calls required by this application, with no protocol-plane types."""

    def get_listing(self) -> Listing:
        """Read the current offer projection and its node-issued terms values."""
        ...

    def get_calendar(self) -> Calendar:
        """Read reservations derived from node events and memory state."""
        ...

    def get_events(self, cursor: str | None = None) -> EventFeed:
        """Read the durable Local Agent API event feed after an optional cursor."""
        ...

    def get_operation(self, operation_id: str) -> Operation:
        """Read one operation without dispatching anything."""
        ...

    def reconcile_operation(self, operation_id: str, *, operation_key: str) -> Operation:
        """Re-query the original effect owner; never retry or re-dispatch."""
        ...

    def create_terms_draft(self, draft: TermsDraft, *, operation_key: str) -> Terms:
        """Ask the node to bind typed terms and opaque application terms."""
        ...

    def request_provider_mandate(self, *, operation_key: str, guest_account: str = "sam") -> ApprovalCard:
        """Ask the node for an owner-console hand-off. The app does not sign it."""
        ...

    def pending_approval(self) -> ApprovalCard | None:
        """Return the latest mandate hand-off, if one is still waiting."""
        ...

    def author_offer(self, app_terms: AppTerms, *, operation_key: str) -> Terms:
        """Author integer offer strings and let the node bind the bond and digests."""
        ...

    def publish_recipients(self) -> tuple[str, ...]:
        """Return the approved guest for this offer."""
        ...

    def submit_draft(self, draft: DraftIntent, *, operation_key: str) -> Operation:
        """Submit an unsigned draft for the node's gate and signing pipeline."""
        ...

    def seal_delivery(self, request: SealedDeliveryRequest, *, operation_key: str) -> Operation:
        """Hand plaintext to the owner node for checked, sealed delivery."""
        ...

    def get_earnings(self) -> Earnings:
        """Read all balances, holds, liens and settled amounts for display."""
        ...

    def list_holds(self) -> tuple[HoldView, ...]:
        """Read hold rows, including state, for the stay inbox."""
        ...
