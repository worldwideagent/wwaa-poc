"""SDK-backed port. Marked place only: package 0S is still freezing the client.

When ``wwaa_app_sdk`` exists, each method below should become one call.
Amounts stay integer strings. This class must not hash, sign or add them.

Mapping, Local Agent API ``/agent/v1`` on the owner's node (appendix A,
reference C3; port 7100, capability noted beside each call):

- principal: GET /principal (read)
- balances: GET /balances (read)
- holds: GET /holds (read)
- events: GET /events?cursor= (read)
- offers: GET /events, then the app reads opaque offer episodes
- quote: the captured quote episode's protocol_terms, already totalled by the node
- submit_draft: POST /drafts, header Idempotency-Key (draft)
- operation: GET /operations/{id} (read)
- reconcile: POST /operations/{id}/reconcile (draft); never a new id
- sealed: derived from sealed.received (id only) plus a remembered open
- open_sealed: POST /sealed/{id}/open (sealed.open); response is no-store
- receipt: receipt.final payload plus GET of the bill of materials the node stored

Do not import ``wwaa_app_sdk`` until that package is on the path. Importing
it now would make this app fail in the app test image.
"""

from __future__ import annotations

from typing import Any

from wwaaa_client.port import (
    BalanceView,
    EventPage,
    HoldView,
    OfferView,
    OperationView,
    PrincipalView,
    QuoteView,
    ReceiptView,
    SealedView,
)


class SdkPortNotReady(RuntimeError):
    """A node URL was configured and the SDK adapter is not wired yet."""


class SdkLocalAgentPort:
    """Same methods as the fixture port. Every call raises until the SDK lands."""

    def __init__(self, node_url: str, token: str) -> None:
        self.node_url = node_url
        self._token = token

    def principal(self) -> PrincipalView:
        self._pending("principal")

    def balances(self) -> tuple[BalanceView, ...]:
        self._pending("balances")

    def holds(self) -> tuple[HoldView, ...]:
        self._pending("holds")

    def events(self, cursor: str | None = None) -> EventPage:
        self._pending("events")

    def offers(self) -> tuple[OfferView, ...]:
        self._pending("offers")

    def quote(self, offer_id: str) -> QuoteView | None:
        self._pending("quote")

    def submit_draft(self, draft: dict[str, Any], *, idempotency_key: str) -> OperationView:
        self._pending("submit_draft")

    def operation(self, operation_id: str) -> OperationView | None:
        self._pending("operation")

    def reconcile(self, operation_id: str, *, idempotency_key: str) -> OperationView:
        self._pending("reconcile")

    def sealed(self, sealed_id: str) -> SealedView | None:
        self._pending("sealed")

    def open_sealed(self, sealed_id: str, *, idempotency_key: str) -> SealedView:
        self._pending("open_sealed")

    def receipt(self, operation_id: str) -> ReceiptView | None:
        self._pending("receipt")

    def _pending(self, method: str) -> None:
        raise SdkPortNotReady(
            method
            + " is not wired. The SDK-backed Local Agent port is the next adapter "
            + "(package 0S). Unset WWAA_NODE_URL to use the in-memory fixture."
        )
