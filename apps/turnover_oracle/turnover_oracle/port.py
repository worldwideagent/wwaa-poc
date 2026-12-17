"""Data port Protocol for turnover_oracle.

Defines `PublisherDataPort` — the narrow surface Maya's publisher UI and
consultation handler loop need — shaped 1:1 after Local Agent API v1.
Implementations:
- `InMemoryPublisherPort` (`fixtures.py`): built-in standalone demo & unit tests.
- `SdkPublisherDataPort` (`sdk_port.py`): real adapter over `wwaa_app_sdk.AgentClient`
  and `wwaa_app_sdk.EventPoller`.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from turnover_oracle.models import (
    BalanceEntry,
    BomDraftReceipt,
    BomView,
    ConsultationUse,
    DraftSubmissionResult,
    EventFeedBatch,
    ModuleSnapshot,
    OperationStatus,
    PrincipalState,
    TermsDraftReceipt,
    UnsignedBomDraft,
    UnsignedDraftIntent,
    UnsignedTermsDraft,
)


@runtime_checkable
class PublisherDataPort(Protocol):
    """Narrow Local Agent API port used by the turnover_oracle UI and handler loop."""

    def get_principal(self) -> PrincipalState:
        """Read principal identity, policy epoch and watermark (`GET /agent/v1/principal`)."""

    def get_balances(self) -> list[BalanceEntry]:
        """Read node-reported account balances (`GET /agent/v1/balances`)."""

    def get_module_snapshot(self) -> ModuleSnapshot:
        """Read the full publisher screen view from node-owned state, BOM, receipts and balances."""

    def get_bom(self, bom_revision_digest: str) -> BomView | None:
        """Read a SPINE-BOM manifest by digest (`GET /agent/v1/spine/boms/{digest}`)."""

    def list_uses(self) -> list[ConsultationUse]:
        """Read recorded consultation uses and receipts from node state/operations."""

    def list_operations(self) -> list[OperationStatus]:
        """Read all operations known to the node (`GET /agent/v1/operations`)."""

    def submit_bom_draft(
        self,
        draft: UnsignedBomDraft,
        *,
        idempotency_key: str,
    ) -> BomDraftReceipt:
        """Submit an unsigned SPINE-BOM draft (`POST /agent/v1/spine/bom-drafts`)."""

    def submit_terms_draft(
        self,
        draft: UnsignedTermsDraft,
        *,
        idempotency_key: str,
    ) -> TermsDraftReceipt:
        """Submit unsigned module rights terms (`POST /agent/v1/terms-drafts`)."""

    def submit_draft(
        self,
        draft: UnsignedDraftIntent,
        *,
        idempotency_key: str,
    ) -> DraftSubmissionResult:
        """Submit an unsigned DraftIntent (`POST /agent/v1/drafts`)."""

    def poll_events(
        self,
        *,
        cursor: str | None = None,
        wait_seconds: int = 0,
        kinds: tuple[str, ...] = (),
    ) -> EventFeedBatch:
        """Long-poll the owner node's event feed (`GET /agent/v1/events`, capability `read`)."""

    def get_operation(self, operation_id: str) -> OperationStatus | None:
        """Read operation stage, decision and receipts (`GET /agent/v1/operations/{id}`)."""

    def reconcile_operation(
        self,
        operation_id: str,
        *,
        idempotency_key: str,
        note: str | None = None,
    ) -> OperationStatus:
        """Reconcile an `UNKNOWN` operation without re-dispatching (`POST /agent/v1/operations/{id}/reconcile`)."""

    def close(self) -> None:
        """Release underlying HTTP resources, if any."""


from turnover_oracle.sdk_port import SdkPublisherDataPort  # noqa: E402, F401
