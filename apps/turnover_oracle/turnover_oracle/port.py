"""Data port Protocol for turnover_oracle and SDK adapter integration point.

The Local Agent API contract and `wwaa_app_sdk` are frozen by package 0S.
This module defines `PublisherDataPort` — the exact narrow surface Maya's app
and consultation handler loop need — shaped 1:1 after Local Agent API v1
(Appendix A and Reference C3) so the SDK-backed adapter is thin.

Integration point:
- Tests and standalone demo mode inject `InMemoryPublisherPort` (`fixtures.py`).
- Production / stack mode wires `SdkPublisherDataPort` below to `wwaa_app_sdk`
  (once package 0S is merged into the container image).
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
        """Poll Maya's node event feed (`GET /agent/v1/events`, capability `read`)."""

    def get_operation(self, operation_id: str) -> OperationStatus | None:
        """Read operation stage, decision and receipts (`GET /agent/v1/operations/{id}`)."""


class SdkPublisherDataPort:
    """Placeholder adapter for `wwaa_app_sdk` (to be wired once package 0S lands).

    TODO(wp/0S-integration): replace the NotImplementedError method bodies with
    thin calls to `wwaa_app_sdk.LocalAgentClient(base_url=node_url, token=app_token)`:
      - `get_principal`      -> `GET  /agent/v1/principal`
      - `get_balances`       -> `GET  /agent/v1/balances`
      - `get_bom`            -> `GET  /agent/v1/spine/boms/{bom_revision_digest}`
      - `submit_bom_draft`   -> `POST /agent/v1/spine/bom-drafts` (Idempotency-Key)
      - `submit_terms_draft` -> `POST /agent/v1/terms-drafts` (Idempotency-Key)
      - `submit_draft`       -> `POST /agent/v1/drafts` (Idempotency-Key)
      - `poll_events`        -> `GET  /agent/v1/events?cursor=&wait=&kinds=`
      - `get_operation`      -> `GET  /agent/v1/operations/{operation_id}`
      - `list_uses` / `get_module_snapshot` -> composed from `GET /agent/v1/spine/query`,
        `GET /agent/v1/spine/boms/{digest}`, `GET /agent/v1/balances`, and `GET /agent/v1/operations/{id}`.
    """

    def __init__(self, *, node_url: str, app_token: str) -> None:
        if not node_url.strip():
            raise ValueError("WWAA_NODE_URL is required for SdkPublisherDataPort")
        if not app_token.strip():
            raise ValueError("WWAA_APP_TOKEN is required for SdkPublisherDataPort")
        self.node_url = node_url.rstrip("/")
        self._app_token = app_token

    def _not_wired(self, endpoint: str) -> None:
        raise NotImplementedError(
            f"SdkPublisherDataPort.{endpoint} awaits wwaa_app_sdk from package 0S "
            f"(target node: {self.node_url})"
        )

    def get_principal(self) -> PrincipalState:
        self._not_wired("get_principal")
        raise AssertionError("unreachable")

    def get_balances(self) -> list[BalanceEntry]:
        self._not_wired("get_balances")
        raise AssertionError("unreachable")

    def get_module_snapshot(self) -> ModuleSnapshot:
        self._not_wired("get_module_snapshot")
        raise AssertionError("unreachable")

    def get_bom(self, bom_revision_digest: str) -> BomView | None:
        self._not_wired("get_bom")
        raise AssertionError("unreachable")

    def list_uses(self) -> list[ConsultationUse]:
        self._not_wired("list_uses")
        raise AssertionError("unreachable")

    def submit_bom_draft(
        self,
        draft: UnsignedBomDraft,
        *,
        idempotency_key: str,
    ) -> BomDraftReceipt:
        self._not_wired("submit_bom_draft")
        raise AssertionError("unreachable")

    def submit_terms_draft(
        self,
        draft: UnsignedTermsDraft,
        *,
        idempotency_key: str,
    ) -> TermsDraftReceipt:
        self._not_wired("submit_terms_draft")
        raise AssertionError("unreachable")

    def submit_draft(
        self,
        draft: UnsignedDraftIntent,
        *,
        idempotency_key: str,
    ) -> DraftSubmissionResult:
        self._not_wired("submit_draft")
        raise AssertionError("unreachable")

    def poll_events(
        self,
        *,
        cursor: str | None = None,
        wait_seconds: int = 0,
        kinds: tuple[str, ...] = (),
    ) -> EventFeedBatch:
        self._not_wired("poll_events")
        raise AssertionError("unreachable")

    def get_operation(self, operation_id: str) -> OperationStatus | None:
        self._not_wired("get_operation")
        raise AssertionError("unreachable")
