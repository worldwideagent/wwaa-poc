"""Adapter slot for the upcoming `wwaa_app_sdk`-backed `NomadNodePort`.

Work package 0S is freezing the Local Agent API v1 OpenAPI contract and
generating `sdk/wwaa_app_sdk` in parallel. Once `wwaa_app_sdk` lands, wire
each method below directly to the generated SDK client endpoints documented in
`docs/design/notes/appendix-A` and `docs/design/notes/reference-C3`:

- `get_meta`              -> GET  /agent/v1/meta
- `get_principal`         -> GET  /agent/v1/principal
- `get_balances`          -> GET  /agent/v1/balances
- `list_holds`            -> GET  /agent/v1/holds
- `request_mandate`       -> POST /agent/v1/mandate-requests
- `create_terms_draft`    -> POST /agent/v1/terms-drafts
- `submit_draft`          -> POST /agent/v1/drafts
- `get_operation`         -> GET  /agent/v1/operations/{id}
- `reconcile_operation`   -> POST /agent/v1/operations/{id}/reconcile
- `get_events`            -> GET  /agent/v1/events?cursor=...
- `submit_bundle_import`  -> POST /agent/v1/bundles/import-requests
- `get_latest_bundle_import` -> GET /agent/v1/bundles/{id}
- `open_sealed`           -> POST /agent/v1/sealed/{id}/open
- `get_bom`               -> GET  /agent/v1/spine/boms/{bom_revision_digest}
- stay / dispute / offer / receipt projections -> GET /agent/v1/spine/query
"""

from __future__ import annotations

from nomad_client.port import (
    ApprovalHandoff,
    BalanceView,
    BundleImportView,
    DisputeView,
    DraftIntentInput,
    DraftOutcome,
    EventFeedPage,
    HoldView,
    MandateRequestInput,
    NodeMeta,
    OfferView,
    OperationView,
    PrincipalState,
    ReceiptView,
    SealedDeliveryRef,
    SealedPlaintext,
    SearchResultView,
    SpineBomView,
    StayView,
    TermsDraftInput,
    TermsDraftResult,
)


class SdkNotWiredError(NotImplementedError):
    """Raised until `wwaa_app_sdk` is frozen and wired into `SdkNomadPort`."""


class SdkNomadPort:
    """Thin Local Agent API v1 adapter placeholder backed by `wwaa_app_sdk`."""

    def __init__(self, *, node_url: str, app_token: str) -> None:
        if not node_url:
            raise ValueError("WWAA_NODE_URL is required for SdkNomadPort")
        if not app_token:
            raise ValueError("WWAA_APP_TOKEN is required for SdkNomadPort")
        self.node_url = node_url.rstrip("/")
        self._app_token = app_token

    def _unwired(self, endpoint: str) -> SdkNotWiredError:
        return SdkNotWiredError(
            f"SdkNomadPort is waiting on frozen wwaa_app_sdk (WP 0S) to call {endpoint} on {self.node_url}"
        )

    def get_meta(self) -> NodeMeta:
        raise self._unwired("GET /agent/v1/meta")

    def get_principal(self) -> PrincipalState:
        raise self._unwired("GET /agent/v1/principal")

    def get_balances(self) -> list[BalanceView]:
        raise self._unwired("GET /agent/v1/balances")

    def list_holds(self) -> list[HoldView]:
        raise self._unwired("GET /agent/v1/holds")

    def request_mandate(
        self, req: MandateRequestInput, *, idempotency_key: str
    ) -> ApprovalHandoff:
        raise self._unwired("POST /agent/v1/mandate-requests")

    def create_terms_draft(
        self, req: TermsDraftInput, *, idempotency_key: str
    ) -> TermsDraftResult:
        raise self._unwired("POST /agent/v1/terms-drafts")

    def submit_draft(
        self, draft: DraftIntentInput, *, idempotency_key: str
    ) -> DraftOutcome:
        raise self._unwired("POST /agent/v1/drafts")

    def list_operations(self) -> list[OperationView]:
        raise self._unwired("GET /agent/v1/operations")

    def get_operation(self, operation_id: str) -> OperationView | None:
        raise self._unwired(f"GET /agent/v1/operations/{operation_id}")

    def reconcile_operation(
        self, operation_id: str, *, idempotency_key: str
    ) -> OperationView:
        raise self._unwired(f"POST /agent/v1/operations/{operation_id}/reconcile")

    def get_events(self, *, cursor: str | None = None, limit: int = 50) -> EventFeedPage:
        raise self._unwired("GET /agent/v1/events")

    def submit_bundle_import(
        self, bundle_payload: str, *, idempotency_key: str
    ) -> BundleImportView:
        raise self._unwired("POST /agent/v1/bundles/import-requests")

    def get_latest_bundle_import(self) -> BundleImportView | None:
        raise self._unwired("GET /agent/v1/bundles/{id}")

    def list_sealed_deliveries(self) -> list[SealedDeliveryRef]:
        raise self._unwired("GET /agent/v1/spine/query?class=Episodes")

    def open_sealed(self, sealed_id: str, *, idempotency_key: str) -> SealedPlaintext:
        raise self._unwired(f"POST /agent/v1/sealed/{sealed_id}/open")

    def get_bom(self, bom_revision_cid: str) -> SpineBomView | None:
        raise self._unwired(f"GET /agent/v1/spine/boms/{bom_revision_cid}")

    def get_active_stay(self) -> StayView | None:
        raise self._unwired("GET /agent/v1/spine/query")

    def get_active_dispute(self) -> DisputeView | None:
        raise self._unwired("GET /agent/v1/spine/query")

    def get_receipt(self, receipt_id: str | None = None) -> ReceiptView | None:
        raise self._unwired("GET /agent/v1/spine/query")

    def search_offers(
        self,
        *,
        region_coarse: str,
        check_in: str,
        check_out: str,
        idempotency_key: str,
    ) -> SearchResultView:
        raise self._unwired("POST /agent/v1/drafts (DISCOVER)")

    def get_offer(self, offer_id: str) -> OfferView | None:
        raise self._unwired("GET /agent/v1/spine/query")
