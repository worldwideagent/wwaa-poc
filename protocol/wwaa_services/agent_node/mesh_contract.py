"""Mesh-side owner-approval and read-only inspection contracts for an agent node.

Both surfaces live on the node's ``mesh`` listener (port 7000) and are never
exposed on any application network (boundary rules 9, 11, 12; reference C3
sections 6 and 7):

- Owner surface (``/owner/v1/*``, called by ``owner-console``):
  - ``GET /owner/v1/approval-requests/{approval_request_digest}`` returns exact
    canonical bytes to be approved alongside typed card fields (spec CLI-011 /
    CLI-012 p.368).
  - ``POST /owner/v1/approvals`` delivers the cold-root-signed result
    (``auth.mandate``, ``auth.policy_update``, ``client.rebind``, or
    ``spine.owner_approval`` plus its ``signature.block``) validated via
    ``wwaa_core.types.validate``.
- Read-only inspection surface (``/inspect/v1/*``, called by ``inspector``):
  - Strictly ``GET`` only: ``/inspect/v1/flow``, ``/inspect/v1/spine``,
    ``/inspect/v1/effects``, ``/inspect/v1/hooks``, and
    ``/inspect/v1/imports/{bundle_id}``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from inspect import isawaitable
from types import TracebackType
from typing import Annotated, Any, Literal, Protocol
from urllib.parse import quote

import httpx
from fastapi import Depends, FastAPI, Header, Query
from fastapi.routing import APIRouter
from pydantic import AfterValidator, ConfigDict, Field, WithJsonSchema, model_validator
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import CanonicalError, dumps
from wwaa_core.errors import Decision, ReasonCode, Stage, SubState
from wwaa_core.types import SchemaError, validate

from wwaa_services.agent_node.api_contract import (
    IDEMPOTENCY_KEY_PATTERN,
    PROBLEM_MEDIA_TYPE,
    AmountStr,
    ApprovalKindName,
    ApprovalStatusName,
    AssetIdStr,
    DigestStr,
    IdentStr,
    IndexStr,
    LabelStr,
    PromotionTargetClassName,
    SpineClassName,
    SpineCompartmentName,
    SpineStatusName,
    live_route_table,
)
from wwaa_services.agent_node.border_contract import (
    BORDER_NETWORK,
    BORDER_PORT,
    _StrictServiceModel,
    clean_service_openapi,
    install_service_error_handlers,
    service_error_from_response,
)

SignedApprovalRecordType = Literal[
    "auth.mandate",
    "auth.policy_update",
    "client.rebind",
    "spine.owner_approval",
]


def _make_wire_validator(record_type: str) -> Callable[[Any], dict[str, Any]]:
    def _validate(value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError(f"{record_type} must be a JSON object")
        try:
            dumps(value)
            return validate(record_type, value)
        except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
            raise ValueError(str(exc)) from exc

    return _validate


WireSignatureBlock = Annotated[
    dict[str, Any],
    AfterValidator(_make_wire_validator("signature.block")),
    WithJsonSchema(
        {
            "type": "object",
            "title": "SignatureBlockRecord",
            "description": "Frozen wire record signature.block/1 validated by wwaa_core.types.validate.",
        }
    ),
]

WireActiveStateSummary = Annotated[
    dict[str, Any],
    AfterValidator(_make_wire_validator("active_state.summary")),
    WithJsonSchema(
        {
            "type": "object",
            "title": "ActiveStateSummaryRecord",
            "description": "Frozen wire record active_state.summary/1 validated by wwaa_core.types.validate.",
        }
    ),
]

WireSpineBom = Annotated[
    dict[str, Any],
    AfterValidator(_make_wire_validator("spine.bom")),
    WithJsonSchema(
        {
            "type": "object",
            "title": "SpineBomRecord",
            "description": "Frozen wire record spine.bom/1 validated by wwaa_core.types.validate.",
        }
    ),
]

WireSpineRevision = Annotated[
    dict[str, Any],
    AfterValidator(_make_wire_validator("spine.revision")),
    WithJsonSchema(
        {
            "type": "object",
            "title": "SpineRevisionRecord",
            "description": "Frozen wire record spine.revision/1 validated by wwaa_core.types.validate.",
        }
    ),
]


class AssetLimitSummary(_StrictServiceModel):
    """Exact integer per-asset limit rendered on an owner approval card."""

    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    max_amount: AmountStr


class MandateApprovalCard(_StrictServiceModel):
    """Typed fields from a candidate root mandate rendered on the owner console card."""

    mandate_id: IdentStr
    delegate_id: IdentStr
    policy_digest: DigestStr
    allowed_actions: list[ActionKind]
    denied_rights_actions: list[ActionKind] = Field(default_factory=list)
    recipient_rules: list[IdentStr]
    purpose_rules: list[LabelStr]
    data_scope: list[LabelStr]
    per_asset_limits: list[AssetLimitSummary]
    fee_limits: list[AssetLimitSummary] = Field(default_factory=list)
    budget_authority_id: IdentStr
    window_epochs: IndexStr
    expires_at: IndexStr


class PromotionApprovalCard(_StrictServiceModel):
    """Typed fields for a SPINE Procedures promotion approval card (spec p.87)."""

    proposal_id: IdentStr
    source_revision_digest: DigestStr
    target_object_id: IdentStr
    target_spine_class: PromotionTargetClassName
    expected_head_digest: DigestStr | None = None
    bom_revision_digest: DigestStr | None = None


class PolicyUpdateApprovalCard(_StrictServiceModel):
    """Typed fields for an EPOCH_BUMP or CLIENT_REBIND approval card (spec pp.370, 447)."""

    expected_policy_epoch: IndexStr
    policy_epoch: IndexStr
    active_policy_root: DigestStr | None = None
    keyset_commitment: DigestStr | None = None
    new_delegate_key_id: DigestStr | None = None
    new_delegate_key: dict[str, Any] | None = Field(
        default=None,
        description=(
            "EPOCH_BUMP: the public key record that takes the place of every working key. The update "
            "holds only the commitment of the new keyset. The console derives that keyset from the "
            "ledger's present one and this key, and refuses the card if the commitment differs."
        ),
    )
    writer_fence: DigestStr | None = None
    predecessor_update_digest: DigestStr | None = None


class ActionApprovalCard(_StrictServiceModel):
    """Typed fields for an exact ActionIntent approval card (spec p.368)."""

    action_kind: ActionKind
    recipient_authority_id: IdentStr
    term_cid: DigestStr | None = None
    all_in_asset_limits: list[AssetLimitSummary] = Field(default_factory=list)
    expires_at: IndexStr
    disposition: dict[str, Any] | None = Field(
        default=None,
        description=(
            "The dispute.disposition whose digest the intent binds, when the action admits a fault. "
            "The console checks it against the intent and shows the owner the fault and its highest cost."
        ),
    )


class ApprovalRequestSummary(_StrictServiceModel):
    """Inbox summary row returned by ``GET /owner/v1/approval-requests``.

    Carries only digest, kind, owner account and status; the full card with
    canonical bytes is still fetched by digest.
    """

    approval_request_digest: DigestStr
    kind: ApprovalKindName
    account_id: IdentStr
    status: ApprovalStatusName


class OpenAmountSummary(_StrictServiceModel):
    """One amount that an operation of this node may still cost its owner."""

    account_id: IdentStr
    operation_id: IdentStr
    action_kind: ActionKind
    stage: Stage
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    amount: AmountStr
    since_epoch: IndexStr = Field(description="The ledger epoch at which the node set the amount aside.")
    approved_by_owner: bool = Field(
        description="True for an amount the owner approved on its own. It uses nothing of a mandate's limit."
    )


class ApprovalRequestsListResponse(_StrictServiceModel):
    """List of approval request summaries for the owner console inbox.

    ``open_amounts`` comes from the node's own store, oldest first. It needs no
    ledger. Once an operation is signed, no clock ends its entry: only a final answer does.
    """

    requests: list[ApprovalRequestSummary]
    open_amounts: list[OpenAmountSummary] = Field(default_factory=list)


class ApprovalRequestCardResponse(_StrictServiceModel):
    """Approval request details and exact canonical bytes for ``owner-console`` (spec p.368)."""

    approval_request_digest: DigestStr
    kind: ApprovalKindName
    subject_digest: DigestStr
    account_id: IdentStr
    node_id: IdentStr
    expires_at: IndexStr
    status: ApprovalStatusName
    canonical_payload_b64: str = Field(min_length=1)
    canonical_payload_digest: DigestStr
    mandate_card: MandateApprovalCard | None = None
    promotion_card: PromotionApprovalCard | None = None
    promotion_target: WireSpineRevision | None = None
    promotion_payload: dict[str, Any] | None = None
    policy_card: PolicyUpdateApprovalCard | None = None
    action_card: ActionApprovalCard | None = None
    untrusted_app_label: str | None = Field(default=None, max_length=256)


class OwnerApprovalSubmission(_StrictServiceModel):
    """Cold-root-signed approval result delivered by ``owner-console`` to the node."""

    approval_request_digest: DigestStr
    kind: ApprovalKindName
    outcome: Literal["APPROVED", "REJECTED"]
    signed_record_type: SignedApprovalRecordType | None = None
    signed_record: dict[str, Any] | None = None
    signature: WireSignatureBlock | None = None
    rejection_note: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def _validate_signed_record(self) -> OwnerApprovalSubmission:
        if self.outcome == "APPROVED":
            if self.signed_record_type is None or self.signed_record is None or self.signature is None:
                raise ValueError(
                    "APPROVED submission requires signed_record_type, signed_record and signature"
                )
            try:
                dumps(self.signed_record)
                self.signed_record = validate(self.signed_record_type, self.signed_record)
            except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
                raise ValueError(f"invalid {self.signed_record_type}: {exc}") from exc
        else:
            if self.signed_record is not None or self.signature is not None:
                raise ValueError("REJECTED submission must not carry a signed record or signature")
        return self


class OwnerApprovalAck(_StrictServiceModel):
    """Node acknowledgement after verifying a cold-root-signed approval result."""

    approval_request_digest: DigestStr
    accepted: bool
    status: ApprovalStatusName
    verified_cold_root_key_id: DigestStr | None = None
    reason_codes: list[ReasonCode] = Field(default_factory=list)


class InspectFlowEntry(_StrictServiceModel):
    """One recorded draft -> gate -> signer audit entry for the inspector."""

    operation_id: IdentStr
    proposal_id: IdentStr
    action_kind: ActionKind
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    stage: Stage
    action_intent_digest: DigestStr | None = None
    term_cid: DigestStr | None = None
    signer_invoked: bool
    recorded_epoch: IndexStr


class InspectFlowResponse(_StrictServiceModel):
    """Read-only draft/gate/signer log and signer accept counter (rule 10)."""

    node_id: IdentStr
    account_id: IdentStr
    watermark: IndexStr
    signer_accept_count: IndexStr
    signer_refuse_count: IndexStr
    entries: list[InspectFlowEntry]


class InspectSpineEntry(_StrictServiceModel):
    """One SPINE revision entry with derived status for the inspector."""

    revision_digest: DigestStr
    object_id: IdentStr
    spine_class: SpineClassName
    compartment: SpineCompartmentName
    purpose: LabelStr
    author_principal: IdentStr
    status: SpineStatusName
    source_label: LabelStr
    valid_from: IndexStr
    valid_to: IndexStr | None = None
    observed_at: IndexStr
    recorded_at: IndexStr
    payload_digest: DigestStr


class InspectSpineResponse(_StrictServiceModel):
    """Read-only SPINE revisions by class and immutable SPINE-BOM revisions."""

    node_id: IdentStr
    account_id: IdentStr
    watermark: IndexStr
    revisions: list[InspectSpineEntry]
    boms: list[WireSpineBom] = Field(default_factory=list)
    memory_chain_head: DigestStr | None = Field(
        default=None,
        description="Digest of the latest hash-chained memory event, when the store has one.",
    )
    memory_chain_position: IndexStr | None = Field(
        default=None,
        description="Position of that memory event as a canonical index string.",
    )


class InspectEffectsResponse(_StrictServiceModel):
    """Read-only active-state summary and fence status for the inspector."""

    node_id: IdentStr
    account_id: IdentStr
    policy_epoch: IndexStr
    watermark: IndexStr
    summary: WireActiveStateSummary
    writer_fence: DigestStr | None = None
    active_mandate_digests: list[DigestStr] = Field(default_factory=list)


class DemoHookLogEntry(_StrictServiceModel):
    """One recorded demo-hook invocation surfaced to the inspector (rule 14)."""

    seq: IndexStr
    hook_kind: str = Field(min_length=1, max_length=64)
    active: bool
    reason: str | None = Field(default=None, max_length=256)
    recorded_epoch: IndexStr


class InspectHooksResponse(_StrictServiceModel):
    """Read-only demo-hook activation flag and audit log (rule 14)."""

    node_id: IdentStr
    hooks_enabled: bool
    events: list[DemoHookLogEntry]


class InspectImportResponse(_StrictServiceModel):
    """Read-only comparison of node vs independent verifier import reports (M3)."""

    bundle_id: IdentStr
    status: Literal["NEEDS_APPROVAL", "PENDING", "READY", "IMPORTED", "REJECTED"]
    reports_equal: bool
    node_report: dict[str, Any]
    verify2_report: dict[str, Any] | None = None


class OwnerBackend(Protocol):
    """Protocol implemented by an agent node for ``/owner/v1/*`` mesh routes."""

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse | Awaitable[ApprovalRequestsListResponse]: ...

    def get_approval_request(
        self,
        approval_request_digest: str,
    ) -> ApprovalRequestCardResponse | Awaitable[ApprovalRequestCardResponse]: ...

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck | Awaitable[OwnerApprovalAck]: ...

    def request_key_change(self) -> ApprovalRequestSummary | Awaitable[ApprovalRequestSummary]: ...


class InspectBackend(Protocol):
    """Protocol implemented by an agent node for read-only ``/inspect/v1/*`` routes."""

    def get_inspect_flow(
        self,
        *,
        limit: int = 50,
    ) -> InspectFlowResponse | Awaitable[InspectFlowResponse]: ...

    def get_inspect_spine(
        self,
        *,
        spine_class: SpineClassName | None = None,
        limit: int = 100,
    ) -> InspectSpineResponse | Awaitable[InspectSpineResponse]: ...

    def get_inspect_effects(
        self,
    ) -> InspectEffectsResponse | Awaitable[InspectEffectsResponse]: ...

    def get_inspect_hooks(
        self,
    ) -> InspectHooksResponse | Awaitable[InspectHooksResponse]: ...

    def get_inspect_import(
        self,
        bundle_id: str,
    ) -> InspectImportResponse | Awaitable[InspectImportResponse]: ...


class UnimplementedOwnerBackend:
    """Default owner backend answering HTTP 501 problem+json for every route."""

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)

        def _unimplemented(*_args: Any, **_kwargs: Any) -> Any:
            raise NotImplementedError(name)

        return _unimplemented


class UnimplementedInspectBackend:
    """Default inspect backend answering HTTP 501 problem+json for every route."""

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)

        def _unimplemented(*_args: Any, **_kwargs: Any) -> Any:
            raise NotImplementedError(name)

        return _unimplemented


async def _invoke(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    result = fn(*args, **kwargs)
    if isawaitable(result):
        return await result
    return result


def _error_responses(*statuses: int) -> dict[int | str, dict[str, Any]]:
    return {
        status: {
            "content": {
                PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ServiceProblemDetail"}}
            }
        }
        for status in statuses
    }


def _require_idempotency_key(
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        pattern=IDEMPOTENCY_KEY_PATTERN,
        description="Idempotency key required on owner approval delivery.",
    ),
) -> str:
    return idempotency_key


def create_owner_router(backend: OwnerBackend) -> APIRouter:
    """Create the ``/owner/v1`` router called by ``owner-console`` over ``mesh``."""
    router = APIRouter(prefix="/owner/v1")
    read_errors = _error_responses(400, 404, 501, 503)
    write_errors = _error_responses(400, 403, 404, 409, 501, 503)

    @router.get(
        "/approval-requests",
        operation_id="list_approval_requests",
        response_model=ApprovalRequestsListResponse,
        responses=read_errors,
    )
    async def list_approval_requests(
        status: ApprovalStatusName | None = Query(default=None),
    ) -> ApprovalRequestsListResponse:
        return await _invoke(backend.list_approval_requests, status=status)

    @router.get(
        "/approval-requests/{approval_request_digest}",
        operation_id="get_approval_request",
        response_model=ApprovalRequestCardResponse,
        responses=read_errors,
    )
    async def get_approval_request(
        approval_request_digest: DigestStr,
    ) -> ApprovalRequestCardResponse:
        return await _invoke(backend.get_approval_request, approval_request_digest)

    @router.post(
        "/approvals",
        operation_id="submit_owner_approval",
        response_model=OwnerApprovalAck,
        responses=write_errors,
    )
    async def submit_owner_approval(
        body: OwnerApprovalSubmission,
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> OwnerApprovalAck:
        return await _invoke(backend.submit_owner_approval, body, idempotency_key=idempotency_key)

    @router.post(
        "/key-changes",
        operation_id="request_key_change",
        response_model=ApprovalRequestSummary,
        responses=_error_responses(403, 409, 501, 503),
        description=(
            "Prepare a new working key and return the EPOCH_BUMP request for it. Nothing changes "
            "until the owner's cold root has signed. While one is open, the same request is returned."
        ),
    )
    async def request_key_change() -> ApprovalRequestSummary:
        return await _invoke(backend.request_key_change)

    return router


def create_inspect_router(backend: InspectBackend) -> APIRouter:
    """Create the strictly read-only (GET-only) ``/inspect/v1`` router."""
    router = APIRouter(prefix="/inspect/v1")
    read_errors = _error_responses(400, 404, 501, 503)

    @router.get(
        "/flow",
        operation_id="get_inspect_flow",
        response_model=InspectFlowResponse,
        responses=read_errors,
    )
    async def get_inspect_flow(
        limit: int = Query(default=50, ge=1, le=500),
    ) -> InspectFlowResponse:
        return await _invoke(backend.get_inspect_flow, limit=limit)

    @router.get(
        "/spine",
        operation_id="get_inspect_spine",
        response_model=InspectSpineResponse,
        responses=read_errors,
    )
    async def get_inspect_spine(
        spine_class: SpineClassName | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> InspectSpineResponse:
        return await _invoke(backend.get_inspect_spine, spine_class=spine_class, limit=limit)

    @router.get(
        "/effects",
        operation_id="get_inspect_effects",
        response_model=InspectEffectsResponse,
        responses=read_errors,
    )
    async def get_inspect_effects() -> InspectEffectsResponse:
        return await _invoke(backend.get_inspect_effects)

    @router.get(
        "/hooks",
        operation_id="get_inspect_hooks",
        response_model=InspectHooksResponse,
        responses=read_errors,
    )
    async def get_inspect_hooks() -> InspectHooksResponse:
        return await _invoke(backend.get_inspect_hooks)

    @router.get(
        "/imports/{bundle_id}",
        operation_id="get_inspect_import",
        response_model=InspectImportResponse,
        responses=read_errors,
    )
    async def get_inspect_import(bundle_id: IdentStr) -> InspectImportResponse:
        return await _invoke(backend.get_inspect_import, bundle_id)

    return router


def create_owner_app(backend: OwnerBackend | None = None) -> FastAPI:
    """Create a standalone FastAPI app for ``/owner/v1/*`` (docs disabled)."""
    resolved: OwnerBackend = backend if backend is not None else UnimplementedOwnerBackend()
    app = FastAPI(
        title="WWAA PoC Node Owner Approval API",
        version="1.0.0",
        description="Mesh-side owner approval request and delivery surface (port 7000).",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(create_owner_router(resolved))
    install_service_error_handlers(app)
    return app


def create_inspect_app(backend: InspectBackend | None = None) -> FastAPI:
    """Create a standalone GET-only FastAPI app for ``/inspect/v1/*`` (docs disabled)."""
    resolved: InspectBackend = backend if backend is not None else UnimplementedInspectBackend()
    app = FastAPI(
        title="WWAA PoC Node Read-Only Inspection API",
        version="1.0.0",
        description="Mesh-side read-only (GET-only) inspection surface for the inspector (port 7000).",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(create_inspect_router(resolved))
    install_service_error_handlers(app)
    return app


def create_mesh_app(
    owner_backend: OwnerBackend | None = None,
    inspect_backend: InspectBackend | None = None,
) -> FastAPI:
    """Create a combined mesh app mounting both ``/owner/v1/*`` and ``/inspect/v1/*``."""
    app = FastAPI(
        title="WWAA PoC Node Mesh Owner and Inspect API",
        version="1.0.0",
        description="Combined mesh-side owner approval and read-only inspection surfaces (port 7000).",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(
        create_owner_router(owner_backend if owner_backend is not None else UnimplementedOwnerBackend())
    )
    app.include_router(
        create_inspect_router(
            inspect_backend if inspect_backend is not None else UnimplementedInspectBackend()
        )
    )
    install_service_error_handlers(app)
    return app


def export_owner_openapi() -> dict[str, Any]:
    """Export the deterministic OpenAPI 3.1 schema for ``/owner/v1/*``."""
    return clean_service_openapi(create_owner_app().openapi(), network=BORDER_NETWORK, port=BORDER_PORT)


def export_inspect_openapi() -> dict[str, Any]:
    """Export the deterministic OpenAPI 3.1 schema for ``/inspect/v1/*``."""
    return clean_service_openapi(create_inspect_app().openapi(), network=BORDER_NETWORK, port=BORDER_PORT)


class OwnerClient:
    """Blocking typed HTTP client used by ``owner-console`` over ``mesh``."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        if not base_url or not base_url.strip():
            raise ValueError("base_url must be a non-empty URL")
        self._base_url = base_url.rstrip("/")
        self._owns_client = http_client is None
        headers = {"Accept": f"application/json, {PROBLEM_MEDIA_TYPE}"}
        if http_client is not None:
            self._http = http_client
            self._http.headers.update(headers)
        else:
            self._http = httpx.Client(
                base_url=self._base_url,
                headers=headers,
                timeout=timeout,
                transport=transport,
            )

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> OwnerClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        params: dict[str, Any] = {}
        if status is not None:
            params["status"] = status
        resp = self._http.get("/owner/v1/approval-requests", params=params)
        if resp.status_code != 200:
            raise service_error_from_response(resp)
        return ApprovalRequestsListResponse.model_validate(resp.json())

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        path = f"/owner/v1/approval-requests/{quote(approval_request_digest, safe='')}"
        resp = self._http.get(path)
        if resp.status_code != 200:
            raise service_error_from_response(resp)
        return ApprovalRequestCardResponse.model_validate(resp.json())

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        resp = self._http.post(
            "/owner/v1/approvals",
            headers={"Idempotency-Key": idempotency_key},
            json=body.model_dump(mode="json"),
        )
        if resp.status_code != 200:
            raise service_error_from_response(resp)
        return OwnerApprovalAck.model_validate(resp.json())

    def request_key_change(self) -> ApprovalRequestSummary:
        resp = self._http.post("/owner/v1/key-changes")
        if resp.status_code != 200:
            raise service_error_from_response(resp)
        return ApprovalRequestSummary.model_validate(resp.json())


class InspectClient:
    """Blocking typed read-only HTTP client used by ``inspector`` over ``mesh``."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        if not base_url or not base_url.strip():
            raise ValueError("base_url must be a non-empty URL")
        self._base_url = base_url.rstrip("/")
        self._owns_client = http_client is None
        headers = {"Accept": f"application/json, {PROBLEM_MEDIA_TYPE}"}
        if http_client is not None:
            self._http = http_client
            self._http.headers.update(headers)
        else:
            self._http = httpx.Client(
                base_url=self._base_url,
                headers=headers,
                timeout=timeout,
                transport=transport,
            )

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> InspectClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _get(self, path: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self._http.get(path, params=params)
        if resp.status_code != 200:
            raise service_error_from_response(resp)
        return resp.json()

    def get_inspect_flow(self, *, limit: int = 50) -> InspectFlowResponse:
        return InspectFlowResponse.model_validate(
            self._get("/inspect/v1/flow", params={"limit": limit})
        )

    def get_inspect_spine(
        self,
        *,
        spine_class: SpineClassName | None = None,
        limit: int = 100,
    ) -> InspectSpineResponse:
        params: dict[str, Any] = {"limit": limit}
        if spine_class is not None:
            params["spine_class"] = spine_class
        return InspectSpineResponse.model_validate(self._get("/inspect/v1/spine", params=params))

    def get_inspect_effects(self) -> InspectEffectsResponse:
        return InspectEffectsResponse.model_validate(self._get("/inspect/v1/effects"))

    def get_inspect_hooks(self) -> InspectHooksResponse:
        return InspectHooksResponse.model_validate(self._get("/inspect/v1/hooks"))

    def get_inspect_import(self, bundle_id: str) -> InspectImportResponse:
        path = f"/inspect/v1/imports/{quote(bundle_id, safe='')}"
        return InspectImportResponse.model_validate(self._get(path))


__all__ = [
    "ActionApprovalCard",
    "ApprovalRequestCardResponse",
    "ApprovalRequestsListResponse",
    "ApprovalRequestSummary",
    "AssetLimitSummary",
    "ConfigDict",
    "DemoHookLogEntry",
    "InspectBackend",
    "InspectClient",
    "InspectEffectsResponse",
    "InspectFlowEntry",
    "InspectFlowResponse",
    "InspectHooksResponse",
    "InspectImportResponse",
    "InspectSpineEntry",
    "InspectSpineResponse",
    "MandateApprovalCard",
    "OwnerApprovalAck",
    "OwnerApprovalSubmission",
    "OwnerBackend",
    "OwnerClient",
    "PolicyUpdateApprovalCard",
    "PromotionApprovalCard",
    "SignedApprovalRecordType",
    "UnimplementedInspectBackend",
    "UnimplementedOwnerBackend",
    "WireActiveStateSummary",
    "WireSignatureBlock",
    "WireSpineBom",
    "create_inspect_app",
    "create_inspect_router",
    "create_mesh_app",
    "create_owner_app",
    "create_owner_router",
    "export_inspect_openapi",
    "export_owner_openapi",
    "live_route_table",
]
