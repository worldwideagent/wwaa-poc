"""WWAP border HTTP contract for an agent node (mesh network, port 7000).

This listener serves peer-to-peer signed WWAP envelopes on the internal
``mesh`` network and is never reachable from an application network (boundary
rule 9; reference C2 & C3 section 3).

Design lineage:
- Routes follow reference C3 section 3 (spec p.101): ``GET /wwap/manifest``,
  ``POST /wwap/v1/route/interest``, ``POST /wwap/v1/quotes``,
  ``POST /wwap/v1/consultations``, ``POST /spine/v1/episodes``,
  ``GET /wwap/v1/operations/{operation_id}``, ``GET /wwap/v1/notifications``,
  plus ``GET /healthz`` (reference C1 section 3).
- Every POST body is strictly one frozen ``wwap.envelope`` wire record
  validated via ``wwaa_core.types.validate``; unknown envelope types or
  malformed payloads are refused with a structured ``application/problem+json``
  response carrying reason codes (spec p.470), never HTTP 500.
- Keys advertised in ``GET /wwap/manifest`` are discovery hints only; callers
  must verify keys and policy epochs exclusively against checkpoint-attested
  ledger state (spec p.576; review U-09).
- FastAPI's docs, redoc and openapi routes are disabled on the live app.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
from collections.abc import Awaitable, Callable
from inspect import isawaitable
from types import TracebackType
from typing import Annotated, Any, Literal, Protocol
from urllib.parse import quote

import httpx
from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRouter
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    WithJsonSchema,
)
from starlette.exceptions import HTTPException as StarletteHTTPException
from wwaa_core.canonical import CanonicalError, dumps, loads_strict
from wwaa_core.dst import RECORD_TYPES
from wwaa_core.errors import (
    BORDER_CONFLICT_CODES,
    INDETERMINATE_REASONS,
    ApiErrorCode,
    Decision,
    ReasonCode,
    Stage,
    SubState,
)
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.model import ID_PATTERN

from wwaa_services.agent_node.api_contract import (
    AMOUNT_PATTERN,
    DIGEST_PATTERN,
    PROBLEM_MEDIA_TYPE,
    live_route_table,
)

BORDER_PORT = 7000
BORDER_NETWORK = "mesh"

IndexStr = Annotated[str, StringConstraints(pattern=AMOUNT_PATTERN)]
DigestStr = Annotated[str, StringConstraints(pattern=DIGEST_PATTERN)]
IdentStr = Annotated[str, StringConstraints(pattern=ID_PATTERN)]

ProfileName = Literal["route", "commerce", "rights", "dispute", "client"]

ServiceProblemCodeName = Literal[
    "SCHEMA_INVALID",
    "TOKEN_INVALID",
    "CAPABILITY_MISSING",
    "IDEMPOTENCY_KEY_REUSED",
    "REVISION_CONFLICT",
    "PROPOSAL_TOO_LARGE",
    "UNSUPPORTED_APP_SCHEMA",
    "QUOTA_LIMIT",
    "VERIFICATION_UNAVAILABLE",
    "UNTYPED_PROPOSAL",
    "POLICY_EPOCH_CAS_CONFLICT",
    "DENIED",
    "INDETERMINATE",
    "NOT_FOUND",
    "NOT_IMPLEMENTED",
]


def _make_wire_validator(record_type: str) -> Callable[[Any], dict[str, Any]]:
    """Build a Pydantic AfterValidator delegating strictly to ``wwaa_core.types.validate``."""

    def _validate(value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError(f"{record_type} must be a JSON object")
        try:
            # Round-trip through canonical dumps to reject floats and unsafe ints inside opaque payloads.
            dumps(value)
            return validate(record_type, value)
        except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
            raise ValueError(str(exc)) from exc

    return _validate


WireEnvelope = Annotated[
    dict[str, Any],
    AfterValidator(_make_wire_validator("wwap.envelope")),
    WithJsonSchema(
        {
            "type": "object",
            "title": "WwapEnvelopeRecord",
            "description": "Frozen wire record wwap.envelope/1 validated by wwaa_core.types.validate.",
        }
    ),
]

WireHoldReceipt = Annotated[
    dict[str, Any],
    AfterValidator(_make_wire_validator("vouch.receipt")),
    WithJsonSchema(
        {
            "type": "object",
            "title": "HoldReceiptRecord",
            "description": "Frozen wire record vouch.receipt/1 validated by wwaa_core.types.validate.",
        }
    ),
]


class _StrictServiceModel(BaseModel):
    """Base for closed service wrapper models; rejects unknown keys."""

    model_config = ConfigDict(extra="forbid")


class ServiceProblemDetail(_StrictServiceModel):
    """RFC 9457 problem+json error body for protocol service listeners (spec p.470)."""

    type: str
    title: str
    status: int = Field(ge=400, le=599)
    detail: str
    instance: str | None = None
    code: ServiceProblemCodeName
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    operation_id: IdentStr | None = None
    retryable: bool = False
    evidence_ref: DigestStr | None = None


class ServiceProblemError(Exception):
    """Structured service error rendered as ``application/problem+json``."""

    def __init__(
        self,
        *,
        code: ServiceProblemCodeName,
        status: int,
        title: str,
        detail: str,
        reason_codes: list[ReasonCode] | tuple[ReasonCode, ...] = (),
        operation_id: str | None = None,
        retryable: bool = False,
        evidence_ref: str | None = None,
        instance: str | None = None,
    ) -> None:
        self.code = code
        self.status = status
        self.title = title
        self.detail = detail
        self.reason_codes = list(reason_codes)
        self.operation_id = operation_id
        self.retryable = retryable
        self.evidence_ref = evidence_ref
        self.instance = instance
        super().__init__(detail)

    @classmethod
    def from_reason(
        cls,
        reason: ReasonCode,
        detail: str,
        *,
        operation_id: str | None = None,
        extra_reasons: list[ReasonCode] | tuple[ReasonCode, ...] = (),
        instance: str | None = None,
    ) -> ServiceProblemError:
        """Map a border/ledger reason code to C1 section 9 HTTP status (403, 409, or 503)."""
        reasons = [reason, *[r for r in extra_reasons if r is not reason]]
        if reason in BORDER_CONFLICT_CODES:
            return cls(
                code="POLICY_EPOCH_CAS_CONFLICT",
                status=409,
                title="Conflict",
                detail=detail,
                reason_codes=reasons,
                operation_id=operation_id,
                retryable=False,
                instance=instance,
            )
        if reason in INDETERMINATE_REASONS:
            return cls(
                code="INDETERMINATE",
                status=503,
                title="Indeterminate",
                detail=detail,
                reason_codes=reasons,
                operation_id=operation_id,
                retryable=True,
                instance=instance,
            )
        return cls(
            code="DENIED",
            status=403,
            title="Denied",
            detail=detail,
            reason_codes=reasons,
            operation_id=operation_id,
            retryable=False,
            instance=instance,
        )

    @classmethod
    def not_found(cls, detail: str, *, instance: str | None = None) -> ServiceProblemError:
        return cls(
            code="NOT_FOUND",
            status=404,
            title="Not Found",
            detail=detail,
            instance=instance,
        )

    @classmethod
    def not_implemented(cls, name: str, *, instance: str | None = None) -> ServiceProblemError:
        return cls(
            code="NOT_IMPLEMENTED",
            status=501,
            title="Not Implemented",
            detail=f"backend method {name} is not implemented",
            instance=instance,
        )

    def to_problem(self, instance: str | None = None) -> ServiceProblemDetail:
        return ServiceProblemDetail(
            type=f"urn:wwaa-poc:problem:{self.code}",
            title=self.title,
            status=self.status,
            detail=self.detail,
            instance=self.instance or instance,
            code=self.code,
            reason_codes=list(self.reason_codes),
            operation_id=self.operation_id,
            retryable=self.retryable,
            evidence_ref=self.evidence_ref,
        )


class ServiceClientError(Exception):
    """Raised by blocking protocol service clients on non-2xx HTTP responses."""

    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        detail: str,
        reason_codes: tuple[ReasonCode, ...] = (),
        operation_id: str | None = None,
        retryable: bool = False,
        problem: ServiceProblemDetail | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.detail = detail
        self.reason_codes = reason_codes
        self.operation_id = operation_id
        self.retryable = retryable
        self.problem = problem
        super().__init__(f"[{status_code} {code}] {detail}")


def service_error_from_response(response: httpx.Response) -> ServiceClientError:
    """Decode a non-2xx ``application/problem+json`` response into ``ServiceClientError``."""
    problem: ServiceProblemDetail | None = None
    try:
        raw = response.json()
    except ValueError:
        raw = None
    if isinstance(raw, dict):
        try:
            problem = ServiceProblemDetail.model_validate(raw)
        except ValidationError:
            problem = None
    if problem is not None:
        return ServiceClientError(
            status_code=response.status_code,
            code=problem.code,
            detail=problem.detail,
            reason_codes=tuple(problem.reason_codes),
            operation_id=problem.operation_id,
            retryable=problem.retryable,
            problem=problem,
        )
    return ServiceClientError(
        status_code=response.status_code,
        code="HTTP_ERROR",
        detail=response.text[:256] or f"HTTP {response.status_code}",
        retryable=response.status_code in {429, 503},
    )


class SyncASGITransport(httpx.BaseTransport):
    """Synchronous ``httpx.BaseTransport`` driving an in-process FastAPI ASGI app.

    Allows fast-tier tests and multi-service in-process harnesses to connect
    two services over their typed blocking clients with zero network I/O.
    """

    def __init__(self, app: Any) -> None:
        self._async_transport = httpx.ASGITransport(app=app)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        async def _call() -> httpx.Response:
            resp = await self._async_transport.handle_async_request(request)
            body = await resp.aread()
            await resp.aclose()
            return httpx.Response(
                status_code=resp.status_code,
                headers=resp.headers,
                content=body,
            )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_call())
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, _call()).result()


class BorderHealthResponse(_StrictServiceModel):
    """Liveness response for ``GET /healthz`` on the WWAP border listener."""

    status: Literal["ok", "degraded"]
    node_id: IdentStr
    account_id: IdentStr
    policy_epoch: IndexStr
    watermark: IndexStr


class BorderManifestResponse(_StrictServiceModel):
    """Discovery manifest advertising node id, account id and current key ids.

    Keys advertised here are untrusted discovery hints; peers must obtain
    verified keys and epochs from checkpoint-attested ledger state (spec p.576).
    """

    schema_id: Literal["wwaa-poc/route.manifest/1"] = Field(
        default="wwaa-poc/route.manifest/1",
        alias="schema",
    )
    node_id: IdentStr
    account_id: IdentStr
    policy_epoch: IndexStr
    profiles: list[ProfileName] = Field(min_length=1)
    delegate_key_id: DigestStr
    adjudicator_key_id: DigestStr | None = None
    kem_key_id: DigestStr | None = None
    keyset_commitment: DigestStr
    trust_note: str = (
        "Key ids advertised here are hints only; verify against checkpoint-attested account state."
    )

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class BorderEnvelopeResponse(_StrictServiceModel):
    """Typed border result carrying status, reason codes and an optional reply envelope."""

    accepted: bool
    operation_id: IdentStr
    stage: Stage
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    episode_digest: DigestStr | None = None
    reply_envelope: WireEnvelope | None = None


class BorderOperationStatusResponse(_StrictServiceModel):
    """Operation status returned by ``GET /wwap/v1/operations/{operation_id}`` (spec p.431)."""

    operation_id: IdentStr
    original_operation_id: IdentStr
    stage: Stage
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    receipts: list[WireHoldReceipt] = Field(default_factory=list)
    retryable: bool = False


class BorderNotification(_StrictServiceModel):
    """One pull-based peer notification item on ``GET /wwap/v1/notifications``."""

    seq: IndexStr
    notification_id: IdentStr
    operation_id: IdentStr | None = None
    envelope_type: str = Field(min_length=1, max_length=64)
    envelope: WireEnvelope


class BorderNotificationsResponse(_StrictServiceModel):
    """Cursor-paged notifications from the border listener."""

    notifications: list[BorderNotification]
    next_cursor: str
    has_more: bool


class BorderBackend(Protocol):
    """Protocol implemented by the agent node's WWAP border service."""

    def get_healthz(self) -> BorderHealthResponse | Awaitable[BorderHealthResponse]: ...

    def get_manifest(self) -> BorderManifestResponse | Awaitable[BorderManifestResponse]: ...

    def post_route_interest(
        self,
        envelope: dict[str, Any],
    ) -> BorderEnvelopeResponse | Awaitable[BorderEnvelopeResponse]: ...

    def post_quotes(
        self,
        envelope: dict[str, Any],
    ) -> BorderEnvelopeResponse | Awaitable[BorderEnvelopeResponse]: ...

    def post_consultations(
        self,
        envelope: dict[str, Any],
    ) -> BorderEnvelopeResponse | Awaitable[BorderEnvelopeResponse]: ...

    def post_spine_episode(
        self,
        envelope: dict[str, Any],
    ) -> BorderEnvelopeResponse | Awaitable[BorderEnvelopeResponse]: ...

    def get_border_operation(
        self,
        operation_id: str,
    ) -> BorderOperationStatusResponse | Awaitable[BorderOperationStatusResponse]: ...

    def get_notifications(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> BorderNotificationsResponse | Awaitable[BorderNotificationsResponse]: ...


class UnimplementedBorderBackend:
    """Default border backend answering HTTP 501 problem+json for every route."""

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


def _problem_json(problem: ServiceProblemDetail) -> JSONResponse:
    return JSONResponse(
        status_code=problem.status,
        content=problem.model_dump(mode="json"),
        media_type=PROBLEM_MEDIA_TYPE,
    )


def _service_error_responses(*statuses: int) -> dict[int | str, dict[str, Any]]:
    return {
        status: {
            "content": {
                PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ServiceProblemDetail"}}
            }
        }
        for status in statuses
    }


async def _parse_and_validate_envelope(request: Request) -> dict[str, Any]:
    """Parse strict JSON and validate one ``wwap.envelope`` record.

    Unknown envelope types are refused with HTTP 400 problem+json carrying
    ``ReasonCode.UNTYPED_PROPOSAL`` (never HTTP 500).
    """
    raw_bytes = await request.body()
    try:
        parsed = loads_strict(raw_bytes)
    except CanonicalError as exc:
        raise ServiceProblemError(
            code="SCHEMA_INVALID",
            status=400,
            title="Schema Invalid",
            detail=f"strict JSON parse failed: {exc}",
            reason_codes=[ReasonCode.UNTYPED_PROPOSAL],
            instance=str(request.url.path),
        ) from exc

    if not isinstance(parsed, dict):
        raise ServiceProblemError(
            code="SCHEMA_INVALID",
            status=400,
            title="Schema Invalid",
            detail="WWAP border body must be one wwap.envelope JSON object",
            reason_codes=[ReasonCode.UNTYPED_PROPOSAL],
            instance=str(request.url.path),
        )

    env_type = parsed.get("type")
    if not isinstance(env_type, str) or env_type not in RECORD_TYPES:
        raise ServiceProblemError(
            code="UNTYPED_PROPOSAL",
            status=400,
            title="Unknown Envelope Type",
            detail=f"envelope type {env_type!r} is not in the frozen record registry",
            reason_codes=[ReasonCode.UNTYPED_PROPOSAL],
            instance=str(request.url.path),
        )

    try:
        return validate("wwap.envelope", parsed)
    except (SchemaError, CanonicalError, TypeError, ValueError) as exc:
        raise ServiceProblemError(
            code="SCHEMA_INVALID",
            status=400,
            title="Envelope Validation Failed",
            detail=str(exc),
            reason_codes=[ReasonCode.UNTYPED_PROPOSAL],
            instance=str(request.url.path),
        ) from exc


def install_service_error_handlers(app: FastAPI) -> None:
    """Attach problem+json exception handlers shared across protocol service apps."""

    @app.exception_handler(ServiceProblemError)
    async def _handle_service_problem(request: Request, exc: ServiceProblemError) -> JSONResponse:
        return _problem_json(exc.to_problem(instance=str(request.url.path)))

    @app.exception_handler(NotImplementedError)
    async def _handle_not_implemented(request: Request, exc: NotImplementedError) -> JSONResponse:
        err = ServiceProblemError.not_implemented(str(exc) or request.url.path, instance=str(request.url.path))
        return _problem_json(err.to_problem(instance=str(request.url.path)))

    @app.exception_handler(RequestValidationError)
    async def _handle_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        err = ServiceProblemError(
            code=ApiErrorCode.SCHEMA_INVALID.value,
            status=400,
            title="Schema Invalid",
            detail=f"request failed schema validation: {len(exc.errors())} error(s)",
            instance=str(request.url.path),
        )
        return _problem_json(err.to_problem(instance=str(request.url.path)))

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == 404:
            err = ServiceProblemError.not_found(str(exc.detail), instance=str(request.url.path))
        else:
            err = ServiceProblemError(
                code="SCHEMA_INVALID",
                status=exc.status_code,
                title="HTTP Error",
                detail=str(exc.detail),
                instance=str(request.url.path),
            )
        return _problem_json(err.to_problem(instance=str(request.url.path)))


def clean_service_openapi(schema: dict[str, Any], *, network: str, port: int) -> dict[str, Any]:
    """Normalize a FastAPI OpenAPI document to use ``ServiceProblemDetail`` exclusively."""
    schema["x-wwaa-network"] = network
    schema["x-wwaa-port"] = port
    components = schema.setdefault("components", {})
    schemas = components.setdefault("schemas", {})
    schemas.pop("HTTPValidationError", None)
    schemas.pop("ValidationError", None)
    if "ServiceProblemDetail" not in schemas:
        schemas["ServiceProblemDetail"] = ServiceProblemDetail.model_json_schema(
            ref_template="#/components/schemas/{model}"
        )
    for path_item in schema.get("paths", {}).values():
        for method, operation in path_item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            responses = operation.get("responses", {})
            for status_key in list(responses):
                content = responses[status_key].get("content", {})
                if PROBLEM_MEDIA_TYPE in content:
                    content.pop("application/json", None)
                elif status_key == "422":
                    responses.pop("422", None)
    return schema


def serialize_openapi(schema: dict[str, Any]) -> bytes:
    """Byte-stable ASCII JSON matching ``tools/gen_schemas.py``."""
    return (json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def create_border_router(backend: BorderBackend) -> APIRouter:
    """Create the WWAP border router (mesh, port 7000) bound to ``backend``."""
    router = APIRouter()
    read_errors = _service_error_responses(400, 404, 501, 503)
    envelope_errors = _service_error_responses(400, 403, 409, 413, 501, 503)
    envelope_request_extra = {
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "title": "WwapEnvelopeRecord",
                        "description": (
                            "Exactly one frozen wwap.envelope/1 wire record validated by "
                            "wwaa_core.types.validate."
                        ),
                    }
                }
            },
        }
    }

    @router.get(
        "/healthz",
        operation_id="get_healthz",
        response_model=BorderHealthResponse,
        responses=read_errors,
    )
    async def get_healthz() -> BorderHealthResponse:
        return await _invoke(backend.get_healthz)

    @router.get(
        "/wwap/manifest",
        operation_id="get_manifest",
        response_model=BorderManifestResponse,
        response_model_by_alias=True,
        responses=read_errors,
    )
    async def get_manifest() -> BorderManifestResponse:
        return await _invoke(backend.get_manifest)

    @router.post(
        "/wwap/v1/route/interest",
        operation_id="post_route_interest",
        response_model=BorderEnvelopeResponse,
        responses=envelope_errors,
        openapi_extra=envelope_request_extra,
    )
    async def post_route_interest(request: Request) -> BorderEnvelopeResponse:
        envelope = await _parse_and_validate_envelope(request)
        return await _invoke(backend.post_route_interest, envelope)

    @router.post(
        "/wwap/v1/quotes",
        operation_id="post_quotes",
        response_model=BorderEnvelopeResponse,
        responses=envelope_errors,
        openapi_extra=envelope_request_extra,
    )
    async def post_quotes(request: Request) -> BorderEnvelopeResponse:
        envelope = await _parse_and_validate_envelope(request)
        return await _invoke(backend.post_quotes, envelope)

    @router.post(
        "/wwap/v1/consultations",
        operation_id="post_consultations",
        response_model=BorderEnvelopeResponse,
        responses=envelope_errors,
        openapi_extra=envelope_request_extra,
    )
    async def post_consultations(request: Request) -> BorderEnvelopeResponse:
        envelope = await _parse_and_validate_envelope(request)
        return await _invoke(backend.post_consultations, envelope)

    @router.post(
        "/spine/v1/episodes",
        operation_id="post_spine_episode",
        response_model=BorderEnvelopeResponse,
        responses=envelope_errors,
        openapi_extra=envelope_request_extra,
    )
    async def post_spine_episode(request: Request) -> BorderEnvelopeResponse:
        envelope = await _parse_and_validate_envelope(request)
        return await _invoke(backend.post_spine_episode, envelope)

    @router.get(
        "/wwap/v1/operations/{operation_id}",
        operation_id="get_border_operation",
        response_model=BorderOperationStatusResponse,
        responses=read_errors,
    )
    async def get_border_operation(operation_id: IdentStr) -> BorderOperationStatusResponse:
        return await _invoke(backend.get_border_operation, operation_id)

    @router.get(
        "/wwap/v1/notifications",
        operation_id="get_notifications",
        response_model=BorderNotificationsResponse,
        responses=read_errors,
    )
    async def get_notifications(
        cursor: str | None = Query(default=None, max_length=128),
        wait_ms: int = Query(default=0, ge=0, le=30000),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> BorderNotificationsResponse:
        return await _invoke(backend.get_notifications, cursor=cursor, wait_ms=wait_ms, limit=limit)

    return router


def create_border_app(backend: BorderBackend | None = None) -> FastAPI:
    """Create the WWAP border FastAPI app with docs, redoc and openapi routes disabled."""
    resolved: BorderBackend = backend if backend is not None else UnimplementedBorderBackend()
    app = FastAPI(
        title="WWAA PoC WWAP Border API",
        version="1.0.0",
        description="Mesh-only WWAP envelope border of an owner's agent node (port 7000).",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(create_border_router(resolved))
    install_service_error_handlers(app)
    return app


def export_border_openapi() -> dict[str, Any]:
    """Export the deterministic OpenAPI 3.1 schema for the WWAP border surface."""
    app = create_border_app()
    return clean_service_openapi(app.openapi(), network=BORDER_NETWORK, port=BORDER_PORT)


class BorderClient:
    """Blocking typed HTTP client for a peer node's WWAP border (mesh, port 7000)."""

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

    def __enter__(self) -> BorderClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resp = self._http.request(method, path, params=params, json=json_body)
        if resp.status_code not in {200, 201, 202}:
            raise service_error_from_response(resp)
        return resp.json()

    def get_healthz(self) -> BorderHealthResponse:
        return BorderHealthResponse.model_validate(self._request("GET", "/healthz"))

    def get_manifest(self) -> BorderManifestResponse:
        return BorderManifestResponse.model_validate(self._request("GET", "/wwap/manifest"))

    def post_route_interest(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        validated = validate("wwap.envelope", envelope)
        return BorderEnvelopeResponse.model_validate(
            self._request("POST", "/wwap/v1/route/interest", json_body=validated)
        )

    def post_quotes(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        validated = validate("wwap.envelope", envelope)
        return BorderEnvelopeResponse.model_validate(
            self._request("POST", "/wwap/v1/quotes", json_body=validated)
        )

    def post_consultations(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        validated = validate("wwap.envelope", envelope)
        return BorderEnvelopeResponse.model_validate(
            self._request("POST", "/wwap/v1/consultations", json_body=validated)
        )

    def post_spine_episode(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        validated = validate("wwap.envelope", envelope)
        return BorderEnvelopeResponse.model_validate(
            self._request("POST", "/spine/v1/episodes", json_body=validated)
        )

    def get_border_operation(self, operation_id: str) -> BorderOperationStatusResponse:
        path = f"/wwap/v1/operations/{quote(operation_id, safe='')}"
        return BorderOperationStatusResponse.model_validate(self._request("GET", path))

    def get_notifications(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> BorderNotificationsResponse:
        params: dict[str, Any] = {"wait_ms": wait_ms, "limit": limit}
        if cursor is not None:
            params["cursor"] = cursor
        return BorderNotificationsResponse.model_validate(
            self._request("GET", "/wwap/v1/notifications", params=params)
        )


__all__ = [
    "BORDER_NETWORK",
    "BORDER_PORT",
    "BorderBackend",
    "BorderClient",
    "BorderEnvelopeResponse",
    "BorderHealthResponse",
    "BorderManifestResponse",
    "BorderNotification",
    "BorderNotificationsResponse",
    "BorderOperationStatusResponse",
    "ServiceClientError",
    "ServiceProblemDetail",
    "ServiceProblemError",
    "SyncASGITransport",
    "UnimplementedBorderBackend",
    "WireEnvelope",
    "WireHoldReceipt",
    "clean_service_openapi",
    "create_border_app",
    "create_border_router",
    "export_border_openapi",
    "install_service_error_handlers",
    "live_route_table",
    "serialize_openapi",
    "service_error_from_response",
]
