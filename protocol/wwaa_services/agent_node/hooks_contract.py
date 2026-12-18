"""Governed demo-only hook contracts for nodes and the ledger sequencer (hooks network, port 7900).

Enforces boundary rule 14 (reference C3 section 8):
- Separate HTTP listener bound exclusively to the internal ``hooks`` network
  (port 7900), reachable only from ``scenario-runner``.
- Exists ONLY when ``WWAA_DEMO_HOOKS=1``; when off, ``create_node_hooks_app``
  and ``create_sequencer_hooks_app`` mount ZERO routes and every request gets
  HTTP 404 ``application/problem+json``.
- Authenticated with its own runner-held bearer token (separate from app
  tokens).
- Closed fault list on nodes (``drop_ack_once``, ``pause_status_follower``);
  forward-only positive integer ``hours`` on the sequencer clock hook
  (``POST /demo/v1/clock/advance``), recorded as a ``CLOCK_ADVANCE`` journal
  transaction.
- Every hook call is logged and inspectable via ``GET /demo/v1/log`` (and
  surfaced on ``/inspect/v1/hooks``).
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from inspect import isawaitable
from types import TracebackType
from typing import Any, Literal, Protocol

import httpx
from fastapi import Depends, FastAPI, Header
from fastapi.routing import APIRouter
from pydantic import Field, field_validator

from wwaa_services.agent_node.api_contract import (
    IDEMPOTENCY_KEY_PATTERN,
    PROBLEM_MEDIA_TYPE,
    IdentStr,
    IndexStr,
    live_route_table,
)
from wwaa_services.agent_node.border_contract import (
    ServiceProblemError,
    _StrictServiceModel,
    clean_service_openapi,
    install_service_error_handlers,
    service_error_from_response,
)

HOOKS_PORT = 7900
HOOKS_NETWORK = "hooks"
HOOKS_ENV_VAR = "WWAA_DEMO_HOOKS"

KNOWN_NODE_FAULTS: tuple[str, ...] = ("drop_ack_once", "pause_status_follower")
NodeFaultName = Literal["drop_ack_once", "pause_status_follower"]


def demo_hooks_enabled(env: dict[str, str] | None = None) -> bool:
    """Return True only when ``WWAA_DEMO_HOOKS`` is explicitly set to ``'1'``."""
    source = os.environ if env is None else env
    return source.get(HOOKS_ENV_VAR) == "1"


class NodeFaultRequest(_StrictServiceModel):
    """Request to toggle one demo fault on an agent node (ruling 17).

    Carries ``fault`` as a plain identifier; the closed list of known node fault
    names is ``drop_ack_once`` and ``pause_status_follower``. Any unknown fault
    identifier is refused with HTTP 404 ``application/problem+json``
    (``code="NOT_FOUND"``).
    """

    fault: IdentStr = Field(
        description=(
            "Demo fault identifier. Known names: 'drop_ack_once', "
            "'pause_status_follower'. An unknown fault name answers HTTP 404 "
            "application/problem+json with code='NOT_FOUND' (ruling 17)."
        ),
    )
    active: bool = True
    reason: str | None = Field(default=None, max_length=256)


class NodeFaultResponse(_StrictServiceModel):
    """Recorded acknowledgement after updating a node fault."""

    recorded_seq: IndexStr
    node_id: IdentStr
    fault: NodeFaultName
    active: bool
    recorded_epoch: IndexStr


class ClockAdvanceRequest(_StrictServiceModel):
    """Forward-only logical clock advance request for the ledger sequencer."""

    hours: int = Field(ge=1, le=8760)
    reason: str | None = Field(default=None, max_length=256)

    @field_validator("hours", mode="before")
    @classmethod
    def _reject_bool_and_float(cls, value: Any) -> Any:
        if isinstance(value, bool) or isinstance(value, float):
            raise ValueError("hours must be a positive integer")
        return value


class ClockAdvanceResponse(_StrictServiceModel):
    """Recorded acknowledgement after advancing the logical clock forward."""

    recorded_seq: IndexStr
    previous_epoch: IndexStr
    new_epoch: IndexStr
    hours_advanced: int = Field(ge=1)
    tx_id: IdentStr
    checkpoint_seq: IndexStr | None = None


class RecordedHookEntry(_StrictServiceModel):
    """One recorded demo-hook call."""

    seq: IndexStr
    hook_kind: Literal["drop_ack_once", "pause_status_follower", "clock_advance"]
    active: bool = True
    hours: int | None = Field(default=None, ge=1)
    reason: str | None = Field(default=None, max_length=256)
    recorded_epoch: IndexStr


class HooksLogResponse(_StrictServiceModel):
    """Ordered audit log of every demo-hook call on this listener."""

    service_id: IdentStr
    entries: list[RecordedHookEntry]


class NodeHooksBackend(Protocol):
    """Protocol implemented by an agent node's demo-hooks listener."""

    def authenticate(self, token: str) -> bool | Awaitable[bool]: ...

    def trigger_node_fault(
        self,
        body: NodeFaultRequest,
        *,
        idempotency_key: str,
    ) -> NodeFaultResponse | Awaitable[NodeFaultResponse]: ...

    def get_hooks_log(self) -> HooksLogResponse | Awaitable[HooksLogResponse]: ...


class SequencerHooksBackend(Protocol):
    """Protocol implemented by the ledger sequencer's demo clock-hook listener."""

    def authenticate(self, token: str) -> bool | Awaitable[bool]: ...

    def advance_clock(
        self,
        body: ClockAdvanceRequest,
        *,
        idempotency_key: str,
    ) -> ClockAdvanceResponse | Awaitable[ClockAdvanceResponse]: ...

    def get_hooks_log(self) -> HooksLogResponse | Awaitable[HooksLogResponse]: ...


class UnimplementedNodeHooksBackend:
    """Default node-hooks backend answering HTTP 501 problem+json once authenticated."""

    def __init__(self, tokens: set[str] | frozenset[str] | None = None) -> None:
        self._tokens = set(tokens or ())

    def authenticate(self, token: str) -> bool:
        return token in self._tokens

    def trigger_node_fault(
        self,
        body: NodeFaultRequest,
        *,
        idempotency_key: str,
    ) -> NodeFaultResponse:
        raise NotImplementedError("trigger_node_fault")

    def get_hooks_log(self) -> HooksLogResponse:
        raise NotImplementedError("get_hooks_log")


class UnimplementedSequencerHooksBackend:
    """Default sequencer-hooks backend answering HTTP 501 problem+json once authenticated."""

    def __init__(self, tokens: set[str] | frozenset[str] | None = None) -> None:
        self._tokens = set(tokens or ())

    def authenticate(self, token: str) -> bool:
        return token in self._tokens

    def advance_clock(
        self,
        body: ClockAdvanceRequest,
        *,
        idempotency_key: str,
    ) -> ClockAdvanceResponse:
        raise NotImplementedError("advance_clock")

    def get_hooks_log(self) -> HooksLogResponse:
        raise NotImplementedError("get_hooks_log")


async def _invoke(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    result = fn(*args, **kwargs)
    if isawaitable(result):
        return await result
    return result


def _hooks_error_responses(*statuses: int) -> dict[int | str, dict[str, Any]]:
    return {
        status: {
            "content": {
                PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ServiceProblemDetail"}}
            }
        }
        for status in statuses
    }


def _make_hooks_auth(backend: Any) -> Callable[..., Awaitable[None]]:
    async def _require_token(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> None:
        if not authorization:
            raise ServiceProblemError(
                code="TOKEN_INVALID",
                status=401,
                title="Token Invalid",
                detail="missing Authorization bearer token for demo hooks listener",
            )
        parts = authorization.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise ServiceProblemError(
                code="TOKEN_INVALID",
                status=401,
                title="Token Invalid",
                detail="Authorization header must use Bearer scheme",
            )
        ok = await _invoke(backend.authenticate, parts[1].strip())
        if not ok:
            raise ServiceProblemError(
                code="TOKEN_INVALID",
                status=401,
                title="Token Invalid",
                detail="demo hooks bearer token is not recognised",
            )

    return _require_token


def _require_idempotency_key(
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        pattern=IDEMPOTENCY_KEY_PATTERN,
        description="Idempotency key required on every demo hook mutation.",
    ),
) -> str:
    return idempotency_key


def create_node_hooks_router(backend: NodeHooksBackend) -> APIRouter:
    """Create the ``/demo/v1`` router for node fault hooks (port 7900, ``hooks`` network)."""
    router = APIRouter(prefix="/demo/v1")
    auth = _make_hooks_auth(backend)
    errors = _hooks_error_responses(400, 401, 404, 409, 501, 503)
    errors[404]["description"] = (
        "Unknown demo hook fault name; answered with problem+json code='NOT_FOUND' (ruling 17)."
    )

    @router.post(
        "/faults",
        operation_id="trigger_node_fault",
        response_model=NodeFaultResponse,
        responses=errors,
        dependencies=[Depends(auth)],
    )
    async def trigger_node_fault(
        body: NodeFaultRequest,
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> NodeFaultResponse:
        if body.fault not in KNOWN_NODE_FAULTS:
            raise ServiceProblemError.not_found(
                f"unknown demo hook fault {body.fault!r}; known faults: {', '.join(KNOWN_NODE_FAULTS)}"
            )
        return await _invoke(backend.trigger_node_fault, body, idempotency_key=idempotency_key)

    @router.get(
        "/log",
        operation_id="get_node_hooks_log",
        response_model=HooksLogResponse,
        responses=errors,
        dependencies=[Depends(auth)],
    )
    async def get_node_hooks_log() -> HooksLogResponse:
        return await _invoke(backend.get_hooks_log)

    return router


def create_sequencer_hooks_router(backend: SequencerHooksBackend) -> APIRouter:
    """Create the ``/demo/v1`` router for the sequencer's clock hook (port 7900, ``hooks`` network)."""
    router = APIRouter(prefix="/demo/v1")
    auth = _make_hooks_auth(backend)
    errors = _hooks_error_responses(400, 401, 409, 501, 503)

    @router.post(
        "/clock/advance",
        operation_id="advance_clock",
        response_model=ClockAdvanceResponse,
        responses=errors,
        dependencies=[Depends(auth)],
    )
    async def advance_clock(
        body: ClockAdvanceRequest,
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> ClockAdvanceResponse:
        return await _invoke(backend.advance_clock, body, idempotency_key=idempotency_key)

    @router.get(
        "/log",
        operation_id="get_sequencer_hooks_log",
        response_model=HooksLogResponse,
        responses=errors,
        dependencies=[Depends(auth)],
    )
    async def get_sequencer_hooks_log() -> HooksLogResponse:
        return await _invoke(backend.get_hooks_log)

    return router


def create_node_hooks_app(
    backend: NodeHooksBackend | None = None,
    *,
    enabled: bool | None = None,
) -> FastAPI:
    """Create the node demo-hooks FastAPI app; mounts ZERO routes unless ``WWAA_DEMO_HOOKS=1``."""
    is_enabled = demo_hooks_enabled() if enabled is None else enabled
    app = FastAPI(
        title="WWAA PoC Node Demo Hooks API",
        version="1.0.0",
        description="Env-gated (WWAA_DEMO_HOOKS=1) node fault hooks on the hooks network (port 7900).",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    if is_enabled:
        resolved: NodeHooksBackend = (
            backend if backend is not None else UnimplementedNodeHooksBackend()
        )
        app.include_router(create_node_hooks_router(resolved))
    install_service_error_handlers(app)
    return app


def create_sequencer_hooks_app(
    backend: SequencerHooksBackend | None = None,
    *,
    enabled: bool | None = None,
) -> FastAPI:
    """Create the sequencer clock-hook FastAPI app; mounts ZERO routes unless ``WWAA_DEMO_HOOKS=1``."""
    is_enabled = demo_hooks_enabled() if enabled is None else enabled
    app = FastAPI(
        title="WWAA PoC Sequencer Demo Hooks API",
        version="1.0.0",
        description="Env-gated (WWAA_DEMO_HOOKS=1) logical clock advance hook on the hooks network (port 7900).",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    if is_enabled:
        resolved: SequencerHooksBackend = (
            backend if backend is not None else UnimplementedSequencerHooksBackend()
        )
        app.include_router(create_sequencer_hooks_router(resolved))
    install_service_error_handlers(app)
    return app


def _attach_hooks_security(schema: dict[str, Any]) -> dict[str, Any]:
    components = schema.setdefault("components", {})
    components["securitySchemes"] = {
        "HooksBearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "description": "Runner-held bearer token scoped exclusively to the hooks listener.",
        }
    }
    schema["security"] = [{"HooksBearerAuth": []}]
    schema["x-wwaa-env-gate"] = f"{HOOKS_ENV_VAR}=1"
    for path_item in schema.get("paths", {}).values():
        for method, operation in path_item.items():
            if method.lower() not in {"get", "post"}:
                continue
            params = operation.get("parameters")
            if params:
                filtered = [
                    p for p in params if not (p.get("in") == "header" and p.get("name") == "Authorization")
                ]
                if filtered:
                    operation["parameters"] = filtered
                else:
                    operation.pop("parameters", None)
    return schema


def export_node_hooks_openapi() -> dict[str, Any]:
    """Export the deterministic OpenAPI 3.1 schema for the enabled node hooks surface."""
    raw = create_node_hooks_app(enabled=True).openapi()
    return _attach_hooks_security(clean_service_openapi(raw, network=HOOKS_NETWORK, port=HOOKS_PORT))


def export_sequencer_hooks_openapi() -> dict[str, Any]:
    """Export the deterministic OpenAPI 3.1 schema for the enabled sequencer clock-hook surface."""
    raw = create_sequencer_hooks_app(enabled=True).openapi()
    return _attach_hooks_security(clean_service_openapi(raw, network=HOOKS_NETWORK, port=HOOKS_PORT))


class _BaseHooksClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 15.0,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        if not base_url or not base_url.strip():
            raise ValueError("base_url must be a non-empty URL")
        if not token or not token.strip():
            raise ValueError("token must be a non-empty bearer token")
        self._base_url = base_url.rstrip("/")
        self._owns_client = http_client is None
        headers = {
            "Authorization": f"Bearer {token.strip()}",
            "Accept": f"application/json, {PROBLEM_MEDIA_TYPE}",
        }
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

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base_url={self._base_url!r}, token='<redacted>')"

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> Any:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def get_hooks_log(self) -> HooksLogResponse:
        resp = self._http.get("/demo/v1/log")
        if resp.status_code != 200:
            raise service_error_from_response(resp)
        return HooksLogResponse.model_validate(resp.json())


class NodeHooksClient(_BaseHooksClient):
    """Blocking typed HTTP client for a node's demo fault hooks (port 7900, ``hooks``)."""

    def trigger_node_fault(
        self,
        body: NodeFaultRequest,
        *,
        idempotency_key: str,
    ) -> NodeFaultResponse:
        resp = self._http.post(
            "/demo/v1/faults",
            headers={"Idempotency-Key": idempotency_key},
            json=body.model_dump(mode="json"),
        )
        if resp.status_code != 200:
            raise service_error_from_response(resp)
        return NodeFaultResponse.model_validate(resp.json())


class SequencerHooksClient(_BaseHooksClient):
    """Blocking typed HTTP client for the sequencer's logical clock hook (port 7900, ``hooks``)."""

    def advance_clock(
        self,
        body: ClockAdvanceRequest,
        *,
        idempotency_key: str,
    ) -> ClockAdvanceResponse:
        resp = self._http.post(
            "/demo/v1/clock/advance",
            headers={"Idempotency-Key": idempotency_key},
            json=body.model_dump(mode="json"),
        )
        if resp.status_code != 200:
            raise service_error_from_response(resp)
        return ClockAdvanceResponse.model_validate(resp.json())


__all__ = [
    "HOOKS_ENV_VAR",
    "HOOKS_NETWORK",
    "HOOKS_PORT",
    "KNOWN_NODE_FAULTS",
    "ClockAdvanceRequest",
    "ClockAdvanceResponse",
    "HooksLogResponse",
    "NodeFaultName",
    "NodeFaultRequest",
    "NodeFaultResponse",
    "NodeHooksBackend",
    "NodeHooksClient",
    "RecordedHookEntry",
    "SequencerHooksBackend",
    "SequencerHooksClient",
    "UnimplementedNodeHooksBackend",
    "UnimplementedSequencerHooksBackend",
    "create_node_hooks_app",
    "create_node_hooks_router",
    "create_sequencer_hooks_app",
    "create_sequencer_hooks_router",
    "demo_hooks_enabled",
    "export_node_hooks_openapi",
    "export_sequencer_hooks_openapi",
    "live_route_table",
]
