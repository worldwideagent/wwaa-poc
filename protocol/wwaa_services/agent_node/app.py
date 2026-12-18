"""FastAPI application assembly for the three isolated agent-node listeners.

Every HTTP route is mounted exclusively through the four frozen contract
factories (``api_contract``, ``border_contract``, ``mesh_contract``,
``hooks_contract``) so each listener's live route table matches its committed
OpenAPI snapshot with zero hidden or added routes (boundary rule 12).

Three distinct FastAPI applications bind three distinct configured addresses:
1. ``api_app``   — Local Agent API (``app-<p>`` network, port 7100)
2. ``mesh_app``  — WWAP border + owner approval + read-only inspection
   (``mesh`` network, port 7000)
3. ``hooks_app`` — Governed demo hooks (``hooks`` network, port 7900; zero
   routes when ``WWAA_DEMO_HOOKS != "1"``)
"""

from __future__ import annotations

import json
import re
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from wwaa_core.canonical import CanonicalError, loads_strict
from wwaa_core.errors import ApiErrorCode

from wwaa_services.agent_node.api_contract import (
    API_PREFIX,
    IDEMPOTENCY_KEY_PATTERN,
    PROBLEM_MEDIA_TYPE,
    ApiProblemError,
    create_agent_api_app,
)
from wwaa_services.agent_node.backends import (
    AgentApiBackend,
    BorderServiceBackend,
    InspectServiceBackend,
    NodeHooksServiceBackend,
    OwnerServiceBackend,
)
from wwaa_services.agent_node.border_contract import (
    create_border_app,
    create_border_router,
    install_service_error_handlers,
)
from wwaa_services.agent_node.hooks_contract import create_node_hooks_app
from wwaa_services.agent_node.mesh_contract import (
    create_inspect_app,
    create_inspect_router,
    create_owner_app,
    create_owner_router,
)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine

_IDEM_RE = re.compile(IDEMPOTENCY_KEY_PATTERN)
_MAX_UNTYPED_DRAFT_BYTES = 65_536


def _emit_request_log(
    *,
    listener: str,
    node_id: str,
    method: str,
    path: str,
    status: int,
    duration_ms: float,
) -> None:
    """Write one structured JSON access line to stdout with zero secret material."""
    record = {
        "event": "http_request",
        "listener": listener,
        "node_id": node_id,
        "method": method,
        "path": path,
        "status": status,
        "duration_ms": round(duration_ms, 2),
    }
    sys.stdout.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _install_json_logging(app: FastAPI, *, listener: str, node_id: str) -> None:
    """Attach lightweight JSON-line request logging (never logs headers or bodies)."""

    @app.middleware("http")
    async def _log_middleware(request: Request, call_next: Any) -> Any:
        start = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        _emit_request_log(
            listener=listener,
            node_id=node_id,
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            duration_ms=elapsed_ms,
        )
        return response


def _install_draft_deny_shim(app: FastAPI, engine: AgentNodeEngine) -> None:
    """Record schema-failing drafts as DENY/UNTYPED_PROPOSAL without adding routes.

    PoC shim for GAP-UNTYPED-RECORD (see ACT-WALK.md & RULINGS.md ruling 9):
    ``api_contract.create_agent_api_router`` binds ``DraftIntentRequest`` with
    ``extra='forbid'``, which raises ``RequestValidationError`` before
    ``NodeBackend.submit_draft`` runs. For authenticated ``POST /agent/v1/drafts``
    requests whose JSON body parses as a JSON object with a valid
    ``Idempotency-Key``, this handler delegates to ``engine.record_untyped_draft``
    and answers HTTP 200 with a recorded ``DENY`` decision instead of HTTP 400.
    Unparseable bodies, missing headers, and auth failures still return 400/401/403.
    """
    drafts_path = f"{API_PREFIX}/drafts"
    existing_handler = app.exception_handlers.get(RequestValidationError)

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_with_draft_recording(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        if request.method == "POST" and request.url.path == drafts_path:
            auth_header = request.headers.get("authorization") or ""
            parts = auth_header.split(" ", 1)
            idem_key = request.headers.get("idempotency-key")
            if (
                len(parts) == 2
                and parts[0].lower() == "bearer"
                and parts[1].strip()
                and idem_key is not None
                and _IDEM_RE.fullmatch(idem_key) is not None
            ):
                caller = engine.authenticate_app(parts[1].strip())
                if caller is not None and "draft" in caller.capabilities:
                    raw = await request.body()
                    if len(raw) > _MAX_UNTYPED_DRAFT_BYTES:
                        err_large = ApiProblemError.from_api_error(
                            ApiErrorCode.PROPOSAL_TOO_LARGE,
                            f"draft body exceeds {_MAX_UNTYPED_DRAFT_BYTES} byte cap",
                            instance=drafts_path,
                        )
                        prob = err_large.to_problem(instance=drafts_path)
                        return JSONResponse(
                            status_code=prob.status,
                            content=prob.model_dump(mode="json"),
                            media_type=PROBLEM_MEDIA_TYPE,
                        )
                    try:
                        parsed = loads_strict(raw, reject_noncanonical=False)
                    except CanonicalError:
                        parsed = None
                    if isinstance(parsed, dict):
                        try:
                            decision = engine.record_untyped_draft(
                                caller,
                                parsed,
                                idempotency_key=idem_key,
                            )
                        except ApiProblemError as problem_err:
                            prob = problem_err.to_problem(instance=drafts_path)
                            return JSONResponse(
                                status_code=prob.status,
                                content=prob.model_dump(mode="json"),
                                media_type=PROBLEM_MEDIA_TYPE,
                            )
                        return JSONResponse(
                            status_code=200,
                            content=decision.model_dump(mode="json"),
                        )
        if existing_handler is not None:
            return await existing_handler(request, exc)  # type: ignore[misc,no-any-return]
        err = ApiProblemError.from_api_error(
            ApiErrorCode.SCHEMA_INVALID,
            f"request failed schema validation: {len(exc.errors())} error(s)",
            instance=str(request.url.path),
        )
        prob = err.to_problem(instance=str(request.url.path))
        return JSONResponse(
            status_code=prob.status,
            content=prob.model_dump(mode="json"),
            media_type=PROBLEM_MEDIA_TYPE,
        )


def build_api_app(engine: AgentNodeEngine) -> FastAPI:
    """Create the Local Agent API FastAPI app bound to ``engine``."""
    app = create_agent_api_app(AgentApiBackend(engine))
    _install_draft_deny_shim(app, engine)
    _install_json_logging(app, listener="api", node_id=engine.node_id)
    return app


def build_border_only_app(engine: AgentNodeEngine) -> FastAPI:
    """Create a standalone WWAP border app (for individual OpenAPI snapshot checks)."""
    return create_border_app(BorderServiceBackend(engine))


def build_owner_only_app(engine: AgentNodeEngine) -> FastAPI:
    """Create a standalone ``/owner/v1`` app (for individual OpenAPI snapshot checks)."""
    return create_owner_app(OwnerServiceBackend(engine))


def build_inspect_only_app(engine: AgentNodeEngine) -> FastAPI:
    """Create a standalone GET-only ``/inspect/v1`` app (for snapshot checks)."""
    return create_inspect_app(InspectServiceBackend(engine))


def build_mesh_app(engine: AgentNodeEngine) -> FastAPI:
    """Create the combined mesh listener app (WWAP border + ``/owner/v1`` + ``/inspect/v1``).

    Mounts only the three frozen mesh contract routers with docs/redoc/openapi
    disabled and ``application/problem+json`` error handlers.
    """
    app = FastAPI(
        title="WWAA PoC Agent Node Mesh API",
        version="1.0.0",
        description="Combined mesh listener: WWAP border, owner approval, and read-only inspection.",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(create_border_router(BorderServiceBackend(engine)))
    app.include_router(create_owner_router(OwnerServiceBackend(engine)))
    app.include_router(create_inspect_router(InspectServiceBackend(engine)))
    install_service_error_handlers(app)
    _install_json_logging(app, listener="mesh", node_id=engine.node_id)
    return app


def build_hooks_app(engine: AgentNodeEngine, *, enabled: bool | None = None) -> FastAPI:
    """Create the env-gated demo hooks listener app (zero routes when disabled)."""
    flag = engine.config.demo_hooks_enabled if enabled is None else enabled
    app = create_node_hooks_app(
        NodeHooksServiceBackend(engine),
        enabled=flag,
    )
    _install_json_logging(app, listener="hooks", node_id=engine.node_id)
    return app


@dataclass(frozen=True, slots=True)
class AgentNodeApps:
    """The three isolated ASGI applications served by one agent node process."""

    api_app: FastAPI
    mesh_app: FastAPI
    hooks_app: FastAPI


def build_node_apps(engine: AgentNodeEngine, *, hooks_enabled: bool | None = None) -> AgentNodeApps:
    """Build all three listener apps for ``engine``."""
    return AgentNodeApps(
        api_app=build_api_app(engine),
        mesh_app=build_mesh_app(engine),
        hooks_app=build_hooks_app(engine, enabled=hooks_enabled),
    )


__all__ = [
    "AgentNodeApps",
    "build_api_app",
    "build_border_only_app",
    "build_hooks_app",
    "build_inspect_only_app",
    "build_mesh_app",
    "build_node_apps",
    "build_owner_only_app",
]
