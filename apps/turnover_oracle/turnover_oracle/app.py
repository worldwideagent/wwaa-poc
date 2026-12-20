"""FastAPI application factory for Maya's turnover_oracle publisher page.

Serves a single phone-sized (360-430 px) server-rendered web page using Jinja2
(autoescape enabled for every template), one vendored htmx file with Subresource
Integrity, and hand-written mobile-first CSS. FastAPI's CDN-backed docs pages
are switched off (`docs_url=None, redoc_url=None, openapi_url=None`).

Ruling 6 compliance:
- Every response sets `Referrer-Policy: same-origin` (never `no-referrer`).
- State-changing requests validate both the `Origin` header (rejecting
  `Origin: null` and any non-matching origin with HTTP 403) and the session-bound
  CSRF token using constant-time `secrets.compare_digest`.
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, Form, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape

from turnover_oracle.config import AppSettings
from turnover_oracle.fixtures import FixtureStateName, InMemoryPublisherPort
from turnover_oracle.formatting import (
    format_bp_percent,
    format_scaled_reading,
    sanitize_untrusted_text,
)
from turnover_oracle.handler import ConsultationHandlerLoop, publish_module_to_node
from turnover_oracle.models import NodeAuthError, NodePortError, NodeUnreachableError
from turnover_oracle.port import PublisherDataPort
from turnover_oracle.sdk_port import SdkPublisherDataPort

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = PACKAGE_DIR / "templates"
STATIC_DIR = PACKAGE_DIR / "static"

HTMX_INTEGRITY = "sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg"
CSRF_COOKIE_NAME = "wwaa_oracle_csrf"

CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "manifest-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)

_FLASH_MESSAGES: dict[str, str] = {
    "published": "Unsigned module offer and SPINE-BOM draft submitted to Maya's node.",
    "polled": "Event feed checked for pending consultation requests.",
    "reconciled": "Operation reconciled under its original operation id without re-dispatching.",
}


def _build_jinja_env() -> Environment:
    """Create a strict autoescaping Jinja2 environment with string-only formatters."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(
            enabled_extensions=("html", "htm", "xml"),
            default_for_string=True,
            default=True,
        ),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["bp_percent"] = format_bp_percent
    env.filters["reading_x100"] = format_scaled_reading
    env.filters["untrusted"] = sanitize_untrusted_text
    return env


def _resolve_port(port: PublisherDataPort | None, settings: AppSettings) -> PublisherDataPort:
    if port is not None:
        return port
    if settings.is_node_mode:
        base_url = settings.normalized_node_base_url
        token = settings.resolve_app_token()
        if not base_url or not token:
            raise ValueError(
                "Node mode requires WWAA_NODE_URL and WWAA_APP_TOKEN (or WWAA_APP_TOKEN_FILE)"
            )
        return SdkPublisherDataPort(
            node_url=base_url,
            app_token=token,
            poll_wait_ms=settings.poll_wait_ms,
        )
    fixture_state: FixtureStateName = settings.fixture_state  # type: ignore[assignment]
    return InMemoryPublisherPort.for_fixture_state(fixture_state)


def _check_origin(request: Request, settings: AppSettings) -> None:
    """Reject `Origin: null` and any origin other than the page's public origin (Ruling 6)."""
    origin = request.headers.get("origin")
    if origin is None:
        return
    cleaned = origin.strip()
    if not cleaned or cleaned.lower() == "null":
        raise HTTPException(status_code=403, detail="Null origin rejected")
    normalized = cleaned.rstrip("/")
    parsed_req = urlparse(str(request.url))
    same_origin = f"{parsed_req.scheme}://{parsed_req.netloc}"
    if normalized in settings.allowed_origins or normalized == same_origin:
        return
    raise HTTPException(status_code=403, detail="Cross-origin request rejected")


def _check_csrf(request: Request, form_csrf: str | None) -> str:
    """Validate session-bound CSRF token using constant-time comparison (no hmac)."""
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    submitted = form_csrf or request.headers.get("x-csrf-token")
    if not cookie_token or not submitted:
        raise HTTPException(status_code=403, detail="Missing CSRF token")
    if not secrets.compare_digest(cookie_token, submitted):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")
    return cookie_token


def _ensure_csrf_token(request: Request) -> tuple[str, bool]:
    existing = request.cookies.get(CSRF_COOKIE_NAME)
    if existing:
        return existing, False
    return secrets.token_urlsafe(24), True


def create_app(
    port: PublisherDataPort | None = None,
    *,
    settings: AppSettings | None = None,
    start_handler_loop: bool | None = None,
) -> FastAPI:
    """Build the turnover_oracle FastAPI application backed by `port`."""
    resolved_settings = settings or AppSettings()
    resolved_port = _resolve_port(port, resolved_settings)
    is_node_port = isinstance(resolved_port, SdkPublisherDataPort)
    should_start_loop = is_node_port if start_handler_loop is None else start_handler_loop
    handler_loop = ConsultationHandlerLoop(resolved_port)
    jinja_env = _build_jinja_env()

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        stop_event = asyncio.Event()
        task: asyncio.Task[None] | None = None
        if should_start_loop:
            poll_wait_s = max(0, resolved_settings.poll_wait_ms // 1000)
            task = asyncio.create_task(
                handler_loop.run_forever(
                    stop_event=stop_event,
                    poll_interval_seconds=resolved_settings.poll_interval_seconds,
                    poll_wait_seconds=poll_wait_s,
                )
            )
            _app.state.poller_task = task
        try:
            yield
        finally:
            stop_event.set()
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            resolved_port.close()

    app = FastAPI(
        title="WWAA-PoC Turnover Oracle Publisher",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.port = resolved_port
    app.state.settings = resolved_settings
    app.state.handler_loop = handler_loop
    app.state.jinja_env = jinja_env
    app.state.poller_task = None

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP_HEADER
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Frame-Options"] = "DENY"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def _render(template_name: str, context: dict[str, Any], status_code: int = 200) -> HTMLResponse:
        html = jinja_env.get_template(template_name).render(**context)
        return HTMLResponse(content=html, status_code=status_code)

    def _render_node_error(
        exc: NodePortError,
        *,
        csrf_token: str,
        partial: bool = False,
    ) -> HTMLResponse:
        if isinstance(exc, NodeUnreachableError):
            http_status = 503
            error_heading = "Owner node unreachable"
        elif isinstance(exc, NodeAuthError):
            http_status = 502
            error_heading = (
                f"Owner node rejected authentication (HTTP {exc.status_code})"
                if exc.status_code
                else "Owner node rejected authentication"
            )
        else:
            http_status = 502
            error_heading = f"Owner node error ({exc.code})"

        context = {
            "csrf_token": csrf_token,
            "htmx_integrity": HTMX_INTEGRITY,
            "error_heading": error_heading,
            "error_message": exc.message,
            "error_code": exc.code,
            "error_detail": exc.detail,
            "error_status_code": exc.status_code,
            "node_label": exc.node_label,
        }
        tpl = "partials/node_error_panel.html" if partial else "node_error.html"
        return _render(tpl, context, status_code=http_status)

    def _template_context(
        *,
        csrf_token: str,
        flash_message: str | None = None,
        handled_count: int | None = None,
    ) -> dict[str, Any]:
        snapshot = resolved_port.get_module_snapshot()
        return {
            "snapshot": snapshot,
            "csrf_token": csrf_token,
            "htmx_integrity": HTMX_INTEGRITY,
            "operation_key": f"pub-{secrets.token_hex(8)}",
            "reconcile_key": f"rec-{secrets.token_hex(8)}",
            "flash_message": flash_message,
            "handled_count": handled_count,
        }

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        """Liveness check used by compose and smoke checks (Reference C1 §3)."""
        return {"status": "ok", "service": "turnover-oracle-app"}

    @app.get("/", response_class=HTMLResponse)
    def publisher_page(request: Request, flash: str | None = Query(default=None)) -> HTMLResponse:
        """Render Maya's single phone-sized module publisher page."""
        csrf_token, is_new = _ensure_csrf_token(request)
        flash_message = _FLASH_MESSAGES.get(flash or "")
        try:
            ctx = _template_context(csrf_token=csrf_token, flash_message=flash_message)
            response = _render("publisher.html", ctx)
        except NodePortError as exc:
            response = _render_node_error(exc, csrf_token=csrf_token, partial=False)
        if is_new:
            response.set_cookie(
                key=CSRF_COOKIE_NAME,
                value=csrf_token,
                httponly=True,
                samesite="strict",
                path="/",
            )
        return response

    @app.get("/partials/live", response_class=HTMLResponse)
    def live_partial(request: Request, cursor: str | None = Query(default=None)) -> Response:
        """htmx polling endpoint returning updated module, BOM, uses and earnings sections."""
        csrf_token, is_new = _ensure_csrf_token(request)
        try:
            snapshot = resolved_port.get_module_snapshot()
            if cursor is not None and cursor == snapshot.feed_cursor:
                return Response(status_code=204)
            response = _render(
                "partials/live_content.html",
                {
                    "snapshot": snapshot,
                    "csrf_token": csrf_token,
                    "htmx_integrity": HTMX_INTEGRITY,
                    "operation_key": f"pub-{secrets.token_hex(8)}",
                    "reconcile_key": f"rec-{secrets.token_hex(8)}",
                    "flash_message": None,
                    "handled_count": None,
                },
            )
        except NodePortError as exc:
            response = _render_node_error(exc, csrf_token=csrf_token, partial=True)
        if is_new:
            response.set_cookie(
                key=CSRF_COOKIE_NAME,
                value=csrf_token,
                httponly=True,
                samesite="strict",
                path="/",
            )
        return response

    @app.post("/actions/mandate", response_model=None)
    def action_mandate(
        request: Request,
        csrf_field: str | None = Form(default=None, alias="_csrf"),
        operation_key: str = Form(..., min_length=1, max_length=128),
    ) -> Response:
        """Request only the publisher's capabilities and link to the owner console."""
        _check_origin(request, resolved_settings)
        csrf_token = _check_csrf(request, csrf_field)
        if not isinstance(resolved_port, SdkPublisherDataPort):
            raise HTTPException(status_code=409, detail="A connected owner node is required")
        try:
            resolved_port.request_mandate(operation_key)
            return _render("publisher.html", _template_context(csrf_token=csrf_token))
        except NodePortError as exc:
            return _render_node_error(exc, csrf_token=csrf_token, partial=False)

    @app.post("/actions/publish", response_model=None)
    def action_publish(
        request: Request,
        csrf_field: str | None = Form(default=None, alias="_csrf"),
        operation_key: str = Form(default=""),
    ) -> Response:
        """Submit Maya's unsigned module record and SPINE-BOM draft to the node."""
        _check_origin(request, resolved_settings)
        csrf_token = _check_csrf(request, csrf_field)
        op_key = operation_key.strip() or f"pub-{secrets.token_hex(8)}"
        is_htmx = request.headers.get("hx-request") == "true"
        try:
            outcome = publish_module_to_node(resolved_port, operation_key=op_key)
            flash_message = (
                f"Submitted unsigned module and BOM drafts "
                f"(decision: {outcome.draft_result.decision}, stage: {outcome.draft_result.stage}, "
                f"op: {outcome.draft_result.operation_id})."
            )
            if is_htmx:
                return _render(
                    "partials/live_content.html",
                    _template_context(csrf_token=csrf_token, flash_message=flash_message),
                )
            return RedirectResponse(url="/?flash=published", status_code=303)
        except NodePortError as exc:
            return _render_node_error(exc, csrf_token=csrf_token, partial=is_htmx)

    @app.post("/actions/poll-once", response_model=None)
    def action_poll_once(
        request: Request,
        csrf_field: str | None = Form(default=None, alias="_csrf"),
    ) -> Response:
        """Run one consultation event-feed poll tick and submit any unsigned predicate results."""
        _check_origin(request, resolved_settings)
        csrf_token = _check_csrf(request, csrf_field)
        is_htmx = request.headers.get("hx-request") == "true"
        try:
            handled = handler_loop.process_once()
            flash_message = (
                f"Processed {len(handled)} consultation request(s) and submitted unsigned result draft(s)."
                if handled
                else "No new consultation requests on Maya's node event feed."
            )
            if is_htmx:
                return _render(
                    "partials/live_content.html",
                    _template_context(
                        csrf_token=csrf_token,
                        flash_message=flash_message,
                        handled_count=len(handled),
                    ),
                )
            return RedirectResponse(url="/?flash=polled", status_code=303)
        except NodePortError as exc:
            return _render_node_error(exc, csrf_token=csrf_token, partial=is_htmx)

    @app.post("/actions/reconcile", response_model=None)
    def action_reconcile(
        request: Request,
        csrf_field: str | None = Form(default=None, alias="_csrf"),
        operation_id: str = Form(...),
        operation_key: str = Form(default=""),
    ) -> Response:
        """Reconcile an UNKNOWN operation under its original operation id without re-dispatching."""
        _check_origin(request, resolved_settings)
        csrf_token = _check_csrf(request, csrf_field)
        op_id = operation_id.strip()
        if not op_id:
            raise HTTPException(status_code=400, detail="Missing operation_id")
        idem_key = operation_key.strip() or f"rec-{secrets.token_hex(8)}"
        is_htmx = request.headers.get("hx-request") == "true"
        try:
            reconciled = resolved_port.reconcile_operation(
                op_id,
                idempotency_key=idem_key,
                note="reconcile unknown operation",
            )
            flash_message = (
                f"Reconciled operation {reconciled.operation_id}: "
                f"stage {reconciled.stage}, decision {reconciled.decision}."
            )
            if is_htmx:
                return _render(
                    "partials/live_content.html",
                    _template_context(csrf_token=csrf_token, flash_message=flash_message),
                )
            return RedirectResponse(url="/?flash=reconciled", status_code=303)
        except NodePortError as exc:
            return _render_node_error(exc, csrf_token=csrf_token, partial=is_htmx)

    return app
