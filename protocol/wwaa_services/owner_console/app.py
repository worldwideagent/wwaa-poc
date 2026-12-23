"""FastAPI application factory for the WWAA PoC owner console.

Design lineage and boundary guarantees:
- Spec CLI-008..CLI-012 (pp.367-368), PLAN.md boundary rule 11, and Appendix G
  §G.4: this is the sole trusted approval surface, served on its own origin
  (port 8088), phone-sized (360-430 px), with zero JavaScript (``script-src
  'none'``), Jinja2 autoescaping enabled for EVERY template type, no FastAPI
  documentation routes, RFC 9457 ``application/problem+json`` errors, and
  strict Origin + session CSRF + single-use per-approval code verification.
- Never renders application-supplied free text or query parameters on approval
  cards; every card field comes strictly from verified canonical node bytes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response
from wwaa_core.dst import DigestError, parse_digest_text
from wwaa_core.errors import ReasonCode

from wwaa_services.agent_node.api_contract import PROBLEM_MEDIA_TYPE
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.owner_console.security import (
    CSRF_FIELD_NAME,
    CSRF_HEADER_NAME,
    ConsoleProblemError,
    SessionSecurityStore,
    install_console_security,
    problem_response,
)
from wwaa_services.owner_console.service import OwnerConsoleService

_PACKAGE_DIR = Path(__file__).resolve().parent


def build_templates() -> Jinja2Templates:
    """Create the Jinja2 environment with autoescaping enabled for every template type."""
    env = Environment(
        loader=FileSystemLoader(_PACKAGE_DIR / "templates"),
        autoescape=select_autoescape(default_for_string=True, default=True),
        auto_reload=False,
    )
    return Jinja2Templates(env=env)


def create_app(
    service: OwnerConsoleService,
    *,
    security_store: SessionSecurityStore | None = None,
) -> FastAPI:
    """Create the documentation-free owner-console FastAPI application."""
    app = FastAPI(
        title="WWAA Owner Console",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    store = security_store or SessionSecurityStore()
    templates = build_templates()

    app.state.service = service
    app.state.templates = templates
    app.mount("/static", StaticFiles(directory=_PACKAGE_DIR / "static"), name="static")

    install_console_security(
        app,
        public_origin=service.config.public_origin,
        bind_address=service.config.bind_address,
        store=store,
    )

    @app.exception_handler(ConsoleProblemError)
    async def handle_console_problem(request: Request, exc: ConsoleProblemError) -> JSONResponse:
        return problem_response(
            status=exc.status,
            code=exc.code,
            title=exc.title,
            detail=exc.detail,
            instance=request.url.path,
            reason_codes=exc.reason_codes,
            retryable=exc.retryable,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = "NOT_FOUND" if exc.status_code == 404 else "SCHEMA_INVALID"
        if exc.status_code == 403:
            code = "DENIED"
        elif exc.status_code == 405:
            code = "SCHEMA_INVALID"
        return problem_response(
            status=exc.status_code,
            code=code,
            title="Request Error",
            detail=str(exc.detail),
            instance=request.url.path,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return problem_response(
            status=400,
            code="SCHEMA_INVALID",
            title="Validation Failed",
            detail="Request parameters failed strict schema validation.",
            instance=request.url.path,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, _exc: Exception) -> JSONResponse:
        return problem_response(
            status=500,
            code="VERIFICATION_UNAVAILABLE",
            title="Internal Console Error",
            detail="An unexpected internal error occurred; failing closed.",
            instance=request.url.path,
            reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
        )

    def _render(
        request: Request,
        template_name: str,
        context: dict[str, Any],
        *,
        status_code: int = 200,
    ) -> Response:
        full_ctx = {
            "request": request,
            "csrf_token": request.state.csrf_token,
            "public_origin": service.config.public_origin,
            **context,
        }
        return templates.TemplateResponse(
            request=request,
            name=template_name,
            context=full_ctx,
            status_code=status_code,
        )

    def _require_csrf(request: Request, form_csrf: str | None) -> None:
        supplied = form_csrf or request.headers.get(CSRF_HEADER_NAME)
        if not store.verify_csrf(
            request.state.session_id,
            request.state.csrf_session_valid,
            supplied,
        ):
            raise ConsoleProblemError(
                status=403,
                code="DENIED",
                title="Anti-Forgery Token Invalid",
                detail="Missing or invalid session-bound anti-forgery token.",
                reason_codes=(ReasonCode.GRANT_RESTRICTED,),
            )

    def _validate_owner_filter(owner: str | None) -> str | None:
        if owner is None or not owner.strip():
            return None
        candidate = owner.strip()
        if candidate not in service.directory.all_owner_ids():
            raise ConsoleProblemError(
                status=400,
                code="SCHEMA_INVALID",
                title="Unknown Owner Filter",
                detail="Owner filter must match a registered account in the genesis directory.",
            )
        return candidate

    def _render_inbox(request: Request, owner: str | None) -> Response:
        known_owners = service.directory.all_owner_ids()
        selected_owner = _validate_owner_filter(owner)

        state = service.inbox_state(owner_filter=selected_owner)
        current_epoch = service.current_logical_epoch()
        return _render(
            request,
            "inbox.html",
            {
                "owners": known_owners,
                "selected_owner": selected_owner,
                "pending_items": state.items,
                "recent_outcomes": state.recent,
                "current_epoch": str(current_epoch) if current_epoch is not None else None,
                "unreached_nodes": state.unreached_nodes,
                "inbox_unavailable": state.unavailable,
                "status_notice": state.status_notice,
                "open_amounts": state.open_amounts,
            },
            status_code=503 if state.unavailable else 200,
        )

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> JSONResponse:
        return JSONResponse(status_code=200, content=service.health_summary())

    @app.get("/", include_in_schema=False)
    def root(request: Request, owner: str | None = None) -> Response:
        return _render_inbox(request, owner)

    @app.get("/inbox", include_in_schema=False)
    def inbox(request: Request, owner: str | None = None) -> Response:
        return _render_inbox(request, owner)

    @app.post("/inbox/open", include_in_schema=False)
    async def open_by_digest(request: Request) -> Response:
        form = await request.form()
        raw_csrf = form.get(CSRF_FIELD_NAME)
        _require_csrf(request, raw_csrf if isinstance(raw_csrf, str) else None)
        raw_digest = form.get("approval_request_digest")
        candidate = raw_digest.strip() if isinstance(raw_digest, str) else ""
        try:
            parse_digest_text(candidate)
        except DigestError as exc:
            raise ConsoleProblemError(
                status=400,
                code="SCHEMA_INVALID",
                title="Invalid Approval Digest",
                detail="Approval request digest must have s512:<128 lower-case hex> format.",
            ) from exc
        return RedirectResponse(url=f"/approve/{candidate}", status_code=303)

    @app.post("/inbox/key-change", include_in_schema=False)
    async def start_key_change(request: Request) -> Response:
        form = await request.form()
        raw_csrf = form.get(CSRF_FIELD_NAME)
        _require_csrf(request, raw_csrf if isinstance(raw_csrf, str) else None)
        raw_owner = form.get("owner")
        owner = _validate_owner_filter(raw_owner if isinstance(raw_owner, str) else None)
        if owner is None:
            raise ConsoleProblemError(
                status=400,
                code="SCHEMA_INVALID",
                title="Owner Missing",
                detail="Choose the owner account whose working key is to be replaced.",
            )
        digest = await run_in_threadpool(service.request_key_change, owner)
        return RedirectResponse(url=f"/approve/{digest}?owner={owner}", status_code=303)

    def _prefers_json(request: Request) -> bool:
        accept = (request.headers.get("accept") or "").lower()
        return ("application/json" in accept or PROBLEM_MEDIA_TYPE in accept) and "text/html" not in accept

    @app.get("/approve/{approval_request_digest}", include_in_schema=False)
    def get_approve_page(
        request: Request,
        approval_request_digest: str,
        owner: str | None = None,
    ) -> Response:
        try:
            parse_digest_text(approval_request_digest)
        except DigestError as exc:
            raise ConsoleProblemError(
                status=400,
                code="SCHEMA_INVALID",
                title="Invalid Approval Digest",
                detail="Approval request digest must have s512:<128 lower-case hex> format.",
            ) from exc

        selected_owner = _validate_owner_filter(owner)
        try:
            card = service.fetch_verified_card(
                approval_request_digest,
                expected_owner=selected_owner,
            )
        except ConsoleProblemError as exc:
            if exc.status == 404 and exc.code == "NOT_FOUND":
                if _prefers_json(request):
                    return problem_response(
                        status=404,
                        code="NOT_FOUND",
                        title="Approval Request Not Found",
                        detail="No owner node holds an approval request with that reference.",
                        instance=None,
                    )
                return _render(request, "not_found.html", {}, status_code=404)
            raise

        approval_code: str | None = None
        if card.can_approve:
            approval_code = store.issue_challenge(
                session_id=request.state.session_id,
                approval_request_digest=card.approval_request_digest,
                account_id=card.account_id,
                node_id=card.node_id,
                kind=card.kind,
                canonical_payload_digest=card.canonical_payload_digest,
            )
        return _render(
            request,
            "approve.html",
            {
                "card": card,
                "approval_code": approval_code,
            },
        )

    def _post_approve_decision_sync(
        request: Request,
        approval_request_digest: str,
        form: Any,
    ) -> Response:
        try:
            parse_digest_text(approval_request_digest)
        except DigestError as exc:
            raise ConsoleProblemError(
                status=400,
                code="SCHEMA_INVALID",
                title="Invalid Approval Digest",
                detail="Approval request digest must have s512:<128 lower-case hex> format.",
            ) from exc

        raw_csrf = form.get(CSRF_FIELD_NAME)
        _require_csrf(request, raw_csrf if isinstance(raw_csrf, str) else None)

        raw_decision = form.get("decision")
        decision = raw_decision.strip().lower() if isinstance(raw_decision, str) else ""
        if decision not in {"approve", "decline"}:
            raise ConsoleProblemError(
                status=400,
                code="SCHEMA_INVALID",
                title="Invalid Decision",
                detail="Decision must be 'approve' or 'decline'.",
            )

        expected_owner = store.challenge_owner(
            session_id=request.state.session_id,
            approval_request_digest=approval_request_digest,
        )

        if decision == "decline":
            store.invalidate_challenge(
                session_id=request.state.session_id,
                approval_request_digest=approval_request_digest,
            )
            decline_card = service.fetch_verified_card(
                approval_request_digest,
                expected_owner=expected_owner,
            )
            outcome = service.decline_request(
                approval_request_digest=approval_request_digest,
                verified_card=decline_card,
            )
            return _render(request, "result.html", {"outcome": outcome})

        # Fetch and verify canonical bytes first before checking or consuming confirmation code.
        card = service.fetch_verified_card(
            approval_request_digest,
            expected_owner=expected_owner,
        )
        if not card.can_approve:
            if card.clock_unavailable:
                raise ConsoleProblemError(
                    status=503,
                    code="VERIFICATION_UNAVAILABLE",
                    title="Logical Clock Unavailable",
                    detail="Cannot approve while the ledger logical clock is unavailable.",
                    reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                    retryable=True,
                )
            if card.is_expired:
                service.audit_log.append(
                    approval_request_digest=card.approval_request_digest,
                    kind=card.kind,
                    account_id=card.account_id,
                    node_id=card.node_id,
                    outcome="REFUSED",
                    canonical_payload_digest=card.canonical_payload_digest,
                    reason_code=ReasonCode.VALIDITY_EXPIRED.value,
                    logical_epoch=card.current_epoch,
                )
                raise ConsoleProblemError(
                    status=409,
                    code="DENIED",
                    title="Approval Request Expired",
                    detail="Expired approval requests cannot be approved.",
                    reason_codes=(ReasonCode.VALIDITY_EXPIRED,),
                )
            raise ConsoleProblemError(
                status=409,
                code="REVISION_CONFLICT",
                title="Approval Already Resolved",
                detail="This approval request is no longer pending.",
            )

        raw_code = form.get("approval_code")
        supplied_code = raw_code if isinstance(raw_code, str) else None
        ok_code, code_detail = store.verify_and_consume_code(
            session_id=request.state.session_id,
            approval_request_digest=card.approval_request_digest,
            account_id=card.account_id,
            node_id=card.node_id,
            kind=card.kind,
            canonical_payload_digest=card.canonical_payload_digest,
            supplied_code=supplied_code,
        )
        if not ok_code:
            service.audit_log.append(
                approval_request_digest=card.approval_request_digest,
                kind=card.kind,
                account_id=card.account_id,
                node_id=card.node_id,
                outcome="REFUSED",
                canonical_payload_digest=card.canonical_payload_digest,
                reason_code=ReasonCode.APPROVAL_REQUIRED.value,
                logical_epoch=card.current_epoch,
            )
            raise ConsoleProblemError(
                status=403,
                code="DENIED",
                title="Confirmation Code Refused",
                detail=code_detail,
                reason_codes=(ReasonCode.APPROVAL_REQUIRED,),
            )

        assert supplied_code is not None
        consumed_code = supplied_code.strip()
        try:
            approval_binding = build_approval_binding(
                approval_code=consumed_code,
                account_id=card.account_id,
                node_id=card.node_id,
                kind=card.kind,
                payload_digest=card.signed_payload_digest,
            )
        except ValueError as exc:
            raise ConsoleProblemError(
                status=403,
                code="DENIED",
                title="Confirmation Code Refused",
                detail=f"Invalid approval confirmation code for binding: {exc}",
                reason_codes=(ReasonCode.APPROVAL_REQUIRED,),
            ) from exc

        outcome = service.approve_request(
            approval_request_digest=card.approval_request_digest,
            approval_code=consumed_code,
            verified_card=card,
            approval_binding=approval_binding,
        )
        return _render(request, "result.html", {"outcome": outcome})

    @app.post("/approve/{approval_request_digest}", include_in_schema=False)
    async def post_approve_decision(request: Request, approval_request_digest: str) -> Response:
        # The body is parsed on the event loop. Node and ledger calls run in the
        # threadpool so a slow delivery cannot freeze every other request.
        form = await request.form()
        return await run_in_threadpool(
            _post_approve_decision_sync,
            request,
            approval_request_digest,
            form,
        )

    return app


__all__ = [
    "build_templates",
    "create_app",
]
