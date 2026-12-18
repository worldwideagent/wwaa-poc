"""FastAPI routes and server-rendered views for the OpenStay host Act 1 UI."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from .fixture import InMemoryHostDataPort
from .ids import operation_key
from .models import AppTerms, DraftIntent, Operation, SealedDeliveryRequest, TermsDraft
from .ports import HostDataPort
from .sdk_adapter import NodeAdapterError, SdkHostDataPort
from .security import install_security, require_csrf

_PACKAGE_DIR = Path(__file__).resolve().parent


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    start = getattr(app.state.port, "start", None)
    if start is not None:
        start()
    try:
        yield
    finally:
        close = getattr(app.state.port, "close", None)
        if close is not None:
            close()


def _templates() -> Jinja2Templates:
    environment = Environment(
        loader=FileSystemLoader(_PACKAGE_DIR / "templates"),
        autoescape=True,
        auto_reload=False,
    )
    environment.globals["new_operation_key"] = operation_key
    return Jinja2Templates(env=environment)


def _form_text(form: Any, name: str, *, maximum: int = 500) -> str:
    value = form.get(name)
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise HTTPException(status_code=422, detail=f"Invalid or missing {name}")
    return value.strip()


def _back_href(path: str) -> str:
    for prefix in ("/stays", "/calendar", "/earnings", "/modules", "/listings"):
        if path == prefix or path.startswith(f"{prefix}/"):
            return prefix
    return "/listings"


def _detail_text(detail: object) -> str:
    if isinstance(detail, str):
        return detail
    return "Request refused"


def _optional_form_text(form: Any, name: str, *, maximum: int = 500) -> str | None:
    value = form.get(name)
    if value is None or value == "":
        return None
    return _form_text(form, name, maximum=maximum)


def create_app(port: HostDataPort, *, public_origin: str | None = None) -> FastAPI:
    """Build the documentation-free host application around one node data port."""
    app = FastAPI(
        title="OpenStay Host — unofficial WWAA PoC",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    app.state.port = port
    templates = _templates()
    app.mount("/static", StaticFiles(directory=_PACKAGE_DIR / "static"), name="static")
    install_security(app, public_origin)

    def render(
        request: Request,
        name: str,
        context: dict[str, Any],
        *,
        status_code: int = 200,
    ) -> Response:
        values = {
            "request": request,
            "csrf_token": request.state.csrf_token,
            "fixture_mode": isinstance(port, InMemoryHostDataPort),
            "node_mode": isinstance(port, SdkHostDataPort),
            "node_label": port.node_label if isinstance(port, SdkHostDataPort) else None,
            "node_error": port.error_message if isinstance(port, SdkHostDataPort) else None,
            **context,
        }
        return templates.TemplateResponse(
            request=request,
            name=name,
            context=values,
            status_code=status_code,
        )

    def listing_page(
        request: Request,
        notice: Operation | None = None,
        approval: object | None = None,
    ) -> Response:
        listing = port.get_listing()
        if approval is None and not listing.has_mandate:
            approval = port.pending_approval()
        return render(
            request,
            "listing.html",
            {
                "listing": listing,
                "notice": notice,
                "approval": approval,
                "active_nav": "listings",
            },
        )

    def error_page(request: Request, status_code: int, detail: object) -> Response:
        fragment = request.headers.get("hx-request") == "true"
        return render(
            request,
            "request_error.html",
            {
                "layout": "_bare.html" if fragment else "base.html",
                "detail": _detail_text(detail),
                "back_href": _back_href(request.url.path),
                "active_nav": None,
            },
            status_code=status_code,
        )

    def event_rows(cursor: str | None = None) -> tuple[list[dict[str, Any]], str]:
        feed = port.get_events(cursor)
        rows: list[dict[str, Any]] = []
        for event in feed.events:
            operation = None
            if event.operation_id is not None:
                try:
                    operation = port.get_operation(event.operation_id)
                except NodeAdapterError as exc:
                    if exc.status_code != 404:
                        raise
            rows.append({"event": event, "operation": operation})
        return rows, feed.next_cursor

    def stays_page(request: Request, notice: Operation | None = None) -> Response:
        rows, next_cursor = event_rows()
        return render(
            request,
            "stays.html",
            {
                "rows": rows,
                "next_cursor": next_cursor,
                "listing": port.get_listing(),
                "notice": notice,
                "active_nav": "stays",
            },
        )

    def feed_page(request: Request, cursor: str | None = None) -> Response:
        if cursor is not None:
            updates = port.get_events(cursor)
            if not updates.events:
                return Response(status_code=204)
        rows, next_cursor = event_rows()
        return render(
            request,
            "_feed.html",
            {
                "rows": rows,
                "next_cursor": next_cursor,
                "listing": port.get_listing(),
            },
        )

    def mutation_response(request: Request, operation: Operation) -> Response:
        if request.headers.get("hx-request") == "true":
            return feed_page(request)
        return stays_page(request, notice=operation)

    @app.exception_handler(NodeAdapterError)
    async def node_error(request: Request, exc: NodeAdapterError) -> Response:
        if exc.status_code is None or exc.status_code >= 500:
            return render(
                request,
                "node_error.html",
                {"active_nav": None, "error_detail": str(exc)},
                status_code=503,
            )
        return error_page(request, exc.status_code, str(exc))

    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        return error_page(request, exc.status_code, exc.detail)

    app.add_exception_handler(StarletteHTTPException, http_error)
    app.add_exception_handler(HTTPException, http_error)

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> JSONResponse:
        body: dict[str, str | bool] = {"application": "openstay_host", "mode": "standalone"}
        if isinstance(port, SdkHostDataPort):
            body["mode"] = "node"
            body["node_contact_succeeded"] = port.last_contact_succeeded
        return JSONResponse(body, headers={"Cache-Control": "no-store"})

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse(url="/listings", status_code=303)

    @app.get("/listings", include_in_schema=False)
    async def listings(request: Request) -> Response:
        return listing_page(request)

    @app.post("/listings/mandate", include_in_schema=False)
    async def request_mandate(request: Request) -> Response:
        await require_csrf(request)
        form = await request.form()
        approval = port.request_provider_mandate(
            operation_key=_form_text(form, "operation_key", maximum=128),
        )
        return listing_page(request, approval=approval)

    @app.post("/listings/publish", include_in_schema=False)
    async def publish_listing(request: Request) -> Response:
        await require_csrf(request)
        form = await request.form()
        key = _form_text(form, "operation_key", maximum=128)
        listing = port.get_listing()
        if not listing.has_mandate:
            raise HTTPException(
                status_code=409,
                detail="Request a provider mandate before publishing an offer",
            )
        body = {
            "title": _form_text(form, "title", maximum=180),
            "description": _form_text(form, "description", maximum=1200),
            "region_coarse": _form_text(form, "coarse_region", maximum=180),
            "access_code_kind": "static, not person-bound",
        }
        if listing.terms_draft is None:
            app_terms = AppTerms(app_schema_cid="pending-node-schema", body=body)
            terms = port.author_offer(app_terms, operation_key=f"{key}:terms")
        else:
            app_terms = AppTerms(
                app_schema_cid=listing.terms_draft.app_terms.app_schema_cid,
                body=body,
            )
            terms = port.create_terms_draft(
                TermsDraft(
                    protocol_terms=listing.terms_draft.protocol_terms,
                    app_terms=app_terms,
                ),
                operation_key=f"{key}:terms",
            )
        recipients = port.publish_recipients()
        if not recipients:
            raise HTTPException(status_code=409, detail="Node returned no counterparty")
        operation: Operation | None = None
        for index, recipient in enumerate(recipients):
            draft_key = key if index == 0 else f"{key}:{recipient}"
            operation = port.submit_draft(
                DraftIntent(
                    action_kind="PUBLISH",
                    term_cid=terms.term_cid,
                    in_reply_to=None,
                    app_terms=app_terms,
                    recipient_authority_id=recipient,
                ),
                operation_key=draft_key,
            )
        return listing_page(request, notice=operation)

    @app.get("/calendar", include_in_schema=False)
    async def calendar(request: Request) -> Response:
        return render(
            request,
            "calendar.html",
            {"calendar": port.get_calendar(), "active_nav": "calendar"},
        )

    @app.get("/stays", include_in_schema=False)
    async def stays(request: Request) -> Response:
        return stays_page(request)

    @app.get("/stays/feed", include_in_schema=False)
    async def stay_feed(request: Request, cursor: str | None = None) -> Response:
        return feed_page(request, cursor)

    @app.post("/stays/{operation_id}/reconcile", include_in_schema=False)
    async def reconcile(request: Request, operation_id: str) -> Response:
        await require_csrf(request)
        form = await request.form()
        operation = port.reconcile_operation(
            operation_id,
            operation_key=_form_text(form, "operation_key", maximum=128),
        )
        return mutation_response(request, operation)

    @app.post("/stays/{operation_id}/quote", include_in_schema=False)
    async def issue_quote(request: Request, operation_id: str) -> Response:
        await require_csrf(request)
        form = await request.form()
        listing = port.get_listing()
        if listing.term_cid is None or listing.terms_draft is None:
            raise HTTPException(status_code=409, detail="Publish the offer before issuing a quote")
        operation = port.submit_draft(
            DraftIntent(
                action_kind="QUOTE_OFFER",
                term_cid=listing.term_cid,
                in_reply_to=_form_text(form, "episode_id", maximum=200),
                app_terms=listing.terms_draft.app_terms,
                recipient_authority_id=_form_text(form, "recipient_authority_id", maximum=200),
                expires_at=_optional_form_text(form, "valid_expires_at", maximum=40),
            ),
            operation_key=_form_text(form, "operation_key", maximum=128),
        )
        return mutation_response(request, operation)

    @app.post("/stays/{operation_id}/access", include_in_schema=False)
    async def send_access(request: Request, operation_id: str) -> Response:
        await require_csrf(request)
        form = await request.form()
        operation = port.seal_delivery(
            SealedDeliveryRequest(
                recipient_authority_id=_form_text(form, "recipient_authority_id", maximum=200),
                term_cid=_form_text(form, "term_cid", maximum=300),
                in_reply_to=_optional_form_text(form, "episode_id", maximum=200),
                plaintext=_form_text(form, "access_code", maximum=80),
                valid_not_before=_optional_form_text(form, "valid_not_before", maximum=40),
                valid_expires_at=_optional_form_text(form, "valid_expires_at", maximum=40),
            ),
            operation_key=_form_text(form, "operation_key", maximum=128),
        )
        return mutation_response(request, operation)

    @app.post("/stays/{operation_id}/observation", include_in_schema=False)
    async def co_sign_observation(request: Request, operation_id: str) -> Response:
        await require_csrf(request)
        form = await request.form()
        listing = port.get_listing()
        if listing.term_cid is None or listing.terms_draft is None:
            raise HTTPException(status_code=409, detail="The offer has no terms reference")
        app_terms = AppTerms(
            app_schema_cid=_form_text(form, "app_schema_cid", maximum=300),
            body={
                "kind": "end_of_stay_observation",
                "observation_slot": _form_text(form, "observation_slot", maximum=200),
                "summary": _form_text(form, "observation_summary", maximum=1200),
                "outcome": "co_signature_requested",
            },
        )
        operation = port.submit_draft(
            DraftIntent(
                action_kind="OBSERVE",
                term_cid=listing.term_cid,
                in_reply_to=_optional_form_text(form, "episode_id", maximum=200),
                app_terms=app_terms,
                recipient_authority_id=_form_text(form, "recipient_authority_id", maximum=200),
                expires_at=_optional_form_text(form, "valid_expires_at", maximum=40),
            ),
            operation_key=_form_text(form, "operation_key", maximum=128),
        )
        return mutation_response(request, operation)

    @app.post("/stays/{operation_id}/release", include_in_schema=False)
    async def release_hold(request: Request, operation_id: str) -> Response:
        await require_csrf(request)
        form = await request.form()
        listing = port.get_listing()
        if listing.term_cid is None or listing.terms_draft is None:
            raise HTTPException(status_code=409, detail="The offer has no terms reference")
        app_terms = AppTerms(
            app_schema_cid=listing.terms_draft.app_terms.app_schema_cid,
            body={
                "kind": "refundable_hold_release",
                "hold_id": _form_text(form, "hold_id", maximum=200),
            },
        )
        operation = port.submit_draft(
            DraftIntent(
                action_kind="HOLD_RELEASE",
                term_cid=listing.term_cid,
                in_reply_to=_optional_form_text(form, "episode_id", maximum=200),
                app_terms=app_terms,
                recipient_authority_id=_form_text(form, "recipient_authority_id", maximum=200),
                expires_at=_optional_form_text(form, "valid_expires_at", maximum=40),
            ),
            operation_key=_form_text(form, "operation_key", maximum=128),
        )
        return mutation_response(request, operation)

    @app.get("/modules", include_in_schema=False)
    async def modules(request: Request) -> Response:
        return render(request, "modules.html", {"active_nav": "modules"})

    @app.get("/earnings", include_in_schema=False)
    async def earnings(request: Request) -> Response:
        return render(
            request,
            "earnings.html",
            {"earnings": port.get_earnings(), "active_nav": "earnings"},
        )

    return app
