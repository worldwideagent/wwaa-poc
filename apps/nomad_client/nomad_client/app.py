"""FastAPI application factory and mobile-first route handlers for Nomad.

Nomad (`nomad_client`) is the deliberately separate rival guest app used in
Act 3 (the exit drill) and also supports a minimal standalone search/quote/book
path. It never imports protocol code, never signs or hashes, and never performs
arithmetic on monetary amounts.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.datastructures import UploadFile

from nomad_client.fixture_port import InMemoryNomadPort
from nomad_client.formatting import cap_untrusted_text, shorten_digest
from nomad_client.port import (
    EQUIVOCATION_PROVEN,
    DraftIntentInput,
    DraftOutcome,
    MandateRequestInput,
    NomadNodePort,
    OperationView,
    SealedPlaintext,
)
from nomad_client.sdk_port import NodeConnectionError
from nomad_client.security import (
    CSRF_FIELD_NAME,
    CSRF_HEADER_NAME,
    NomadSecurityMiddleware,
    attach_csrf_cookie,
    get_or_create_csrf_token,
    new_operation_key,
    verify_csrf_token,
)
from nomad_client.signed_twice import read_signed_twice

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = PACKAGE_DIR / "templates"
STATIC_DIR = PACKAGE_DIR / "static"

HTMX_SRI_HASH = (
    "sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg"
)
DEFAULT_PUBLIC_ORIGIN = "http://nomad.localhost:8083"
DEFAULT_MAX_BUNDLE_BYTES = 16 * 1024 * 1024


def _build_jinja_env() -> Environment:
    """Create a Jinja2 environment with autoescape enforced for all templates."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(
            enabled_extensions=("html", "htm", "xml", "svg"),
            default_for_string=True,
            default=True,
        ),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["short_digest"] = shorten_digest
    env.filters["untrusted_cap"] = cap_untrusted_text
    env.globals["htmx_sri"] = HTMX_SRI_HASH
    env.globals["csrf_field_name"] = CSRF_FIELD_NAME
    env.globals["csrf_header_name"] = CSRF_HEADER_NAME
    return env


def create_app(
    port: NomadNodePort | None = None,
    *,
    public_origin: str = DEFAULT_PUBLIC_ORIGIN,
) -> FastAPI:
    """Build the Nomad FastAPI application bound to a `NomadNodePort`."""
    node_port: NomadNodePort = port if port is not None else InMemoryNomadPort()
    jinja_env = _build_jinja_env()
    standalone_mode = isinstance(node_port, InMemoryNomadPort)
    attached_node = getattr(node_port, "node_url", None)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        start = getattr(node_port, "start", None)
        if start is not None:
            await start()
        try:
            yield
        finally:
            stop = getattr(node_port, "stop", None)
            if stop is not None:
                await stop()

    app = FastAPI(
        title="Nomad Guest Client",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.port = node_port
    app.state.public_origin = public_origin
    app.state.jinja = jinja_env

    app.add_middleware(NomadSecurityMiddleware, public_origin=public_origin)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def _signed_twice_context(
        template_name: str,
        context: dict[str, Any],
        all_operations: Sequence[OperationView] | None = None,
    ) -> dict[str, Any]:
        operations = all_operations if all_operations is not None else context.get("operations")
        found = read_signed_twice(node_port, operations, context.get("events"))
        stay, receipt = context.get("stay"), context.get("receipt")
        term_cid = receipt.term_cid if receipt else stay.term_cid if stay else None
        own = [row for row in found if term_cid and row.term_cid == term_cid]
        # The first page and the trip page list every operation; the other two belong to one booking.
        return {
            "signed_twice": found if template_name in {"welcome.html", "stay.html"} else own,
            "signed_twice_ids": {row.operation_id for row in found},
        }

    def render_page(
        request: Request,
        template_name: str,
        context: dict[str, Any],
        *,
        active_tab: str,
        status_code: int = 200,
        no_store: bool = False,
        all_operations: Sequence[OperationView] | None = None,
    ) -> HTMLResponse:
        csrf_token, created = get_or_create_csrf_token(request)
        base_context: dict[str, Any] = {
            "request": request,
            "active_tab": active_tab,
            "csrf_token": csrf_token,
            "operation_key": new_operation_key(),
            "principal": node_port.get_principal(),
            "standalone_mode": standalone_mode,
            "attached_node": attached_node,
        }
        base_context.update(context)
        if template_name in {"welcome.html", "stay.html", "checkout.html", "receipt.html"}:
            base_context.update(_signed_twice_context(template_name, base_context, all_operations))
        base_context["notices"] = getattr(node_port, "notices", [])
        html = jinja_env.get_template(template_name).render(**base_context)
        response = HTMLResponse(content=html, status_code=status_code)
        if created:
            attach_csrf_cookie(response, csrf_token)
        if no_store:
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.exception_handler(NodeConnectionError)
    async def node_unavailable(request: Request, exc: NodeConnectionError) -> HTMLResponse:
        csrf_token, created = get_or_create_csrf_token(request)
        html = jinja_env.get_template("node_error.html").render(
            request=request,
            page_title="Nomad — Node Connection",
            active_tab="",
            csrf_token=csrf_token,
            operation_key=new_operation_key(),
            principal=None,
            standalone_mode=False,
            attached_node=attached_node,
            node_error=str(exc),
        )
        response = HTMLResponse(
            content=html,
            status_code=exc.status_code if exc.status_code in {401, 403} else 503,
        )
        if created:
            attach_csrf_cookie(response, csrf_token)
        return response

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        meta = node_port.get_meta()
        return JSONResponse(
            {
                "status": "ok",
                "app": "nomad-client",
                "runtime_id": meta.runtime_id,
                "api_version": meta.api_version,
            }
        )

    # ------------------------------------------------------------------
    # Welcome screen
    # ------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def welcome(request: Request) -> HTMLResponse:
        return render_page(
            request,
            "welcome.html",
            {
                "page_title": "Nomad — Welcome",
                "bundle": node_port.get_latest_bundle_import(),
                "stay": node_port.get_active_stay(),
                "dispute": node_port.get_active_dispute(),
                "balances": node_port.get_balances(),
                "meta": node_port.get_meta(),
            },
            active_tab="home",
        )

    # ------------------------------------------------------------------
    # Import screen (Act 3 active-state bundle + dual independent reports)
    # ------------------------------------------------------------------
    @app.get("/import", response_class=HTMLResponse)
    def import_view(request: Request) -> HTMLResponse:
        return render_page(
            request,
            "import.html",
            {
                "page_title": "Nomad — Bring My Stay",
                "bundle": node_port.get_latest_bundle_import(),
                "import_error": None,
            },
            active_tab="import",
        )

    @app.post("/import", response_class=HTMLResponse)
    async def import_submit(request: Request) -> HTMLResponse:
        # Starlette's default multipart text-part limit is smaller than a signed chain.
        async with request.form(max_files=1, max_fields=4, max_part_size=DEFAULT_MAX_BUNDLE_BYTES) as form:
            token = form.get("csrf_token")
            verify_csrf_token(request, token if isinstance(token, str) else None)
            operation_key = form.get("operation_key")
            idem_key = operation_key if isinstance(operation_key, str) and operation_key else new_operation_key()
            upload, text = form.get("bundle_file"), form.get("bundle_text", "")
            raw = text.encode("utf-8") if isinstance(text, str) else b""
            if isinstance(upload, UploadFile) and upload.filename:
                if raw:
                    raise HTTPException(400, "Use only one import method.")
                raw = await upload.read(DEFAULT_MAX_BUNDLE_BYTES + 1)
        if len(raw) > DEFAULT_MAX_BUNDLE_BYTES:
            raise HTTPException(413, "Bundle exceeds the 16 MiB limit.")
        try:
            payload = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(400, "Bundle must be UTF-8 JSON.") from exc
        if not payload.strip():
            return render_page(
                request,
                "import.html",
                {
                    "page_title": "Nomad — Bring My Stay",
                    "bundle": node_port.get_latest_bundle_import(),
                    "import_error": "Provide an exported active-state bundle file or JSON payload.",
                },
                active_tab="import",
                status_code=400,
            )

        try:
            bundle = await asyncio.to_thread(node_port.submit_bundle_import, payload, idempotency_key=idem_key)
        except NodeConnectionError as exc:
            if exc.status_code not in {400, 409, 422}:
                raise
            return render_page(
                request, "import.html",
                {"page_title": "Nomad — Bring My Stay", "bundle": None,
                 "import_error": "The node refused this bundle. Check the export and the receiving node."},
                active_tab="import", status_code=409,
            )
        status = 200 if bundle.reports_byte_identical and bundle.state == "IMPORTED" else 409
        return render_page(
            request,
            "import.html",
            {
                "page_title": "Nomad — Bring My Stay",
                "bundle": bundle,
                "import_error": (
                    None
                    if bundle.reports_byte_identical
                    else "Import refused: primary and secondary verification reports did not match byte-for-byte. Node remains read-only."
                ),
            },
            active_tab="import",
            status_code=status,
        )

    # ------------------------------------------------------------------
    # Trip timeline driven by the node's event feed + operation reconcile
    # ------------------------------------------------------------------
    @app.get("/stay", response_class=HTMLResponse)
    def stay_timeline(request: Request) -> HTMLResponse:
        feed = node_port.get_events(cursor=None)
        all_operations = node_port.list_operations()
        return render_page(
            request,
            "stay.html",
            {
                "page_title": "Nomad — Trip Timeline",
                "stay": node_port.get_active_stay(),
                "dispute": node_port.get_active_dispute(),
                "holds": node_port.list_holds(),
                # Check all fetched operations for warnings, but keep the trip page to the newest 50.
                "operations": all_operations[-50:],
                "events": feed.events,
                "next_cursor": feed.next_cursor,
                "has_more": feed.has_more,
                "stream_complete": feed.stream_complete,
                "reconcile_notice": None,
                "reconcile_notice_affected": False,
            },
            active_tab="stay",
            all_operations=all_operations,
        )

    @app.get("/stay/events", response_class=HTMLResponse)
    def stay_events_poll(request: Request, cursor: str | None = None) -> Response:
        """htmx polling fragment for live event-feed updates (204 when idle, 286 when done)."""
        feed = node_port.get_events(cursor=cursor)
        if cursor is not None and not feed.events:
            return Response(status_code=286 if feed.stream_complete else 204)
        all_feed = feed if cursor is None else node_port.get_events(cursor=None)
        found = read_signed_twice(node_port, events=all_feed.events)
        html = jinja_env.get_template("partials/event_feed.html").render(
            signed_twice=found,
            signed_twice_ids={row.operation_id for row in found},
            include_signed_twice_oob=True,
            events=all_feed.events,
            next_cursor=all_feed.next_cursor,
            has_more=all_feed.has_more,
            stream_complete=all_feed.stream_complete,
        )
        return HTMLResponse(
            content=html,
            status_code=286 if all_feed.stream_complete else 200,
        )

    @app.post("/operations/{operation_id}/reconcile", response_class=HTMLResponse)
    def reconcile_operation_route(
        request: Request,
        operation_id: str,
        csrf_token: str | None = Form(default=None),
        operation_key: str | None = Form(default=None),
    ) -> HTMLResponse:
        verify_csrf_token(request, csrf_token)
        idem_key = operation_key or new_operation_key()
        op = node_port.reconcile_operation(operation_id, idempotency_key=idem_key)
        feed = node_port.get_events(cursor=None)
        all_operations = node_port.list_operations()
        flagged = read_signed_twice(node_port, all_operations, feed.events)
        affected = EQUIVOCATION_PROVEN in op.reason_codes or any(
            row.operation_id == op.operation_id for row in flagged
        )
        notice = (
            f"Operation {op.operation_id} checked ({op.stage}): statement not sent again; see the warning above."
            if affected
            else f"Operation {op.operation_id} reconciled: {op.stage} ({op.summary})"
        )
        return render_page(
            request,
            "stay.html",
            {
                "page_title": "Nomad — Trip Timeline",
                "stay": node_port.get_active_stay(),
                "dispute": node_port.get_active_dispute(),
                "holds": node_port.list_holds(),
                "operations": all_operations[-50:],
                "events": feed.events,
                "next_cursor": feed.next_cursor,
                "has_more": feed.has_more,
                "stream_complete": feed.stream_complete,
                "reconcile_notice": notice,
                "reconcile_notice_affected": affected,
            },
            active_tab="stay",
            all_operations=all_operations,
        )

    # ------------------------------------------------------------------
    # Access code view (no-store, hx-history=false, "static, not person-bound")
    # ------------------------------------------------------------------
    @app.get("/stay/access", response_class=HTMLResponse)
    def access_view(request: Request) -> HTMLResponse:
        return render_page(
            request,
            "access.html",
            {
                "page_title": "Nomad — Access Code",
                "stay": node_port.get_active_stay(),
                "deliveries": node_port.list_sealed_deliveries(),
                "revealed": None,
                "draft_outcome": None,
                "access_error": None,
            },
            active_tab="stay",
            no_store=True,
        )

    @app.post("/stay/access/reseal", response_class=HTMLResponse)
    def access_reseal(
        request: Request,
        csrf_token: str | None = Form(default=None),
        operation_key: str | None = Form(default=None),
    ) -> HTMLResponse:
        verify_csrf_token(request, csrf_token)
        stay = node_port.get_active_stay()
        idem_key = operation_key or new_operation_key()
        draft = DraftIntentInput(
            suggested_action="SEALED_DELIVER",
            purpose="openstay:access.reseal",
            data_scope=["openstay:stay.pinned_terms"],
            counterparty_authority_id=stay.host_authority_id if stay else None,
            proposed_params={
                "term_cid": stay.term_cid if stay else "",
                "stay_id": stay.stay_id if stay else "",
            },
        )
        outcome = node_port.submit_draft(draft, idempotency_key=idem_key)
        return render_page(
            request,
            "access.html",
            {
                "page_title": "Nomad — Access Code",
                "stay": node_port.get_active_stay(),
                "deliveries": node_port.list_sealed_deliveries(),
                "revealed": None,
                "draft_outcome": outcome,
                "access_error": None,
            },
            active_tab="stay",
            no_store=True,
        )

    @app.post("/stay/access/reveal", response_class=HTMLResponse)
    def access_reveal(
        request: Request,
        csrf_token: str | None = Form(default=None),
        operation_key: str | None = Form(default=None),
        sealed_id: str = Form(...),
    ) -> HTMLResponse:
        verify_csrf_token(request, csrf_token)
        idem_key = operation_key or new_operation_key()
        revealed: SealedPlaintext | None = None
        access_error: str | None = None
        status_code = 200
        try:
            revealed = node_port.open_sealed(sealed_id, idempotency_key=idem_key)
        except PermissionError as exc:
            access_error = str(exc)
            status_code = 403
        return render_page(
            request,
            "access.html",
            {
                "page_title": "Nomad — Access Code",
                "stay": node_port.get_active_stay(),
                "deliveries": node_port.list_sealed_deliveries(),
                "revealed": revealed,
                "draft_outcome": None,
                "access_error": access_error,
            },
            active_tab="stay",
            status_code=status_code,
            no_store=True,
        )

    # ------------------------------------------------------------------
    # Checkout of the undisputed part
    # ------------------------------------------------------------------
    @app.get("/stay/checkout", response_class=HTMLResponse)
    def checkout_view(request: Request) -> HTMLResponse:
        return render_page(
            request,
            "checkout.html",
            {
                "page_title": "Nomad — Checkout Undisputed Part",
                "stay": node_port.get_active_stay(),
                "dispute": node_port.get_active_dispute(),
                "holds": node_port.list_holds(),
                "draft_outcome": None,
            },
            active_tab="stay",
        )

    @app.post("/stay/checkout", response_class=HTMLResponse)
    def checkout_submit(
        request: Request,
        csrf_token: str | None = Form(default=None),
        operation_key: str | None = Form(default=None),
    ) -> HTMLResponse:
        verify_csrf_token(request, csrf_token)
        stay = node_port.get_active_stay()
        idem_key = operation_key or new_operation_key()
        draft = DraftIntentInput(
            suggested_action="OBSERVE",
            purpose="openstay:checkout.observe",
            data_scope=["openstay:stay.pinned_terms"],
            counterparty_authority_id=stay.host_authority_id if stay else None,
            proposed_params={
                "term_cid": stay.term_cid if stay else "",
                "hold_id": stay.hold_id if stay else "",
                "settle_undisputed_only": True,
            },
        )
        outcome = node_port.submit_draft(draft, idempotency_key=idem_key)
        return render_page(
            request,
            "checkout.html",
            {
                "page_title": "Nomad — Checkout Undisputed Part",
                "stay": node_port.get_active_stay(),
                "dispute": node_port.get_active_dispute(),
                "holds": node_port.list_holds(),
                "draft_outcome": outcome,
            },
            active_tab="stay",
        )

    # ------------------------------------------------------------------
    # Open partial dispute (50 KNC of 400, heating) + accept unsigned draft
    # ------------------------------------------------------------------
    @app.get("/stay/dispute", response_class=HTMLResponse)
    def dispute_view(request: Request) -> HTMLResponse:
        dispute = node_port.get_active_dispute()
        return render_page(
            request,
            "dispute.html",
            {
                "page_title": "Nomad — Partial Dispute",
                "stay": node_port.get_active_stay(),
                "dispute": dispute,
                "draft_outcome": dispute.last_draft if dispute else None,
            },
            active_tab="stay",
        )

    @app.post("/stay/dispute/accept", response_class=HTMLResponse)
    def dispute_accept(
        request: Request,
        csrf_token: str | None = Form(default=None),
        operation_key: str | None = Form(default=None),
        dispute_id: str = Form(...),
        term_cid: str = Form(...),
        hold_id: str = Form(...),
    ) -> HTMLResponse:
        verify_csrf_token(request, csrf_token)
        stay = node_port.get_active_stay()
        dispute = node_port.get_active_dispute()
        if not standalone_mode and stay and stay.source_kind == "IMPORTED" and (
            not dispute or (dispute.dispute_id, dispute.term_cid, dispute.hold_id)
            != (dispute_id, term_cid, hold_id)
        ):
            raise HTTPException(409, "The dispute changed. Reload its current status.")
        idem_key = operation_key or new_operation_key()
        draft = DraftIntentInput(
            suggested_action="DISPUTE_SUBMIT",
            purpose="openstay:dispute.resolve",
            data_scope=["openstay:stay.pinned_terms"],
            counterparty_authority_id=stay.host_authority_id if stay else None,
            proposed_params={
                "dispute_id": dispute_id,
                "term_cid": term_cid,
                "hold_id": hold_id,
                "reason": dispute.reason if dispute else "heating",
                "disposition_action": "ACCEPT_PROPOSED_DISPOSITION",
                "proposed_refund_principal_micro": (
                    dispute.proposed_refund_principal_micro.amount
                    if dispute and dispute.proposed_refund_principal_micro
                    else ""
                ),
            },
        )
        outcome = node_port.submit_draft(draft, idempotency_key=idem_key)
        return render_page(
            request,
            "dispute.html",
            {
                "page_title": "Nomad — Partial Dispute",
                "stay": node_port.get_active_stay(),
                "dispute": node_port.get_active_dispute(),
                "draft_outcome": outcome,
            },
            active_tab="stay",
        )

    # ------------------------------------------------------------------
    # Receipt & SPINE-BOM (Bill of Materials)
    # ------------------------------------------------------------------
    @app.get("/stay/receipt", response_class=HTMLResponse)
    def receipt_view(request: Request, receipt_id: str | None = None) -> HTMLResponse:
        receipt = node_port.get_receipt(receipt_id)
        return render_page(
            request,
            "receipt.html",
            {
                "page_title": "Nomad — Receipt & Bill of Materials",
                "stay": node_port.get_active_stay(),
                "receipt": receipt,
            },
            active_tab="stay",
        )

    # ------------------------------------------------------------------
    # Mandate screen (handoff links to owner console only; never renders approval)
    # ------------------------------------------------------------------
    @app.get("/mandate", response_class=HTMLResponse)
    def mandate_view(request: Request) -> HTMLResponse:
        transfer = None if standalone_mode else node_port.get_latest_bundle_import()
        return render_page(
            request,
            "mandate.html",
            {
                "page_title": "Nomad — Mandate & Budget",
                "balances": node_port.get_balances(),
                "holds": node_port.list_holds(),
                "approval_handoff": None,
                "imported": transfer and transfer.state == "IMPORTED",
            },
            active_tab="mandate",
        )

    @app.post("/mandate/request", response_class=HTMLResponse)
    def mandate_request_submit(
        request: Request,
        csrf_token: str | None = Form(default=None),
        operation_key: str | None = Form(default=None),
        max_budget_micro: str = Form(default="600000000"),
        duration_days: int = Form(default=7),
    ) -> HTMLResponse:
        verify_csrf_token(request, csrf_token)
        idem_key = operation_key or new_operation_key()
        req = MandateRequestInput(
            actions=[
                "DISCOVER",
                "QUOTE_ACCEPT",
                "PAY_HOLD",
                "OBSERVE",
                "DISPUTE_SUBMIT",
            ],
            purposes=[
                "openstay:discover.coarse",
                "openstay:booking.accept",
                "openstay:checkout.observe",
                "openstay:dispute.resolve",
            ],
            data_scope=["openstay:region.coarse", "openstay:stay.pinned_terms"],
            max_budget_micro=max_budget_micro.strip(),
            duration_days=duration_days,
            deny_ai_training=True,
        )
        handoff = node_port.request_mandate(req, idempotency_key=idem_key)
        transfer = None if standalone_mode else node_port.get_latest_bundle_import()
        return render_page(
            request,
            "mandate.html",
            {
                "page_title": "Nomad — Mandate & Budget",
                "balances": node_port.get_balances(),
                "holds": node_port.list_holds(),
                "approval_handoff": handoff,
                "imported": transfer and transfer.state == "IMPORTED",
            },
            active_tab="mandate",
        )

    # ------------------------------------------------------------------
    # Minimal standalone Search -> Quote -> Book path
    # ------------------------------------------------------------------
    @app.get("/search", response_class=HTMLResponse)
    def search_view(request: Request) -> HTMLResponse:
        return render_page(
            request,
            "search.html",
            {
                "page_title": "Nomad — Search Stays",
                "region_coarse": "chicago-north",
                "check_in": "2026-12-18",
                "check_out": "2026-12-20",
                "result": None,
            },
            active_tab="search",
        )

    @app.post("/search", response_class=HTMLResponse)
    def search_submit(
        request: Request,
        csrf_token: str | None = Form(default=None),
        operation_key: str | None = Form(default=None),
        region_coarse: str = Form(default="chicago-north"),
        check_in: str = Form(default="2026-12-18"),
        check_out: str = Form(default="2026-12-20"),
    ) -> HTMLResponse:
        verify_csrf_token(request, csrf_token)
        idem_key = operation_key or new_operation_key()
        result = node_port.search_offers(
            region_coarse=region_coarse.strip(),
            check_in=check_in.strip(),
            check_out=check_out.strip(),
            idempotency_key=idem_key,
        )
        return render_page(
            request,
            "search.html",
            {
                "page_title": "Nomad — Search Stays",
                "region_coarse": region_coarse.strip(),
                "check_in": check_in.strip(),
                "check_out": check_out.strip(),
                "result": result,
            },
            active_tab="search",
        )

    @app.get("/quote/{offer_id}", response_class=HTMLResponse)
    def quote_view(request: Request, offer_id: str) -> HTMLResponse:
        offer = node_port.get_offer(offer_id)
        status_code = 200 if offer is not None else 404
        return render_page(
            request,
            "quote.html",
            {
                "page_title": "Nomad — Pinned Quote",
                "offer": offer,
                "draft_outcome": None,
            },
            active_tab="search",
            status_code=status_code,
        )

    @app.post("/book/{offer_id}", response_class=HTMLResponse)
    def book_submit(
        request: Request,
        offer_id: str,
        csrf_token: str | None = Form(default=None),
        operation_key: str | None = Form(default=None),
        term_cid: str = Form(...),
    ) -> HTMLResponse:
        verify_csrf_token(request, csrf_token)
        offer = node_port.get_offer(offer_id)
        if offer is None:
            return render_page(
                request,
                "quote.html",
                {
                    "page_title": "Nomad — Quote Not Found",
                    "offer": None,
                    "draft_outcome": None,
                },
                active_tab="search",
                status_code=404,
            )
        idem_key = operation_key or new_operation_key()
        draft = DraftIntentInput(
            suggested_action="PAY_HOLD",
            purpose="openstay:booking.accept",
            data_scope=["openstay:stay.pinned_terms"],
            counterparty_authority_id=offer.host_authority_id,
            proposed_params={
                "offer_id": offer.offer_id,
                "term_cid": term_cid,
                "actions": ["QUOTE_ACCEPT", "PAY_HOLD"],
            },
        )
        outcome: DraftOutcome = node_port.submit_draft(draft, idempotency_key=idem_key)
        return render_page(
            request,
            "quote.html",
            {
                "page_title": "Nomad — Booking Draft Result",
                "offer": offer,
                "draft_outcome": outcome,
            },
            active_tab="search",
        )

    return app
