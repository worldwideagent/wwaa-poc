"""FastAPI routes and server-rendered views for the OpenStay host Act 1 UI."""

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response
from wwaa_app_sdk.closure import ClosureClient, ClosureRefused

from .equivocation import EQUIVOCATION, double_statements
from .fixture import InMemoryHostDataPort
from .ids import operation_key
from .inbox import project_inbox
from .models import (
    COVERAGE_BREACH,
    AppTerms,
    Decision,
    DraftIntent,
    Event,
    HoldView,
    Listing,
    Operation,
    OperationStage,
    PageNotice,
    SealedDeliveryRequest,
    TermsDraft,
)
from .modules import ModuleStatus
from .ports import HostDataPort
from .sdk_adapter import NodeAdapterError, OutcomeUnknown, SdkHostDataPort
from .security import install_security, require_csrf

_PACKAGE_DIR = Path(__file__).resolve().parent

_REASON_LINES = {
    "TERMS_NOT_PINNED": "Sam's payment is not final on the ledger yet",
    "TERM_CID_MISMATCH": "The draft terms do not match the pinned terms",
    "DATA_SCOPE_EXCEEDED": "The co-signature purpose does not match the first statement",
    "ACTION_NOT_IN_MANDATE": "This action is not in the provider mandate",
    "PRINCIPAL_MISMATCH": "Only the payee may release this hold before its time limit",
    "RECIPIENT_NOT_ALLOWED": "The release must be addressed to the payer",
    "EFFECT_UNKNOWN": "The outcome is not known yet",
    EQUIVOCATION: "Two different statements about one observation were signed",
}

_RELEASE_NOT_SETTLED = "The stay hold is not settled yet"
_RELEASE_STAY_BREACH = "The stay hold closed without full payment"
_RELEASE_STAY_DIVIDED = "The stay hold closed without a settlement"
_RELEASE_NOT_OPEN = "The refundable hold is not open"
_RELEASE_ALREADY = "The refundable hold is already released"
_RELEASE_BREACH = "The refundable hold closed, but part of what it owed was not paid"
_RELEASE_NO_GUEST = "No accepted quote names the guest"
_RELEASE_UNPUBLISHED = "Publish the offer before releasing a hold"
_RELEASE_NO_LINE = "The pinned terms have no refundable hold."


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    start = getattr(app.state.port, "start", None)
    if start is not None:
        start()
    try:
        yield
    finally:
        if app.state.closure:
            app.state.closure.close()
        close = getattr(app.state.port, "close", None)
        if close is not None:
            close()


def reason_line(code: str) -> str:
    """Return the words a person should read for one gate reason code."""
    return _REASON_LINES.get(code, code)


def _templates() -> Jinja2Templates:
    environment = Environment(
        loader=FileSystemLoader(_PACKAGE_DIR / "templates"),
        autoescape=True,
        auto_reload=False,
    )
    environment.globals["new_operation_key"] = operation_key
    environment.globals["reason_line"] = reason_line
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


def _page_notice(
    operation: Operation,
    *,
    kind: str = "generic",
    recipient: str | None = None,
) -> PageNotice:
    """Turn a node operation into the words the page shows for that result."""
    stage = operation.stage.value
    decision = operation.decision.value
    allowed = stage == OperationStage.CONFIRMED.value and decision == Decision.ALLOW.value
    heading = None
    lines: tuple[str, ...] = ()
    who = recipient or "the guest"
    if kind == "sealed":
        if allowed:
            heading = "Sealed delivery acknowledged"
            lines = (
                f"{who}'s node accepted the sealed envelope",
                "static, not person-bound",
                f"Sealed to {who}'s key · opened only on {who}'s node",
            )
        elif stage == OperationStage.UNKNOWN.value or decision == Decision.INDETERMINATE.value:
            heading = "Not acknowledged yet; checking"
    elif kind == "observe" and allowed and EQUIVOCATION not in operation.reason_codes:
        lines = (
            "End-of-stay observation co-signature recorded",
            "Co-signed with the guest",
        )
    elif kind == "release" and allowed:
        lines = (f"Refundable hold returned to {who}",)
    return PageNotice(
        stage=stage,
        decision=decision,
        operation_id=operation.operation_id,
        sub_state=operation.sub_state,
        reason_codes=operation.reason_codes,
        heading=heading,
        lines=lines,
    )


@dataclass(frozen=True, slots=True)
class ReleaseForm:
    """The single payee release draft. It carries no hold id and no app terms."""

    recipient: str
    episode_id: str
    term_cid: str


def _event_hold(events: tuple[Event, ...] | list[Event], term_cid: str, hold_id: str) -> Mapping[str, Any]:
    """Latest hold.updated payload for one hold, used when the hold list is behind the feed."""
    found: Mapping[str, Any] = {}
    for event in events:
        if event.kind != "hold.updated" or event.term_cid != term_cid:
            continue
        names: list[str] = []
        raw = event.payload.get("hold_ids")
        if isinstance(raw, list):
            names.extend(item for item in raw if isinstance(item, str) and item)
        one = event.payload.get("hold_id")
        if isinstance(one, str) and one:
            names.append(one)
        if hold_id not in names:
            continue
        state = event.payload.get("state")
        if isinstance(state, str) and state:
            found = event.payload
    return found


def _release_panel(
    listing: Listing,
    holds: tuple[HoldView, ...],
    acceptance: Event | None,
    events: tuple[Event, ...],
) -> tuple[ReleaseForm | None, str | None]:
    """Show the payee release only after the stay hold has settled and the refundable line is open."""
    if listing.term_cid is None or listing.terms_draft is None:
        return None, _RELEASE_UNPUBLISHED
    lines = listing.terms_draft.protocol_terms.holds
    settle = next((line for line in lines if line.settle_slot), None)
    release = next(
        (line for line in lines if line.default_action == "release" and not line.settle_slot),
        None,
    )
    if release is None:
        return None, _RELEASE_NO_LINE
    if acceptance is None or acceptance.counterparty_authority_id is None:
        return None, _RELEASE_NO_GUEST
    term_holds = [hold for hold in holds if hold.term_cid == listing.term_cid]
    settle_row = next((hold for hold in term_holds if settle is not None and hold.hold_id == settle.hold_id), None)
    release_row = next((hold for hold in term_holds if hold.hold_id == release.hold_id), None)
    reported = _event_hold(events, listing.term_cid, release.hold_id).get("state")
    stay = _event_hold(events, listing.term_cid, settle.hold_id) if settle is not None else {}
    if COVERAGE_BREACH in {reported, release_row.state if release_row else None}:
        return None, _RELEASE_BREACH
    if COVERAGE_BREACH in {stay.get("state"), settle_row.state if settle_row else None}:
        return None, _RELEASE_STAY_BREACH
    if stay.get("state") == "RELEASED" and stay.get("payee_amount") is not None:
        return None, _RELEASE_STAY_DIVIDED
    if settle_row is None or settle_row.state != "SETTLED":
        return None, _RELEASE_NOT_SETTLED
    if reported == "RELEASED" or (release_row is not None and release_row.state == "RELEASED"):
        return None, _RELEASE_ALREADY
    if release_row is None or release_row.state != "OPEN":
        return None, _RELEASE_NOT_OPEN
    return (
        ReleaseForm(
            recipient=acceptance.counterparty_authority_id,
            episode_id=acceptance.episode_id or "",
            term_cid=listing.term_cid,
        ),
        None,
    )


def create_app(
    port: HostDataPort, *, public_origin: str | None = None, closure: ClosureClient | None = None
) -> FastAPI:
    """Build the documentation-free host application around one node data port."""
    app = FastAPI(
        title="OpenStay Host — WWAA working concept",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    app.state.port = port
    templates = _templates()
    app.mount("/static", StaticFiles(directory=_PACKAGE_DIR / "static"), name="static")
    install_security(app, public_origin)
    fixture_mode = isinstance(port, InMemoryHostDataPort)
    if closure and not fixture_mode:
        raise ValueError("The disposable checkout fixture cannot operate on a connected account")
    app.state.closure = closure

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
            "fixture_mode": fixture_mode,
            "closure_enabled": closure is not None,
            "node_mode": isinstance(port, SdkHostDataPort),
            "node_label": port.node_label if isinstance(port, SdkHostDataPort) else None,
            "node_error": port.error_message if isinstance(port, SdkHostDataPort) else None,
            **context,
        }
        if name == "listing.html":
            # The first page after opening. The listing read already holds the operation list.
            values["double_statements"] = double_statements(values["listing"].double_signed, port.get_events().events)
        return templates.TemplateResponse(
            request=request,
            name=name,
            context=values,
            status_code=status_code,
        )

    def _account_id() -> str | None:
        account = getattr(port, "account_id", None)
        return account if isinstance(account, str) else None

    def _operation_for(event: Event) -> Operation | None:
        if event.operation_id is None:
            return None
        try:
            return port.get_operation(event.operation_id)
        except NodeAdapterError as exc:
            if exc.status_code != 404:
                raise
        return None

    def _reply_event(kind: str, episode_id: str | None, recipient: str) -> Event | None:
        """Retain the verified peer and subject when replying after another publication."""
        if not episode_id:
            return None
        event = next((
            item for item in port.get_events().events
            if item.episode_id == episode_id and item.kind == kind and item.verified
        ), None)
        if event and event.counterparty_authority_id != recipient:
            raise HTTPException(status_code=409, detail="The recipient differs from the verified request")
        return event

    def _feed_context() -> dict[str, Any]:
        feed = port.get_events()
        listing = port.get_listing()
        holds = port.list_holds()
        operations = {event.event_id: _operation_for(event) for event in feed.events}
        read = [*listing.double_signed, *(found for found in operations.values() if found is not None)]
        flagged = double_statements(read, feed.events)
        stays, activity = project_inbox(
            feed.events,
            operations,
            listing,
            holds,
            _account_id(),
            fixture_mode=fixture_mode,
            flagged=flagged,
        )
        acceptance = next(
            (
                event
                for event in feed.events
                if event.kind == "notice.acceptance" and event.term_cid == listing.term_cid
            ),
            None,
        )
        release_form, release_reason = _release_panel(listing, holds, acceptance, feed.events)
        on_a_card = {stay.term_cid for stay in stays if stay.term_cid}
        return {
            "double_statements": tuple(item for item in flagged if item.term_cid not in on_a_card),
            "stays": stays,
            "activity": activity,
            "next_cursor": feed.next_cursor,
            "listing": listing,
            "release_form": release_form,
            "release_reason": release_reason,
            "refund_hold": next((
                hold for hold in holds
                if hold.hold_id == "h4" and hold.state in {"OPEN", "FROZEN"}
                and hold.frozen_slice_id and hold.frozen_amount
            ), None),
            "active_nav": "stays",
        }

    def _render_mutation(request: Request, notice: PageNotice | None, context: Mapping[str, Any]) -> Response:
        hx = request.headers.get("hx-request") == "true"
        values = {**context, "notice": notice, "oob": hx}
        if hx:
            return render(request, "_mutation.html", values)
        return render(request, "stays.html", values)

    def error_page(
        request: Request, status_code: int, detail: object, *, heading: str = "Request refused"
    ) -> Response:
        fragment = request.headers.get("hx-request") == "true"
        return render(
            request,
            "request_error.html",
            {
                "layout": "_bare.html" if fragment else "base.html",
                "heading": heading,
                "detail": _detail_text(detail),
                "back_href": _back_href(request.url.path),
                "active_nav": None,
            },
            status_code=status_code,
        )

    @app.exception_handler(OutcomeUnknown)
    async def outcome_unknown(request: Request, exc: OutcomeUnknown) -> Response:
        del exc
        return render(
            request,
            "outcome_unknown.html",
            {"active_nav": "stays"},
            status_code=200,
        )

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

    if closure is not None:

        @app.get("/stays/closure")
        async def checkout(request: Request) -> Response:
            try:
                timeline = await run_in_threadpool(closure.timeline)
            except (httpx.HTTPError, ValueError):
                return render(
                    request, "closure.html", {"error": True, "active_nav": "stays"}, status_code=503
                )
            context = {"timeline": timeline, "request_id": operation_key(), "active_nav": "stays"}
            return render(request, "closure.html", context)

        @app.get("/stays/closure/{op}/evidence")
        async def export_evidence(op: str) -> Response:
            try:
                bundle = await run_in_threadpool(closure.status, op)
            except (httpx.HTTPError, ValueError) as exc:
                raise HTTPException(409, "Unable to verify the current record") from exc
            return JSONResponse(
                bundle,
                headers={
                    "Cache-Control": "no-store",
                    "Content-Disposition": 'attachment; filename="closure.json"',
                },
            )

        @app.post("/stays/closure")
        async def checkout_action(request: Request) -> Response:
            await require_csrf(request)
            data = await request.form()
            if any(len(data.getlist(name)) != 1 for name in data):
                raise HTTPException(422, "Duplicate checkout fields")
            action = _form_text(data, "action")
            try:
                if action == "PREPARE":
                    # The page carries the identifier, so sending the same page again is a replay.
                    request_id = _optional_form_text(data, "request_id", maximum=128)
                    op = _optional_form_text(data, "operation_id", maximum=32)
                    target = _form_text(data, "target")
                    if op is None:
                        if target != "A" or "previous_generation" in data or "confirm_need" in data:
                            raise HTTPException(422, "Invalid initial reservation")
                        await run_in_threadpool(closure.prepare, target, request_id=request_id)
                    else:
                        generation = _form_text(data, "previous_generation", maximum=19)
                        if (
                            target != "B"
                            or not generation.isascii()
                            or not generation.isdecimal()
                            or generation.startswith("0")
                            or data.get("confirm_need") != "true"
                        ):
                            raise HTTPException(422, "Confirm the current stay before reserving a replacement")
                        await run_in_threadpool(
                            closure.prepare, target, op, previous_generation=int(generation),
                            confirm_need=True, request_id=request_id,
                        )
                else:
                    op = _form_text(data, "operation_id", maximum=32)
                    await run_in_threadpool(closure.submit, op, action, _form_text(data, "digest"))
            except ClosureRefused as exc:
                reason = exc.detail or f"HTTP {exc.status_code}"
                raise HTTPException(
                    409, f"The owner refused: {reason}. Check the original operation before any new request"
                ) from exc
            except (httpx.ConnectError, httpx.ConnectTimeout):
                return error_page(
                    request, 503, "The owner cannot be reached. Nothing was changed", heading="Not sent"
                )
            except (httpx.HTTPError, ValueError):
                return error_page(
                    request,
                    409,
                    "The owner gave no clear answer, so the request may have been carried out. "
                    "Check the original operation before any new request",
                    heading="Outcome unknown",
                )
            return RedirectResponse("/stays/closure", status_code=303)

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse(url="/listings", status_code=303)

    @app.get("/listings", include_in_schema=False)
    async def listings(request: Request) -> Response:
        def _load() -> tuple[Listing, object | None]:
            listing = port.get_listing()
            approval = port.pending_approval() if not listing.has_mandate else None
            return listing, approval

        listing, approval = await run_in_threadpool(_load)
        return render(
            request,
            "listing.html",
            {"listing": listing, "notice": None, "approval": approval, "active_nav": "listings"},
        )

    @app.post("/listings/mandate", include_in_schema=False)
    async def request_mandate(request: Request) -> Response:
        await require_csrf(request)
        form = await request.form()
        key = _form_text(form, "operation_key", maximum=128)
        guest = _form_text(form, "guest_account", maximum=128) if "guest_account" in form else "sam"
        if not isinstance(port, SdkHostDataPort) and guest != "sam":
            raise HTTPException(status_code=422, detail="The sample listing is for Sam.")

        def _load() -> tuple[Listing, object]:
            approval = port.request_provider_mandate(operation_key=key, guest_account=guest)
            return port.get_listing(), approval

        listing, approval = await run_in_threadpool(_load)
        return render(
            request,
            "listing.html",
            {"listing": listing, "notice": None, "approval": approval, "active_nav": "listings"},
        )

    @app.post("/listings/publish", include_in_schema=False)
    async def publish_listing(request: Request) -> Response:
        await require_csrf(request)
        form = await request.form()
        key = _form_text(form, "operation_key", maximum=128)
        title = _form_text(form, "title", maximum=180)
        description = _form_text(form, "description", maximum=1200)
        region = _form_text(form, "coarse_region", maximum=180)

        def _publish() -> tuple[Listing, PageNotice | None]:
            listing = port.get_listing()
            if not listing.has_mandate:
                raise HTTPException(
                    status_code=409,
                    detail="Request a provider mandate before publishing an offer",
                )
            body = {
                "title": title,
                "description": description,
                "region_coarse": region,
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
            notice = _page_notice(operation) if operation is not None else None
            return port.get_listing(), notice

        listing, notice = await run_in_threadpool(_publish)
        return render(
            request,
            "listing.html",
            {"listing": listing, "notice": notice, "approval": None, "active_nav": "listings"},
        )

    @app.get("/calendar", include_in_schema=False)
    async def calendar(request: Request) -> Response:
        calendar_view = await run_in_threadpool(port.get_calendar)
        return render(request, "calendar.html", {"calendar": calendar_view, "active_nav": "calendar"})

    @app.get("/stays", include_in_schema=False)
    async def stays(request: Request) -> Response:
        context = await run_in_threadpool(_feed_context)
        return render(request, "stays.html", {**context, "notice": None, "oob": False})

    @app.get("/stays/feed", include_in_schema=False)
    async def stay_feed(request: Request, cursor: str | None = None) -> Response:
        def _load() -> dict[str, Any] | None:
            if cursor is not None:
                updates = port.get_events(cursor)
                if not updates.events:
                    return None
            return _feed_context()

        context = await run_in_threadpool(_load)
        if context is None:
            return Response(status_code=204)
        return render(request, "_feed.html", context)

    @app.post("/stays/{operation_id}/reconcile", include_in_schema=False)
    async def reconcile(request: Request, operation_id: str) -> Response:
        await require_csrf(request)
        form = await request.form()
        key = _form_text(form, "operation_key", maximum=128)
        operation = await run_in_threadpool(port.reconcile_operation, operation_id, operation_key=key)
        context = await run_in_threadpool(_feed_context)
        return _render_mutation(request, _page_notice(operation), context)

    @app.post("/stays/{operation_id}/quote", include_in_schema=False)
    async def issue_quote(request: Request, operation_id: str) -> Response:
        del operation_id
        await require_csrf(request)
        form = await request.form()
        episode_id = _form_text(form, "episode_id", maximum=200)
        recipient = _form_text(form, "recipient_authority_id", maximum=200)
        expires_at = _optional_form_text(form, "valid_expires_at", maximum=40)
        key = _form_text(form, "operation_key", maximum=128)

        def _quote() -> Operation:
            _reply_event("request.quote", episode_id, recipient)
            listing = port.get_listing()
            if listing.term_cid is None or listing.terms_draft is None:
                raise HTTPException(status_code=409, detail="Publish the offer before issuing a quote")
            return port.submit_draft(
                DraftIntent(
                    action_kind="QUOTE_OFFER",
                    term_cid=listing.term_cid,
                    in_reply_to=episode_id,
                    app_terms=listing.terms_draft.app_terms,
                    recipient_authority_id=recipient,
                    expires_at=expires_at,
                ),
                operation_key=key,
            )

        operation = await run_in_threadpool(_quote)
        context = await run_in_threadpool(_feed_context)
        return _render_mutation(request, _page_notice(operation), context)

    @app.post("/stays/{operation_id}/access", include_in_schema=False)
    async def send_access(request: Request, operation_id: str) -> Response:
        del operation_id
        await require_csrf(request)
        form = await request.form()
        recipient = _form_text(form, "recipient_authority_id", maximum=200)
        sealed = SealedDeliveryRequest(
            recipient_authority_id=recipient,
            term_cid=_form_text(form, "term_cid", maximum=300),
            in_reply_to=_optional_form_text(form, "episode_id", maximum=200),
            plaintext=_form_text(form, "access_code", maximum=80),
            valid_not_before=_optional_form_text(form, "valid_not_before", maximum=40),
            valid_expires_at=_optional_form_text(form, "valid_expires_at", maximum=40),
        )
        key = _form_text(form, "operation_key", maximum=128)
        def _send() -> Operation:
            acceptance = _reply_event("notice.acceptance", sealed.in_reply_to, recipient)
            if acceptance and acceptance.term_cid != sealed.term_cid:
                raise HTTPException(status_code=409, detail="The acceptance names another stay")
            return port.seal_delivery(sealed, operation_key=key)

        operation = await run_in_threadpool(_send)
        context = await run_in_threadpool(_feed_context)
        return _render_mutation(
            request,
            _page_notice(operation, kind="sealed", recipient=recipient),
            context,
        )

    @app.post("/stays/{operation_id}/observation", include_in_schema=False)
    async def co_sign_observation(request: Request, operation_id: str) -> Response:
        del operation_id
        await require_csrf(request)
        form = await request.form()
        # The summary is confirmed by the person; term-bound drafts send no app_terms (ruling 23).
        _form_text(form, "observation_summary", maximum=1200)
        _optional_form_text(form, "observation_slot", maximum=200)
        _optional_form_text(form, "app_schema_cid", maximum=300)
        episode_id = _optional_form_text(form, "episode_id", maximum=200)
        recipient = _form_text(form, "recipient_authority_id", maximum=200)
        expires_at = _optional_form_text(form, "valid_expires_at", maximum=40)
        key = _form_text(form, "operation_key", maximum=128)

        def _observe() -> Operation:
            observation = _reply_event("request.observation", episode_id, recipient)
            term_cid = observation.term_cid if observation else port.get_listing().term_cid
            if term_cid is None:
                raise HTTPException(status_code=409, detail="The offer has no terms reference")
            return port.submit_draft(
                DraftIntent(
                    action_kind="OBSERVE",
                    term_cid=term_cid,
                    in_reply_to=episode_id,
                    app_terms=None,
                    recipient_authority_id=recipient,
                    expires_at=expires_at,
                ),
                operation_key=key,
            )

        operation = await run_in_threadpool(_observe)
        context = await run_in_threadpool(_feed_context)
        return _render_mutation(
            request,
            _page_notice(operation, kind="observe", recipient=recipient),
            context,
        )

    @app.post("/stays/h4/refund", include_in_schema=False)
    async def refund_slice(request: Request) -> Response:
        await require_csrf(request)
        if not isinstance(port, SdkHostDataPort):
            raise HTTPException(status_code=409, detail="Connect your node to confirm a refund")
        form = await request.form()
        operation = await run_in_threadpool(
            port.refund_frozen_slice,
            _form_text(form, "term_cid", maximum=200),
            _form_text(form, "slice_id", maximum=128),
            operation_key=_form_text(form, "operation_key", maximum=128),
        )
        context = await run_in_threadpool(_feed_context)
        return _render_mutation(request, _page_notice(operation), context)

    @app.post("/stays/{operation_id}/release", include_in_schema=False)
    async def release_hold(request: Request, operation_id: str) -> Response:
        del operation_id
        await require_csrf(request)
        form = await request.form()
        episode_id = _optional_form_text(form, "episode_id", maximum=200)
        recipient = _form_text(form, "recipient_authority_id", maximum=200)
        expires_at = _optional_form_text(form, "valid_expires_at", maximum=40)
        key = _form_text(form, "operation_key", maximum=128)

        def _release() -> Operation:
            listing = port.get_listing()
            if listing.term_cid is None or listing.terms_draft is None:
                raise HTTPException(status_code=409, detail="The offer has no terms reference")
            return port.submit_draft(
                DraftIntent(
                    action_kind="HOLD_RELEASE",
                    term_cid=listing.term_cid,
                    in_reply_to=episode_id,
                    app_terms=None,
                    recipient_authority_id=recipient,
                    expires_at=expires_at,
                ),
                operation_key=key,
            )

        operation = await run_in_threadpool(_release)
        context = await run_in_threadpool(_feed_context)
        return _render_mutation(
            request,
            _page_notice(operation, kind="release", recipient=recipient),
            context,
        )

    def _modules(request: Request, result: Operation | None = None) -> Response:
        module = port.module_status() if isinstance(port, SdkHostDataPort) else ModuleStatus()
        listing = port.get_listing()
        lines = listing.terms_draft.protocol_terms.holds if listing.terms_draft else ()
        return render(request, "modules.html", {
            "active_nav": "modules", "module": module,
            "notice": _page_notice(result) if result else None,
            "listing": listing, "selected": lines[0].hold_id if len(lines) == 1 else None,
        })

    @app.get("/modules", include_in_schema=False)
    def modules(request: Request) -> Response:
        return _modules(request)

    @app.post("/modules/{action}", include_in_schema=False)
    async def module_action(request: Request, action: str) -> Response:
        await require_csrf(request)
        key = _form_text(await request.form(), "operation_key", maximum=90)
        if not isinstance(port, SdkHostDataPort):
            raise HTTPException(status_code=409, detail="Module actions need a connected node")
        result = await run_in_threadpool(port.module_action, action, operation_key=key)
        return await run_in_threadpool(_modules, request, result)

    @app.get("/earnings", include_in_schema=False)
    async def earnings(request: Request) -> Response:
        earnings_view = await run_in_threadpool(port.get_earnings)
        return render(request, "earnings.html", {"earnings": earnings_view, "active_nav": "earnings"})

    return app
