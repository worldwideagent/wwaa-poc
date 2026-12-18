"""FastAPI routes and server-rendered views for the OpenStay host Act 1 UI."""

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from .fixture import InMemoryHostDataPort
from .ids import operation_key
from .models import (
    AppTerms,
    Decision,
    DisplayAmount,
    DraftIntent,
    Event,
    HoldView,
    Listing,
    Operation,
    OperationStage,
    PageNotice,
    SealedDeliveryRequest,
    TermsDraft,
    event_label,
)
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
}

_RELEASE_NOT_SETTLED = "The stay hold is not settled yet"
_RELEASE_NOT_OPEN = "The refundable hold is not open"
_RELEASE_ALREADY = "The refundable hold is already released"
_RELEASE_NO_GUEST = "No accepted quote names the guest"
_RELEASE_UNPUBLISHED = "Publish the offer before releasing a hold"
_RELEASE_NO_LINE = "The pinned terms have no refundable hold."

_LEDGER_ISSUER = "ledger-sequencer"
_CONFIRMED_STAGES = frozenset({OperationStage.CONFIRMED.value, OperationStage.SETTLED.value})
_FINAL_HOLD_STATES = frozenset({"OPEN", "FROZEN", "SETTLED", "RELEASED"})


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
    elif kind == "observe" and allowed:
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
class EventRow:
    """One feed event prepared for the stay inbox."""

    event: Event
    operation: Operation | None
    label: str
    provenance: str
    booking_paid: DisplayAmount | None
    settlement_payee: DisplayAmount | None
    settlement_demurrage: DisplayAmount | None
    state_word: str | None
    quote_form: bool
    observation_form: bool
    sealed_form: bool
    observation_slot: str


@dataclass(frozen=True, slots=True)
class StayCard:
    """Events that share one accepted term."""

    term_cid: str
    title: str
    guest: str
    locked: DisplayAmount | None
    events: tuple[EventRow, ...]
    access_event_id: str | None
    access_episode_id: str
    access_recipient: str
    access_sent: bool = False
    access_another: bool = False


@dataclass(frozen=True, slots=True)
class ReleaseForm:
    """The single payee release draft. It carries no hold id and no app terms."""

    recipient: str
    episode_id: str
    term_cid: str


def _figure(event: Event, label: str) -> DisplayAmount | None:
    for figure in event.display_amounts:
        if figure.label == label:
            return figure.amount
    return None


def _payload_state(event: Event) -> str | None:
    state = event.payload.get("state")
    if isinstance(state, str) and state:
        return state
    return None


def _provenance(event: Event, account_id: str | None) -> str:
    sender = event.sender_authority_id or event.counterparty_authority_id
    if sender == _LEDGER_ISSUER:
        return "from ledger, verified"
    if sender is None or (account_id is not None and sender == account_id):
        return "your node"
    status = "verified" if event.verified else "unverified"
    return f"from {sender}, {status}"


def _observation_slot(event: Event, listing: Listing) -> str:
    slot = event.payload.get("slot")
    if isinstance(slot, str) and slot:
        return slot
    draft = listing.terms_draft
    if draft is None or not draft.protocol_terms.observation_slots:
        return ""
    return draft.protocol_terms.observation_slots[0]


def _event_row(
    event: Event,
    operation: Operation | None,
    listing: Listing,
    account_id: str | None,
    *,
    fixture_mode: bool,
) -> EventRow:
    state = _payload_state(event)
    locked = _figure(event, "Locked total")
    payee = _figure(event, "Stay settlement to Alex")
    demurrage = _figure(event, "Demurrage to commons")
    return EventRow(
        event=event,
        operation=operation,
        label=event_label(event.kind),
        provenance=_provenance(event, account_id),
        booking_paid=locked if state == "OPEN" and locked is not None else None,
        settlement_payee=payee if state == "SETTLED" else None,
        settlement_demurrage=demurrage if state == "SETTLED" else None,
        state_word=state,
        quote_form=event.kind == "request.quote",
        observation_form=event.kind == "request.observation",
        sealed_form=fixture_mode and event.kind == "sealed.received" and listing.terms_draft is not None,
        observation_slot=_observation_slot(event, listing),
    )


def _payload_text(event: Event, key: str) -> str | None:
    value = event.payload.get(key)
    return value if isinstance(value, str) and value else None


def _confirmed_action(event: Event, operation: Operation | None, action_kind: str) -> bool:
    """True when this operation update is a confirmed, non-denied action of one kind."""
    if event.kind != "operation.updated" or _payload_text(event, "action_kind") != action_kind:
        return False
    stage = _payload_text(event, "stage")
    if stage is None and operation is not None:
        stage = operation.stage.value
    decision = _payload_text(event, "decision")
    if decision is None and operation is not None:
        decision = operation.decision.value
    return stage in _CONFIRMED_STAGES and decision != Decision.DENY.value


def _term_allows_another_delivery(
    term_cid: str,
    holds: tuple[HoldView, ...],
    events: tuple[Event, ...],
) -> bool:
    """A second sealed delivery is signed only while a hold for the term is finalized."""
    if any(hold.term_cid == term_cid and hold.state in _FINAL_HOLD_STATES for hold in holds):
        return True
    for event in events:
        if event.kind != "hold.updated" or event.term_cid != term_cid:
            continue
        if _payload_text(event, "state") in _FINAL_HOLD_STATES:
            return True
    return False


def _stay_title(listing: Listing, term_cid: str) -> str:
    if listing.term_cid == term_cid and listing.title:
        return listing.title
    return "Stay"


def _locked_total(rows: tuple[EventRow, ...], listing: Listing, term_cid: str) -> DisplayAmount | None:
    for row in rows:
        if row.booking_paid is not None:
            return row.booking_paid
    if listing.term_cid == term_cid:
        return listing.all_in_total
    return None


def _release_panel(
    listing: Listing,
    holds: tuple[HoldView, ...],
    acceptance: Event | None,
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
    if settle_row is None or settle_row.state != "SETTLED":
        return None, _RELEASE_NOT_SETTLED
    if release_row is None or release_row.state != "OPEN":
        if release_row is not None and release_row.state == "RELEASED":
            return None, _RELEASE_ALREADY
        return None, _RELEASE_NOT_OPEN
    return (
        ReleaseForm(
            recipient=acceptance.counterparty_authority_id,
            episode_id=acceptance.episode_id or "",
            term_cid=listing.term_cid,
        ),
        None,
    )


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
    fixture_mode = isinstance(port, InMemoryHostDataPort)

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

    def _feed_context() -> dict[str, Any]:
        feed = port.get_events()
        listing = port.get_listing()
        holds = port.list_holds()
        account_id = _account_id()
        prepared: list[EventRow] = []
        acceptances: dict[str, Event] = {}
        for event in feed.events:
            prepared.append(
                _event_row(
                    event,
                    _operation_for(event),
                    listing,
                    account_id,
                    fixture_mode=fixture_mode,
                )
            )
            if event.kind == "notice.acceptance" and event.term_cid and event.term_cid not in acceptances:
                acceptances[event.term_cid] = event
        grouped: dict[str, list[EventRow]] = {term_cid: [] for term_cid in acceptances}
        loose: list[EventRow] = []
        for row in prepared:
            term_cid = row.event.term_cid
            if term_cid and term_cid in grouped:
                grouped[term_cid].append(row)
            else:
                loose.append(row)
        stays: list[StayCard] = []
        for term_cid, acceptance in acceptances.items():
            rows = tuple(grouped.get(term_cid, ()))
            guest = acceptance.counterparty_authority_id or "unknown"
            sent = any(_confirmed_action(row.event, row.operation, "DELIVER_SEALED") for row in rows)
            stays.append(
                StayCard(
                    term_cid=term_cid,
                    title=_stay_title(listing, term_cid),
                    guest=guest,
                    locked=_locked_total(rows, listing, term_cid),
                    events=rows,
                    access_event_id=acceptance.event_id,
                    access_episode_id=acceptance.episode_id or "",
                    access_recipient=guest if guest != "unknown" else "",
                    access_sent=sent,
                    access_another=sent and _term_allows_another_delivery(term_cid, holds, feed.events),
                )
            )
        release_form, release_reason = _release_panel(
            listing,
            holds,
            acceptances.get(listing.term_cid) if listing.term_cid else None,
        )
        return {
            "stays": stays,
            "loose": loose,
            "next_cursor": feed.next_cursor,
            "listing": listing,
            "release_form": release_form,
            "release_reason": release_reason,
            "active_nav": "stays",
        }

    def _render_mutation(request: Request, notice: PageNotice | None, context: Mapping[str, Any]) -> Response:
        hx = request.headers.get("hx-request") == "true"
        values = {**context, "notice": notice, "oob": hx}
        if hx:
            return render(request, "_mutation.html", values)
        return render(request, "stays.html", values)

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

        def _load() -> tuple[Listing, object]:
            approval = port.request_provider_mandate(operation_key=key)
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
        operation = await run_in_threadpool(port.seal_delivery, sealed, operation_key=key)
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
            listing = port.get_listing()
            if listing.term_cid is None or listing.terms_draft is None:
                raise HTTPException(status_code=409, detail="The offer has no terms reference")
            return port.submit_draft(
                DraftIntent(
                    action_kind="OBSERVE",
                    term_cid=listing.term_cid,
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

    @app.get("/modules", include_in_schema=False)
    async def modules(request: Request) -> Response:
        return render(request, "modules.html", {"active_nav": "modules"})

    @app.get("/earnings", include_in_schema=False)
    async def earnings(request: Request) -> Response:
        earnings_view = await run_in_threadpool(port.get_earnings)
        return render(request, "earnings.html", {"earnings": earnings_view, "active_nav": "earnings"})

    return app
