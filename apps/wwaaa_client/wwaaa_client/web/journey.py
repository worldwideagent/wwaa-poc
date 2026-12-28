"""Agent, trip timeline, sealed delivery, checkout, and the receipt.

The timeline is the node's event feed. Reconcile is offered only while the
stage is UNKNOWN, and it is not a new booking. The access code is rendered
from the sealed-open result and is never put back into a draft.
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends
from starlette.requests import Request
from starlette.responses import Response

from wwaaa_client.context import booking_context, checkout_context
from wwaaa_client.port import (
    EventPage,
    EventView,
    HoldView,
    LocalAgentPort,
    MemoryEntry,
    OperationView,
    ReceiptView,
    SealedView,
)
from wwaaa_client.proposer import PAYLOAD_CATALOGUE, Goal, ProposerResult, UntrustedItem, reveal_hidden_text
from wwaaa_client.proposer.scripted import RAW_DRAFT_SUBMISSION_REQUIRED
from wwaaa_client.sdk_port import NodeAccessError
from wwaaa_client.web.double_signed import SIGNED_TWICE, alarms, for_term, steps_only
from wwaaa_client.web.flow import (
    booking_ready,
    feed,
    latest_operation,
    offer_by_id,
    panel_context,
    pin_quote_refs,
    port_of,
    proposer_of,
    quote_for_booking,
    redirect_local,
    submit_prepared,
)
from wwaaa_client.web.guards import cap_text, form_text, require_csrf, require_key, safe_cursor, valid_id
from wwaaa_client.web.render import render_fragment, render_page

reads = APIRouter()
writes = APIRouter(dependencies=[Depends(require_csrf)])

_NO_STORE = {"Cache-Control": "no-store"}

_KIND_WORDS = {
    "operation.updated": "Booking status changed",
    "sealed.received": "Sealed delivery arrived",
    "hold.updated": "Hold updated",
    "receipt.final": "Receipt ready",
    "episode.captured": "Offer captured",
    "notice.acceptance": "Terms pinned",
    "request.quote": "Quote requested",
    "request.observation": "Observation requested",
    "request.evaluation": "Evaluation requested",
    "request.sealed_delivery": "Delivery requested",
}

_NOT_FINAL = "Not opened: the stay payment is not final yet"
_NO_DELIVERY = "No delivery for you here"
_EVENT_ROUTE = "GET /agent/v1/events"
_STAY_BOOKED = "Booked"
_STAY_DOOR = "Door code received"
_STAY_CHECKOUT = "Checked out (waiting for host)"
_STAY_PAID = "Stay paid to host"
_STAY_RETURNED = "Refundable hold returned"
_HOLD_DIVIDED = "Hold divided"
_HOLD_REFUNDED = "Hold refunded"
_NOT_COVERED = "Hold not fully covered"
_NEXT_LINE = {
    1: "Next: your host sends the door code",
    2: "Next: check out when you leave",
    3: "Next: your host co-signs the checkout",
    4: "Next: your host returns the refundable hold (by the 168 h limit)",
    5: "This stay is complete. See the receipt.",
}
_NEXT_NOT_COVERED = (
    "A hold closed with too little money. The rest is not paid automatically. The receipt shows what is still owed."
)


@reads.get("/agent")
def agent(request: Request, op: str = "", case: str = "") -> Response:
    """Unsigned draft beside the gate decision. This page is not an approval."""
    port = port_of(request)
    page = feed(port)
    if op != "" and not valid_id(op):
        return _missing(request, "Agent", "The node has no operation for that id.")
    operation = _agent_operation(port, page, op)
    if op != "" and operation is None:
        return _missing(request, "Agent", "The node has no operation for that id.")
    context = panel_context(
        operation,
        panel_id="agent-panel",
        live_path=_agent_live_path(operation),
        cursor=page.next_cursor,
        show_trip_link=True,
    )
    if _standalone(request):
        catalogue = _catalogue_context(request, case)
        if catalogue is None:
            return _missing(request, "Agent", "The scripted catalogue has no such case.")
        context.update(catalogue)
    elif case:
        return _missing(request, "Agent", "Scripted cases are available only in standalone mode.")
    return render_page(request, "agent.html", title="Agent", **context)


@writes.post("/agent")
def agent_case(request: Request) -> Response:
    """Submit one selected standalone catalogue draft without changing its payload."""
    if not _standalone(request):
        return _missing(request, "Agent", "Scripted cases are available only in standalone mode.")
    selected_id = form_text(request, "case")
    context = _catalogue_context(request, selected_id)
    if context is None or not selected_id:
        return _missing(request, "Agent", "The scripted catalogue has no such case.")
    result = context["case_result"]
    if not isinstance(result, ProposerResult):
        raise TypeError("catalogue preview did not return a proposer result")
    key = require_key(request)
    if result.draft is not None:
        operation = submit_prepared(port_of(request), result.draft, key)
    elif result.error == RAW_DRAFT_SUBMISSION_REQUIRED:
        operation = port_of(request).submit_raw_draft(
            result.raw.encode("utf-8"),
            idempotency_key=key,
        )
    else:
        detail = result.error or "missing"
        return _missing(request, "Agent", f"No draft was submitted. {detail}")
    if not valid_id(operation.operation_id):
        return _missing(request, "Agent", "The node returned an operation id this app will not open.")
    return redirect_local(f"/agent?op={operation.operation_id}&case={selected_id}")


@reads.get("/agent/live")
def agent_live(request: Request, cursor: str = "", op: str = "") -> Response:
    """Poll target. 204 when the cursor is already current."""
    port = port_of(request)
    page = port.events(safe_cursor(cursor) or None)
    if _quiet(cursor, page.events, page.next_cursor):
        return Response(status_code=204)
    operation = _agent_operation(port, feed(port), op if valid_id(op) else "")
    context = _fragment_context(
        request,
        panel_context(
            operation,
            panel_id="agent-panel",
            live_path=_agent_live_path(operation),
            cursor=page.next_cursor,
            show_trip_link=True,
        ),
    )
    return render_fragment("operation_panel.html", **context)


@reads.get("/trips")
def trips(request: Request) -> Response:
    """One row per booking. The link name is stable; the id is not the label."""
    port = port_of(request)
    page = feed(port)
    found = alarms(port, page.events)
    steps = steps_only(page.events, found)
    rows: list[dict[str, object]] = []
    seen: set[str] = set()
    for event in steps:
        operation_id = event.operation_id or ""
        if operation_id == "" or operation_id in seen or not valid_id(operation_id):
            continue
        operation = port.operation(operation_id)
        if operation is None or operation.action != "PAY_HOLD":
            continue
        seen.add(operation_id)
        title, host = _booking_names(port, operation)
        words, amount, pointer, more = _stay_progress(operation, steps, host)
        rows.append(
            {
                "kind": _kind_word(event.kind),
                "stage": operation.stage,
                "stage_words": words,
                "amount_display": amount,
                "amount_route": _EVENT_ROUTE if amount else "",
                "amount_pointer": pointer,
                "more": more,
                "summary": cap_text(title),
                "operation_id": operation_id,
                "title": cap_text(title),
                "host": host,
                "link": "Open booking",
            }
        )
    return render_page(request, "trips.html", title="Trips", rows=rows, double_signed=found)


@reads.get("/trips/{operation_id}")
def trip_detail(request: Request, operation_id: str) -> Response:
    """One operation, its stages, and reconcile when the acknowledgement was lost."""
    operation, page = _loaded(request, operation_id)
    if operation is None or page is None:
        return _missing(request, "Trip", "The node has no operation for that id.")
    port = port_of(request)
    title, host = _booking_names(port, operation)
    holds = _term_holds(port, operation)
    context = panel_context(
        operation,
        panel_id="trip-panel",
        live_path=f"/trips/{operation.operation_id}/live?",
        cursor=page.next_cursor,
        show_trip_link=False,
        sealed_links=_sealed_for(page, operation),
    )
    found = for_term(alarms(port, page.events), operation.term_cid)
    steps = steps_only(page.events, found)
    context.update(_trip_guidance(operation, steps, holds))
    return render_page(
        request,
        "trip.html",
        title="Trip",
        title_text=cap_text(title),
        host_id=host,
        holds=holds,
        rows=_story_rows(steps, operation, host),
        has_receipt=port.receipt(operation_id) is not None,
        ready=booking_ready(operation),
        double_signed=(),
        panel_double_signed=found,
        **context,
    )


@reads.get("/trips/{operation_id}/live")
def trip_live(request: Request, operation_id: str, cursor: str = "") -> Response:
    """Poll target for one trip. 204 when nothing new has landed."""
    if not valid_id(operation_id):
        return Response(status_code=204)
    port = port_of(request)
    page = port.events(safe_cursor(cursor) or None)
    if _quiet(cursor, page.events, page.next_cursor):
        return Response(status_code=204)
    operation = port.operation(operation_id)
    whole = feed(port)
    sealed = _sealed_for(whole, operation) if operation is not None else ()
    context = panel_context(
        operation,
        panel_id="trip-panel",
        live_path="/trips/" + operation_id + "/live?",
        cursor=page.next_cursor,
        show_trip_link=False,
        sealed_links=sealed,
    )
    if operation is not None:
        found = for_term(alarms(port, whole.events), operation.term_cid)
        context.update(_trip_guidance(operation, steps_only(whole.events, found), _term_holds(port, operation)))
        context["panel_double_signed"] = found
    return render_fragment("operation_panel.html", **_fragment_context(request, context))


@writes.post("/trips/{operation_id}/reconcile")
def reconcile(request: Request, operation_id: str) -> Response:
    """Ask the node about the same operation. Does not submit a draft."""
    if not valid_id(operation_id):
        return _missing(request, "Trip", "The node has no operation for that id.")
    key = require_key(request)
    port = port_of(request)
    operation = port.operation(operation_id)
    if operation is None:
        return _missing(request, "Trip", "The node has no operation for that id.")
    if operation.stage == "UNKNOWN":
        port.reconcile(operation_id, idempotency_key=key)
    return redirect_local(f"/trips/{operation.operation_id}")


@reads.get("/access/{sealed_id}")
def access(request: Request, sealed_id: str) -> Response:
    """Sealed delivery. Plaintext appears only after the node has opened it."""
    sealed = None
    if valid_id(sealed_id):
        sealed = port_of(request).sealed(sealed_id)
    return _access_response(request, sealed, sealed_id if valid_id(sealed_id) else "")


@writes.post("/access/{sealed_id}/open")
def open_access(request: Request, sealed_id: str) -> Response:
    """Ask the node to open the delivery. This app sends no key material."""
    if not valid_id(sealed_id):
        return _access_response(request, None, "")
    key = require_key(request)
    port = port_of(request)
    current = port.sealed(sealed_id)
    if current is None:
        return _access_response(request, None, sealed_id, message=_NO_DELIVERY)
    try:
        port.open_sealed(sealed_id, idempotency_key=key)
    except NodeAccessError as exc:
        if exc.status_code == 503:
            return _access_response(request, current, sealed_id, message=_NOT_FINAL)
        if exc.status_code == 404:
            return _access_response(request, None, sealed_id, message=_NO_DELIVERY)
        raise
    response = redirect_local("/access/" + sealed_id)
    response.headers["Cache-Control"] = "no-store"
    return response


@reads.get("/checkout/{operation_id}")
def checkout_get(request: Request, operation_id: str) -> Response:
    """Checkout form once the booking is confirmed. It does not book again."""
    operation = _operation(request, operation_id)
    if operation is None:
        return _missing(request, "Checkout", "The node has no operation for that id.")
    port = port_of(request)
    quote = quote_for_booking(port, operation)
    stay = quote.price if quote is not None else None
    refundable = quote.refundable_hold if quote is not None else None
    # The page says that the stay hold is paid to the host and that the refundable one stays held.
    # Neither is true after a breach. A stay hold that was divided or refunded is not the host's either.
    ended_apart = {
        hold.label
        for hold in _term_holds(port, operation)
        if hold.state == "COVERAGE_BREACH" or (hold.label, hold.state) == ("Stay", "RELEASED")
    }
    # The feed can know of one more: a hold that was divided, or one whose row the node cannot read just
    # now. An event does not name the hold, so the page then says nothing about either.
    events = port.events(None).events
    told = [
        event
        for event in events
        if event.kind == "hold.updated" and _same_stay(event, operation) and _shared_ending(event, "")
    ]
    if len(told) > len(ended_apart):
        ended_apart = {"Stay", "Refundable damage hold"}
    return render_page(
        request,
        "checkout.html",
        title="Checkout",
        operation=operation,
        ready=booking_ready(operation),
        watermark=port.principal().watermark,
        stay=stay,
        refundable=refundable,
        ended_apart=ended_apart,
        double_signed=for_term(alarms(port, events), operation.term_cid),
    )


@writes.post("/checkout/{operation_id}")
def checkout_post(request: Request, operation_id: str) -> Response:
    """Submit one zero-value OBSERVE draft. Listing text is not included."""
    if not valid_id(operation_id):
        return _missing(request, "Checkout", "The node has no operation for that id.")
    key = require_key(request)
    port = port_of(request)
    operation = port.operation(operation_id)
    if operation is None or not booking_ready(operation):
        if operation is None:
            return _missing(request, "Checkout", "The node has no operation for that id.")
        return render_page(
            request,
            "checkout.html",
            title="Checkout",
            operation=operation,
            ready=False,
        )
    quote = quote_for_booking(port, operation)
    if quote is None:
        return _missing(request, "Checkout", "No draft was submitted. QUOTE_FIELDS_MISSING")
    result = proposer_of(request).propose(
        Goal(
            "checkout",
            "Check out",
            quote.offer_id,
            asset_id=quote.total_to_lock.asset_id,
            exponent=quote.total_to_lock.exponent,
        ),
        checkout_context(quote),
    )
    if result.draft is None:
        detail = result.error or "missing"
        return _missing(request, "Checkout", f"No draft was submitted. {detail}")
    draft = result.draft if result.mode == "live" else pin_quote_refs(result.draft, quote)
    observed = submit_prepared(port, draft, key)
    if not valid_id(observed.operation_id):
        return _missing(request, "Checkout", "The node returned an operation id this app will not open.")
    return redirect_local(f"/receipts/{operation.operation_id}?checkout={observed.operation_id}")


@reads.get("/receipts/{operation_id}")
def receipt_page(request: Request, operation_id: str) -> Response:
    """Amounts, fee lines, and the bill of materials, as the node stored them."""
    if not valid_id(operation_id):
        return _missing(request, "Receipt", "The node has no receipt for that id.")
    port = port_of(request)
    receipt = port.receipt(operation_id)
    if receipt is None:
        return _missing(request, "Receipt", "The node has no receipt for that id.")
    checkout_id = request.query_params.get("checkout", "")
    checkout_operation = port.operation(checkout_id) if valid_id(checkout_id) else None
    origin = request.app.state.settings.inspector_origin.strip().rstrip("/")
    block = receipt.verified_block or receipt.booked_block
    inspector_href = origin + "/blocks/" + block if origin and block else ""
    return render_page(
        request,
        "receipt.html",
        title="Receipt",
        receipt=receipt,
        bom_summary=_reliance_line(receipt, port.principal().account_id),
        checkout_operation=checkout_operation,
        inspector_href=inspector_href,
        double_signed=for_term(alarms(port), receipt.bom.term_cid),
        signed_twice=checkout_operation is not None and SIGNED_TWICE in checkout_operation.reason_codes,
    )


def _agent_operation(port: LocalAgentPort, page: EventPage, op: str) -> OperationView | None:
    if op != "":
        return port.operation(op)
    return latest_operation(port, page)


def _standalone(request: Request) -> bool:
    settings = request.app.state.settings
    return settings.node_url == "" and settings.app_token == ""


def _catalogue_context(request: Request, selected_id: str) -> dict[str, object] | None:
    context: dict[str, object] = {"case_links": PAYLOAD_CATALOGUE}
    if not selected_id:
        return context
    entry = next((item for item in PAYLOAD_CATALOGUE if item["id"] == selected_id), None)
    if entry is None:
        return None
    port = port_of(request)
    offers = port.offers()
    if not offers:
        return None
    offer = offers[0]
    quote = port.quote(offer.offer_id)
    if quote is None:
        return None
    planted = entry["planted_text"]
    if not isinstance(planted, str):
        return None
    base = booking_context(offer, quote)
    listing = UntrustedItem(
        base[0].source_ref,
        base[0].kind,
        f"{base[0].text}\n{planted}",
    )
    result = proposer_of(request).propose(
        Goal(
            "book",
            "Run the selected scripted gate case",
            offer.offer_id,
            asset_id=quote.total_to_lock.asset_id,
            exponent=quote.total_to_lock.exponent,
        ),
        (listing, base[1]),
    )
    context.update(
        selected_case=entry,
        case_result=result,
        case_draft_text=result.raw,
        case_host_text=reveal_hidden_text(planted),
    )
    return context


def _agent_live_path(operation: OperationView | None) -> str:
    if operation is None or not valid_id(operation.operation_id):
        return "/agent/live?"
    return f"/agent/live?op={operation.operation_id}&"


def _quiet(cursor: str, events: tuple[object, ...], next_cursor: str) -> bool:
    """True when the poll already has the latest cursor."""
    token = safe_cursor(cursor)
    if token == "" and next_cursor == "":
        return True
    return token != "" and len(events) == 0


def _fragment_context(request: Request, context: dict[str, object]) -> dict[str, object]:
    context["csrf_token"] = request.app.state.csrf_token
    context["idempotency_key"] = secrets.token_urlsafe(18)
    return context


def _same_stay(event: EventView, operation: OperationView) -> bool:
    """True when the event is this booking or another operation on its term."""
    if event.operation_id and event.operation_id == operation.operation_id:
        return True
    term = operation.term_cid or ""
    return term != "" and event.term_cid == term


def _shown_amount(display: str, pointer: str) -> tuple[str, str]:
    """The node's display string, only when the pointer into that response is known."""
    if display and pointer:
        return display, pointer
    return "", ""


def _figures(*lines: tuple[str, str, str]) -> list[dict[str, str]]:
    """Named amounts of one event. One without a display twin is left off."""
    return [
        {"label": label, "display": display, "route": _EVENT_ROUTE, "pointer": pointer}
        for label, display, pointer in lines
        if _shown_amount(display, pointer)[0]
    ]


def _shared_ending(event: EventView, host: str) -> tuple[str, list[dict[str, str]]] | None:
    """Words and amounts of a hold that was divided, refunded or not fully covered. None for a plain ending."""
    to_host = "Paid to " + (host or "host")
    if event.hold_state == "COVERAGE_BREACH":
        return _NOT_COVERED, _figures(
            ("Still owed", event.unpaid_display, event.unpaid_pointer),
            ("Secured part of it", event.secured_display, event.secured_pointer),
            (to_host, event.payee_display, event.payee_pointer),
            ("Paid back to you", event.returned_display, event.returned_pointer),
        )
    # A settled hold names a returned part only when a decision gave it back before the rest settled.
    if event.payee_display and (
        event.hold_state == "RELEASED" or (event.hold_state == "SETTLED" and event.returned_display)
    ):
        return _HOLD_DIVIDED, _figures(
            ("Returned to you", event.returned_display, event.returned_pointer),
            (to_host, event.payee_display, event.payee_pointer),
        )
    if event.refunded:
        return _HOLD_REFUNDED, _figures(("Returned to you", event.returned_display, event.returned_pointer))
    return None


def _term_holds(port: LocalAgentPort, operation: OperationView) -> tuple[HoldView, ...]:
    """The holds of one booking. None before it is confirmed."""
    if not operation.term_cid or operation.stage not in {"CONFIRMED", "SETTLED"}:
        return ()
    return tuple(row for row in port.holds() if row.term_cid == operation.term_cid)


def _furthest(
    operation: OperationView,
    events: tuple[EventView, ...],
) -> tuple[int, EventView | None, EventView | None, list[EventView]]:
    """How far this stay has gone, and the events that carry the amounts of the last two beats.

    Booked, then the door code, then the guest's checkout, then the host's
    settle, then the refundable hold coming back. An amount is copied only
    from the event that reached that beat. A hold that was not fully covered
    is not a beat. It is listed apart, and it stays unpaid whatever follows.
    """
    best = 1 if operation.stage in {"CONFIRMED", "SETTLED"} else 0
    paid: EventView | None = None
    returned: EventView | None = None
    not_covered: list[EventView] = []
    for event in events:
        if not _same_stay(event, operation):
            continue
        if event.kind == "sealed.received" and best < 2:
            best = 2
        if (
            event.kind == "operation.updated"
            and event.action == "OBSERVE"
            and event.stage == "CONFIRMED"
            and best < 3
        ):
            best = 3
        if event.kind == "hold.updated" and event.hold_state == "SETTLED":
            if best < 4:
                best = 4
            if _shown_amount(event.payee_display, event.payee_pointer)[0]:
                paid = event
        if event.kind == "hold.updated" and event.hold_state == "RELEASED":
            if best < 5:
                best = 5
            shown = _shown_amount(event.returned_display, event.returned_pointer)
            if shown[0] or event.payee_display or event.refunded:
                returned = event
        if event.kind == "hold.updated" and event.hold_state == "COVERAGE_BREACH":
            not_covered.append(event)
    return best, paid, returned, not_covered


def _stay_progress(
    operation: OperationView,
    events: tuple[EventView, ...],
    host: str,
) -> tuple[str, str, str, list[dict[str, str]]]:
    """The furthest stay stage in the feed, and the node's amounts for that stage."""
    best, paid, returned, not_covered = _furthest(operation, events)
    last = {4: paid, 5: returned}.get(best)
    endings = not_covered or ([last] if last is not None else [])
    shared = [found for event in endings if (found := _shared_ending(event, host)) is not None]
    if shared:
        return shared[0][0], "", "", [figure for _words, figures in shared for figure in figures]
    words = {
        1: _STAY_BOOKED,
        2: _STAY_DOOR,
        3: _STAY_CHECKOUT,
        4: _STAY_PAID,
        5: _STAY_RETURNED,
    }.get(best, "")
    display, pointer = ("", "")
    if best == 4 and paid is not None:
        display, pointer = _shown_amount(paid.payee_display, paid.payee_pointer)
    elif best == 5 and returned is not None:
        display, pointer = returned.returned_display, returned.returned_pointer
    return words, display, pointer, []


def _trip_guidance(
    operation: OperationView,
    events: tuple[EventView, ...],
    holds: tuple[HoldView, ...],
) -> dict[str, object]:
    """What the trip page should say next, for a booking only.

    The unsigned draft stays through the booked stage. A later beat has
    already been signed, so the UNSIGNED line would be a stale draft.
    "Booked once" stays while the script still reads it: after booking, and
    after the door code, until the guest checks out.
    """
    if operation.action != "PAY_HOLD":
        return {}
    rank, _paid, _returned, not_covered = _furthest(operation, events)
    if rank == 5 and any(
        hold.label == "Refundable damage hold" and hold.state in {"OPEN", "FROZEN"} for hold in holds
    ):
        # A decision or a refund closed the stay hold. The refundable one is still held.
        rank = 4
    return {
        "next_line": _NEXT_NOT_COVERED if not_covered else _NEXT_LINE.get(rank, ""),
        "show_booked_once": rank in {1, 2},
        "show_unsigned_draft": rank < 2 and not not_covered,
    }


_RELIANCE_KINDS = frozenset({"offer", "quote", "mandate"})


def _entry_kind(entry: MemoryEntry) -> str:
    """The node's offer, quote, or mandate word for one bill-of-materials row."""
    if entry.kind in _RELIANCE_KINDS:
        return entry.kind
    if entry.role in _RELIANCE_KINDS:
        return entry.role
    return ""


def _reliance_line(receipt: ReceiptView, account_id: str) -> str:
    """One visible sentence built from the bill of materials. Ids stay in the detail."""
    phrases: list[str] = []
    for entry in receipt.bom.memory_entries:
        kind = _entry_kind(entry)
        if not kind or not entry.issuer:
            continue
        if entry.issuer == account_id:
            phrases.append("your " + kind)
        else:
            phrases.append(entry.issuer + "'s " + kind)
    if not phrases:
        return ""
    gloss = receipt.bom.completeness_label.replace("_", " ").lower()
    tail = " (" + gloss + ")" if gloss else ""
    return "Your agent relied on: " + " \u00b7 ".join(phrases) + tail


def _kind_word(kind: str) -> str:
    """Plain words for an event kind. An unknown kind keeps its token, with spaces."""
    return _KIND_WORDS.get(kind, kind.replace(".", " ").replace("_", " "))


def _plain_row(lead: str, stage: str) -> dict[str, object]:
    return {
        "lead": lead,
        "stage": stage,
        "amount_display": "",
        "amount_route": "",
        "amount_pointer": "",
        "tail": "",
    }


def _money_row(label: str, stage: str, display: str, pointer: str, tail: str) -> dict[str, object]:
    """One hold line. The figure is the event's display twin, or it is left off."""
    shown, found = _shown_amount(display, pointer)
    if not shown:
        return _plain_row(label, stage)
    return {
        "lead": label + ": ",
        "stage": stage,
        "amount_display": shown,
        "amount_route": _EVENT_ROUTE,
        "amount_pointer": found,
        "tail": tail,
    }


def _story_row(
    event: EventView,
    operation: OperationView,
    counterparty: str,
) -> dict[str, object] | None:
    """One stay beat, in the event's own stage. Other feed rows are not this story."""
    if not _same_stay(event, operation):
        return None
    stage = event.stage or ""
    if event.kind == "operation.updated" and event.action == "OBSERVE":
        if stage == "CONFIRMED" or event.summary == "CONFIRMED":
            return _plain_row("Checked out", stage or "CONFIRMED")
        return None
    if event.kind == "operation.updated" and event.operation_id == operation.operation_id:
        if stage == "UNKNOWN" or event.summary == "UNKNOWN":
            return _plain_row(
                "Booking sent; acknowledgement lost (status unknown, not retried)",
                stage or "UNKNOWN",
            )
        if stage == "CONFIRMED" or event.summary == "CONFIRMED":
            if event.action not in {None, "", "PAY_HOLD"}:
                return None
            return _plain_row("Booking confirmed once after checking again", stage or "CONFIRMED")
        return None
    if event.kind == "sealed.received":
        return _plain_row("Door code received", stage)
    if event.kind == "hold.updated" and (shared := _shared_ending(event, counterparty)) is not None:
        words, figures = shared
        return {**_plain_row(words, event.hold_state or ""), "more": figures}
    if event.kind == "hold.updated" and event.hold_state == "SETTLED":
        tail = " to " + counterparty if counterparty else ""
        return _money_row("Stay hold settled", "SETTLED", event.payee_display, event.payee_pointer, tail)
    if event.kind == "hold.updated" and event.hold_state == "RELEASED":
        return _money_row(
            "Refundable hold returned",
            "RELEASED",
            event.returned_display,
            event.returned_pointer,
            "",
        )
    if event.kind == "receipt.final":
        return _plain_row("Receipt ready", stage)
    return None


def _story_rows(
    events: tuple[EventView, ...],
    operation: OperationView,
    host: str,
) -> list[dict[str, object]]:
    """Stay beats in feed order. Each row keeps the event's stage, not the trip's."""
    named = host.strip()
    return [
        row
        for event in events
        if (row := _story_row(event, operation, named)) is not None
    ]


def _booking_names(port: LocalAgentPort, operation: OperationView) -> tuple[str, str]:
    """Listing title and host account from the quote this booking named."""
    quote = quote_for_booking(port, operation)
    if quote is None:
        return "", ""
    offer = offer_by_id(port, quote.offer_id)
    if offer is None:
        return "", quote.recipient_authority_id
    return offer.title, offer.counterparty_id or quote.recipient_authority_id


def _sealed_for(page: EventPage, operation: OperationView) -> tuple[dict[str, str], ...]:
    """Sealed deliveries whose term matches this booking. One link each."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for event in page.events:
        sealed_id = event.sealed_id or ""
        if event.kind != "sealed.received" or sealed_id == "" or sealed_id in seen:
            continue
        if operation.term_cid and event.term_cid != operation.term_cid:
            continue
        seen.add(sealed_id)
        found.append({"sealed_id": sealed_id})
    return tuple(found)


def _loaded(request: Request, operation_id: str) -> tuple[OperationView | None, EventPage | None]:
    if not valid_id(operation_id):
        return None, None
    port = port_of(request)
    return port.operation(operation_id), feed(port)


def _operation(request: Request, operation_id: str) -> OperationView | None:
    if not valid_id(operation_id):
        return None
    return port_of(request).operation(operation_id)


def _access_response(
    request: Request,
    sealed: SealedView | None,
    sealed_id: str,
    message: str = "",
) -> Response:
    opened = False
    secret = ""
    sender = ""
    title_text = ""
    disclosure = ""
    known = sealed is not None
    shown_id = sealed_id
    if sealed is not None:
        opened = bool(sealed.opened and (sealed.secret or sealed.plaintext))
        secret = cap_text(sealed.secret or sealed.plaintext or "")
        sender = sealed.sender
        title_text = cap_text(sealed.title)
        disclosure = cap_text(sealed.disclosure)
        shown_id = sealed.sealed_id
    return render_page(
        request,
        "access.html",
        headers=_NO_STORE,
        title="Access",
        hx_history=opened,
        known=known,
        opened=opened,
        secret=secret,
        sender=sender,
        title_text=title_text,
        disclosure=disclosure,
        sealed_id=shown_id,
        message=message,
    )


def _missing(request: Request, title: str, message: str) -> Response:
    return render_page(request, "error.html", title=title, message=message)
