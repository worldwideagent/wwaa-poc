"""Shared screen steps: find what the node already stored, submit one draft.

``json.dumps`` here is display text for the unsigned draft panel. Keys stay
in insertion order. This is not a protocol canonical form and it is not hashed.
"""

from __future__ import annotations

import json
import re
from typing import Any

from starlette.requests import Request
from starlette.responses import RedirectResponse

from wwaaa_client.drafts import prepare_draft
from wwaaa_client.port import EventPage, LocalAgentPort, OfferView, OperationView, PortConflict, QuoteView
from wwaaa_client.proposer import Proposer
from wwaaa_client.web.errors import ClientError
from wwaaa_client.web.guards import safe_cursor

_DIGEST = re.compile(r"^s512:[0-9a-f]{128}$")

_CONFIRMED_ENOUGH = frozenset({"CONFIRMED", "SETTLED"})


def port_of(request: Request) -> LocalAgentPort:
    """The data port bound to this process."""
    return request.app.state.port


def proposer_of(request: Request) -> Proposer:
    """The configured proposer. Only a manually selected profile uses a model."""
    return request.app.state.proposer


def offer_by_id(port: LocalAgentPort, offer_id: str) -> OfferView | None:
    """One captured offer, matched by the id the node assigned."""
    for offer in port.offers():
        if offer.offer_id == offer_id:
            return offer
    return None


def feed(port: LocalAgentPort) -> EventPage:
    """The whole event feed from the start."""
    return port.events(None)


def operation_ids(page: EventPage) -> list[str]:
    """Operation ids in feed order, first sighting kept."""
    seen: list[str] = []
    for event in page.events:
        if event.operation_id and event.operation_id not in seen:
            seen.append(event.operation_id)
    return seen


def latest_operation(port: LocalAgentPort, page: EventPage) -> OperationView | None:
    """The newest operation the feed names, if the node still has it."""
    ids = operation_ids(page)
    if not ids:
        return None
    return port.operation(ids[-1])


def quote_for_booking(port: LocalAgentPort, operation: OperationView) -> QuoteView | None:
    """The quote a booking draft pointed at, else a quote with the same terms id.

    Checkout copies fields from that quote. It does not recompute them.
    """
    params = operation.unsigned_draft.get("proposed_params")
    if isinstance(params, dict):
        app_terms = params.get("app_terms")
        if isinstance(app_terms, dict):
            offer_ref = app_terms.get("offer_ref")
            if isinstance(offer_ref, str) and offer_ref:
                found = port.quote(offer_ref)
                if found is not None and (operation.term_cid is None or found.term_cid == operation.term_cid):
                    return found
    if operation.term_cid is None:
        return None
    for offer in port.offers():
        found = port.quote(offer.offer_id)
        if found is not None and found.term_cid == operation.term_cid:
            return found
    return None


def booking_ready(operation: OperationView) -> bool:
    """True when checkout is allowed to send the zero-value observation."""
    return operation.action == "PAY_HOLD" and operation.stage in _CONFIRMED_ENOUGH


def submit_prepared(port: LocalAgentPort, draft: dict[str, object], key: str) -> OperationView:
    """Clear ``source_manifest_digest`` and hand the draft to the node."""
    prepared = prepare_draft(draft)
    try:
        return port.submit_draft(prepared, idempotency_key=key)
    except PortConflict as exc:
        raise ClientError(
            409,
            "Conflict",
            "That idempotency key was already used for a different draft.",
        ) from exc


def pin_quote_refs(draft: dict[str, Any], quote: QuoteView) -> dict[str, Any]:
    """Fill term and reply from the quote when the draft does not already carry a digest.

    ``in_reply_to`` stays unset unless the quote's episode id is a real id the
    node issued. An empty id, or one equal to the term id, is not copied.
    """
    copied = dict(draft)
    params = copied.get("proposed_params")
    params = dict(params) if isinstance(params, dict) else {}
    term = params.get("term_cid")
    if _DIGEST.fullmatch(quote.term_cid) and not (isinstance(term, str) and _DIGEST.fullmatch(term)):
        params["term_cid"] = quote.term_cid
    elif (not isinstance(term, str) or term == "") and quote.term_cid:
        params["term_cid"] = quote.term_cid
    reply = params.get("in_reply_to")
    episode = quote.episode_id
    if episode and episode != quote.term_cid:
        if _DIGEST.fullmatch(episode) and not (isinstance(reply, str) and _DIGEST.fullmatch(reply)):
            params["in_reply_to"] = episode
        elif (not isinstance(reply, str) or reply == "") and episode:
            params["in_reply_to"] = episode
    copied["proposed_params"] = params
    return copied


def redirect_local(path: str) -> RedirectResponse:
    """303 to a path on this origin. The path is built by the app, not by a template."""
    if not path.startswith("/") or path.startswith("//"):
        raise ClientError(400, "Rejected", "This page does not accept that request.")
    return RedirectResponse(path, status_code=303)


def panel_context(
    operation: OperationView | None,
    *,
    panel_id: str,
    live_path: str,
    cursor: str,
    show_trip_link: bool,
    sealed_links: tuple[dict[str, str], ...] = (),
) -> dict[str, object]:
    """Variables for the operation panel.

    ``live_path`` ends with ``?`` or ``&``. The template appends ``cursor=``.
    ``draft_text`` is display JSON in insertion order. It is not canonicalised
    and it is not hashed.
    """
    draft_text = ""
    booking_flag = "0"
    if operation is not None:
        draft_text = json.dumps(operation.unsigned_draft, ensure_ascii=True, indent=2)
        if operation.action == "PAY_HOLD":
            booking_flag = "1"
    show_booked_once = (
        operation is not None
        and operation.action == "PAY_HOLD"
        and operation.stage in {"CONFIRMED", "SETTLED"}
    )
    return {
        "operation": operation,
        "draft_text": draft_text,
        "panel_id": panel_id,
        "live_path": live_path,
        "cursor": safe_cursor(cursor),
        "show_trip_link": show_trip_link,
        "booking_flag": booking_flag,
        "sealed_links": sealed_links,
        "next_line": "",
        "show_booked_once": show_booked_once,
        "show_unsigned_draft": True,
    }


