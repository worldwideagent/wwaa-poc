"""Search, listing, quote, and the one booking tap.

Search filtering happens here, after ``offers()`` returns. The port is not
given a region. DISCOVER carries the region only inside ``app_terms``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote as url_quote

from fastapi import APIRouter, Depends
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from wwaaa_client.context import booking_context
from wwaaa_client.port import Money, QuoteView
from wwaaa_client.proposer import Goal
from wwaaa_client.web.errors import ClientError
from wwaaa_client.web.flow import offer_by_id, port_of, proposer_of, redirect_local, submit_prepared
from wwaaa_client.web.guards import cap_text, clean_region, form_text, require_csrf, require_key, valid_id
from wwaaa_client.web.render import render_page

_DIGEST = re.compile(r"^s512:[0-9a-f]{128}$")

reads = APIRouter()
writes = APIRouter(dependencies=[Depends(require_csrf)])


@dataclass(frozen=True)
class ResultCard:
    """One search hit. ``total`` is the node's total-to-lock, or None."""

    offer_id: str
    title: str
    counterparty_id: str
    total: Money | None


@reads.get("/")
def root() -> RedirectResponse:
    """The guest opens on search."""
    return RedirectResponse("/search", status_code=303)


@reads.get("/search")
def search_get(request: Request, region: str = "") -> Response:
    """List offers for a coarse region. This does not submit a draft."""
    if region == "":
        return _search_page(request, region="", cards=[], error="")
    chosen = clean_region(region)
    if chosen is None:
        return _search_page(request, region="", cards=[], error="That region was not accepted.")
    return _search_page(request, region=chosen, cards=_cards(request, chosen), error="")


@writes.post("/search")
def search_post(request: Request) -> Response:
    """Submit one DISCOVER per mandate recipient, then show captured offers."""
    raw = form_text(request, "region")
    chosen = clean_region(raw)
    if chosen is None:
        return _search_page(request, region="", cards=[], error="That region was not accepted.")
    key = require_key(request)
    port = port_of(request)
    principal = port.principal()
    if principal.mandate_id == "":
        raise ClientError(409, "Search", "Request a mandate first")
    result = proposer_of(request).propose(Goal("discover", chosen), ())
    if result.draft is None:
        return _search_page(request, region=chosen, cards=[], error="No draft was submitted.")
    if principal.recipients:
        for recipient in principal.recipients:
            submit_prepared(port, _with_recipient(result.draft, recipient), f"{key}:{recipient}")
    else:
        submit_prepared(port, result.draft, key)
    return redirect_local(f"/search?region={url_quote(chosen, safe='')}")


@reads.get("/listings/{offer_id}")
def listing(request: Request, offer_id: str) -> Response:
    """Host words sit under one unverified label. Money is not shown here."""
    if not valid_id(offer_id):
        return _missing(request, "Listing", "The node has no listing for that id.")
    offer = offer_by_id(port_of(request), offer_id)
    if offer is None:
        return _missing(request, "Listing", "The node has no listing for that id.")
    return render_page(
        request,
        "listing.html",
        title="Listing",
        offer_id=offer.offer_id,
        title_text=cap_text(offer.title),
        body_text=cap_text(offer.body),
        counterparty_id=offer.counterparty_id,
    )


@reads.get("/quotes/{offer_id}")
def quote_page(request: Request, offer_id: str) -> Response:
    """Pinned terms. Every figure is a field the node already filled in."""
    if not valid_id(offer_id):
        return _missing(request, "Quote", "The node has no quote for that id.")
    port = port_of(request)
    offer = offer_by_id(port, offer_id)
    quote = port.quote(offer_id)
    if offer is None or quote is None:
        return _missing(request, "Quote", "The node has no quote for that id.")
    return render_page(
        request,
        "quote.html",
        title="Quote",
        quote=quote,
        title_text=cap_text(offer.title),
    )


@writes.post("/quotes/{offer_id}/accept")
def accept_quote(request: Request, offer_id: str) -> Response:
    """QUOTE_ACCEPT. PAY_HOLD stays off this page until the node confirms it."""
    if not valid_id(offer_id):
        return _missing(request, "Quote", "The node has no quote for that id.")
    key = require_key(request)
    port = port_of(request)
    offer = offer_by_id(port, offer_id)
    quote = port.quote(offer_id)
    if offer is None or quote is None:
        return _missing(request, "Quote", "The node has no quote for that id.")
    result = proposer_of(request).propose(
        Goal(
            "quote_accept",
            "Accept quote",
            offer_id,
            asset_id=quote.price.asset_id,
            exponent=quote.price.exponent,
        ),
        booking_context(offer, quote),
    )
    if result.draft is None:
        detail = result.error or "missing"
        return _missing(request, "Agent", f"No draft was submitted. {detail}")
    operation = submit_prepared(port, _pin_quote_refs(result.draft, quote), key)
    if not valid_id(operation.operation_id):
        return _missing(request, "Agent", "The node returned an operation id this app will not open.")
    return redirect_local(f"/agent?op={operation.operation_id}")


@writes.post("/quotes/{offer_id}/book")
def book(request: Request, offer_id: str) -> Response:
    """PAY_HOLD, only after the quote accept is confirmed."""
    if not valid_id(offer_id):
        return _missing(request, "Quote", "The node has no quote for that id.")
    key = require_key(request)
    port = port_of(request)
    offer = offer_by_id(port, offer_id)
    quote = port.quote(offer_id)
    if offer is None or quote is None:
        return _missing(request, "Quote", "The node has no quote for that id.")
    if not quote.accepted:
        raise ClientError(409, "Quote", "Accept the quote first")
    result = proposer_of(request).propose(
        Goal(
            "book",
            "Ask my agent to book",
            offer_id,
            asset_id=quote.total_to_lock.asset_id,
            exponent=quote.total_to_lock.exponent,
        ),
        booking_context(offer, quote),
    )
    if result.draft is None:
        detail = result.error or "missing"
        return _missing(request, "Agent", f"No draft was submitted. {detail}")
    operation = submit_prepared(port, _pin_quote_refs(result.draft, quote), key)
    if not valid_id(operation.operation_id):
        return _missing(request, "Agent", "The node returned an operation id this app will not open.")
    return redirect_local(f"/agent?op={operation.operation_id}")


def _cards(request: Request, region: str) -> list[ResultCard]:
    port = port_of(request)
    cards: list[ResultCard] = []
    for offer in port.offers():
        if offer.region_label != region:
            continue
        quote = port.quote(offer.offer_id)
        total = None if quote is None else quote.total_to_lock
        cards.append(
            ResultCard(
                offer_id=offer.offer_id,
                title=cap_text(offer.title),
                counterparty_id=offer.counterparty_id,
                total=total,
            )
        )
    return cards


def _search_page(request: Request, *, region: str, cards: list[ResultCard], error: str) -> Response:
    return render_page(
        request,
        "search.html",
        title="Search",
        region=region,
        cards=cards,
        error=error,
    )


def _missing(request: Request, title: str, message: str) -> Response:
    return render_page(request, "error.html", title=title, message=message)


def _with_recipient(draft: dict[str, Any], recipient: str) -> dict[str, Any]:
    """One copy of a DISCOVER draft, addressed to a single mandate recipient."""
    copied = dict(draft)
    params = copied.get("proposed_params")
    if isinstance(params, dict):
        copied["proposed_params"] = dict(params)
    copied["proposed_recipient"] = recipient
    return copied


def _pin_quote_refs(draft: dict[str, Any], quote: QuoteView) -> dict[str, Any]:
    """Fill term and reply from the quote when the draft does not already carry a digest."""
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
    if _DIGEST.fullmatch(episode) and not (isinstance(reply, str) and _DIGEST.fullmatch(reply)):
        params["in_reply_to"] = episode
    elif (not isinstance(reply, str) or reply == "") and episode:
        params["in_reply_to"] = episode
    copied["proposed_params"] = params
    return copied
