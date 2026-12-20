"""Mandate and wallet. Both pages print node fields and do not recompute them."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from starlette.requests import Request
from starlette.responses import Response

from wwaaa_client.web.errors import ClientError
from wwaaa_client.web.flow import port_of
from wwaaa_client.web.guards import form_text, require_csrf, require_key
from wwaaa_client.web.render import render_page

reads = APIRouter()
writes = APIRouter(dependencies=[Depends(require_csrf)])


@reads.get("/mandate")
def mandate(request: Request) -> Response:
    """Limit, actions, expiry, AI training, and remaining budget from the node."""
    return render_page(
        request,
        "mandate.html",
        title="Mandate",
        principal=port_of(request).principal(),
    )


@writes.post("/mandate")
def mandate_request(request: Request) -> Response:
    """Ask the node for a mandate. The hand-off URL is the one the node returns."""
    key = require_key(request)
    port = port_of(request)
    profile = form_text(request, "profile") or "standard"
    if profile not in {"standard", "consultation", "portable"}:
        raise ClientError(422, "Mandate", "Unknown mandate profile")
    handoff = port.request_mandate(idempotency_key=key, profile=profile)
    return render_page(
        request,
        "mandate.html",
        title="Mandate",
        principal=port.principal(),
        handoff=handoff,
    )


@reads.get("/wallet")
def wallet(request: Request) -> Response:
    """Balances and holds. The spendable figure is the one the node reported."""
    port = port_of(request)
    return render_page(
        request,
        "wallet.html",
        title="Wallet",
        balances=port.balances(),
        holds=port.holds(),
    )
