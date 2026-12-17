"""Mandate and wallet. Both pages print node fields and do not recompute them."""

from __future__ import annotations

from fastapi import APIRouter
from starlette.requests import Request
from starlette.responses import Response

from wwaaa_client.web.flow import port_of
from wwaaa_client.web.render import render_page

reads = APIRouter()


@reads.get("/mandate")
def mandate(request: Request) -> Response:
    """Limit, actions, expiry, AI training, and remaining budget from the node."""
    return render_page(
        request,
        "mandate.html",
        title="Mandate",
        principal=port_of(request).principal(),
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
