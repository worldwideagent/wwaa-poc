"""Mandate and wallet. Both pages print node fields and do not recompute them."""

from __future__ import annotations

import base64
import binascii

from fastapi import APIRouter, Depends
from starlette.requests import Request
from starlette.responses import Response

from wwaaa_client.port import OperationView
from wwaaa_client.sdk_port import SdkLocalAgentPort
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
    provider = form_text(request, "provider_account").strip() if "provider_account" in request.state.form else "alex"
    if not provider or (not isinstance(port, SdkLocalAgentPort) and provider != "alex"):
        raise ClientError(422, "Mandate", "Choose a provider account for this booking.")
    handoff = port.request_mandate(idempotency_key=key, profile=profile, provider_account=provider)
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
    return _wallet(request)


def _wallet(request: Request, dispute: OperationView | None = None) -> Response:
    port = port_of(request)
    holds = port.holds()
    stay = next((h for h in holds if h.hold_id == "h4" and h.state in {"OPEN", "FROZEN"}), None)
    actions = port.wallet_actions(stay) if stay and isinstance(port, SdkLocalAgentPort) else None
    return render_page(
        request,
        "wallet.html",
        title="Wallet",
        balances=port.balances(),
        holds=holds, actions=actions, dispute=dispute,
    )


def _node(request: Request) -> SdkLocalAgentPort:
    port = port_of(request)
    if not isinstance(port, SdkLocalAgentPort):
        raise ClientError(409, "Wallet", "Connect the wallet to your node first.")
    return port


@writes.post("/wallet/dispute")
def dispute_stay(request: Request) -> Response:
    """Dispute the amount shown on the portable mandate, using a fresh read of the hold."""
    operation = _node(request).dispute_stay(
        form_text(request, "term_cid"), idempotency_key=require_key(request)
    )
    return _wallet(request, dispute=operation)


@writes.post("/wallet/export")
def request_export(request: Request) -> Response:
    """Ask the owner console for the transfer. A separate action retrieves the result."""
    _node(request).request_export(
        form_text(request, "term_cid"), form_text(request, "target_node_id"),
        idempotency_key=require_key(request),
    )
    return _wallet(request)


@writes.post("/wallet/download")
def download_export(request: Request) -> Response:
    """Return the opaque payload directly. No follow-up calls to the outgoing node."""
    bundle = _node(request).download_export(form_text(request, "bundle_id"))
    if bundle is None:
        return _wallet(request)
    try:
        payload = base64.b64decode(bundle, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ClientError(502, "Wallet", "The node delivered an invalid export.") from exc
    return Response(
        payload, media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="wwaa-bundle.json"',
            "Cache-Control": "no-store",
        },
    )
