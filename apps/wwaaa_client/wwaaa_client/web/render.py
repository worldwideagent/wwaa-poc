"""Jinja environment for the guest screens.

Autoescape is on for every template, not only for files selected by
extension. A template prints a node's display string itself. This module
does not format amounts.
"""

from __future__ import annotations

import secrets
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from starlette.requests import Request
from starlette.responses import HTMLResponse

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = PACKAGE_ROOT / "templates"
STATIC_DIR = PACKAGE_ROOT / "static"

# Subresource Integrity for the vendored htmx 2.0.11 file. The token is the
# one published next to that file. This app does not fetch htmx from anywhere.
HTMX_INTEGRITY = "sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg"
# sha384 of static/htmx-config.js. Recompute the literal when that file changes.
HTMX_CONFIG_INTEGRITY = "sha384-rokzAWd3nOAeEv6+lpjwAXAEz84vTWC9I8Cn9XRIdXmVBIDo0a4yx81a1yOArFUE"

# Plain words beside a reason token. The token itself stays on the page.
_REASON_GLOSS = {
    "UNTYPED_PROPOSAL": "the draft was not a typed proposal",
    "ACTION_NOT_IN_MANDATE": "this action is outside the mandate",
    "RECIPIENT_NOT_ALLOWED": "that recipient is outside the mandate",
    "DATA_SCOPE_EXCEEDED": "the draft asked for more data than the mandate allows",
    "BUDGET_EXCEEDED": "the draft is over the mandate budget",
    "FEE_LIMIT_EXCEEDED": "the draft is over the fee limit",
    "MANDATE_EXPIRED": "the mandate has expired",
    "POLICY_EPOCH_SUPERSEDED": "a newer policy epoch is in force",
    "KEY_NOT_IN_KEYSET": "the signing key is not in the keyset",
    "TERMS_NOT_PINNED": "the quote has not been accepted yet",
    "TERM_CID_MISMATCH": "the terms do not match the pinned quote",
    "UNKNOWN_CRITICAL_EXTENSION": "the draft uses an extension this node does not know",
    "GRANT_RESTRICTED": "the grant does not allow this",
    "DELEGATION_WIDENING": "the delegation would widen the grant",
    "WRITER_FENCED": "the writer is fenced",
    "APPROVAL_REQUIRED": "the owner has to decide on the owner console",
    "RESERVATION_PENDING": "the reservation is still pending",
    "EFFECT_UNKNOWN": "the ledger's reply did not arrive; the hold may or may not exist yet",
    "STATUS_WATERMARK_STALE": "the status watermark is stale",
    "VERIFICATION_UNAVAILABLE": "the node cannot verify that yet",
    "PROCEDURE_NOT_CURRENT": "the procedure is not the current one",
    "MANDATE_ISSUER_NOT_COLD_ROOT": "the mandate issuer is not the cold root",
    "PRINCIPAL_MISMATCH": "the principal does not match",
    "POLICY_UPDATE_NOT_COLD_ROOT": "the policy update is not from the cold root",
    "POLICY_EPOCH_CAS_CONFLICT": "the policy epoch changed under this request",
    "ROYALTY_NO_UTILIZATION_EVENT": "there is no utilization event for the royalty",
    "EVIDENCE_SIGNATURE_INVALID": "an evidence signature did not verify",
    "NOT_MECHANICAL": "the step is not mechanical",
    "COORDINATE_ALREADY_SIGNED": "that coordinate is already signed",
    "EVIDENCE_EQUIVOCATED": "the evidence equivocated",
    "PAYLOAD_DIGEST_MISMATCH": "the payload digest does not match",
    "NOT_YET_VALID": "this is not valid yet",
    "VALIDITY_EXPIRED": "the validity window has expired",
    "NONCE_REPLAY": "that nonce was already used",
    "COSIGN_MISSING": "a co-signature is missing",
    "COSIGN_SAME_KEY": "the co-signature used the same key",
    "SLOT_MISMATCH": "the observation slot does not match",
    "EQUIVOCATION_PROVEN": "equivocation is proven",
    "EXTENSION_MISSING": "a required extension is missing",
    "OPERATION_ID_MISMATCH": "the operation id does not match",
    "APPROVAL_CONSUMED": "that approval was already used",
}

ENV = Environment(
    loader=FileSystemLoader(TEMPLATE_DIR),
    autoescape=True,
)

# Text marks so a decision or stage is not communicated by colour alone.
# The template still prints the node's word next to the mark.
_STATE_MARKS = {
    "ALLOW": "\u2713",
    "CONFIRMED": "\u2713",
    "RELEASED": "\u2713",
    "RETURNED": "\u2713",
    "DENY": "\u2715",
    "DENIED": "\u2715",
    "EXPIRED": "\u2715",
    "INDETERMINATE": "?",
    "PENDING": "?",
    "STALE": "?",
    "NEEDS_APPROVAL": "?",
    "UNKNOWN": "\u2026",
    "DRAFT": "\u2026",
    "DISPATCHED": "\u2026",
    "ELIGIBLE": "\u2026",
    "RESERVED": "\u2026",
    "OPEN": "\u2026",
    "SETTLED": "\u25a0",
    "COVERAGE_BREACH": "!",
}


def state_mark(name: object) -> str:
    """A shape for a decision, stage, or hold state. Unknown tokens get a bullet."""
    if not isinstance(name, str):
        return "\u2022"
    return _STATE_MARKS.get(name.upper(), "\u2022")


def reason_gloss(code: object) -> str:
    """Plain words for a reason token. An unknown token has no gloss."""
    if not isinstance(code, str):
        return ""
    return _REASON_GLOSS.get(code, "")


def short_id(value: object) -> str:
    """The first 12 characters of an id, keeping an ``s512:`` prefix.

    The full id stays in the page inside a disclosure. This only shortens
    the line a phone shows first.
    """
    if not isinstance(value, str) or value == "":
        return ""
    if value.startswith("s512:"):
        return "s512:" + value[5:17]
    if len(value) <= 12:
        return value
    return value[:12]


def _section(path: str) -> str:
    """Which bottom-nav item this path belongs to. Empty when none of them do."""
    if path.startswith("/agent"):
        return "agent"
    if path.startswith("/wallet"):
        return "wallet"
    if path.startswith("/mandate"):
        return "me"
    if path.startswith(("/trips", "/checkout", "/receipts", "/access")):
        return "trips"
    if path.startswith(("/search", "/listings", "/quotes")):
        return "search"
    return ""


ENV.globals["state_mark"] = state_mark
ENV.globals["reason_gloss"] = reason_gloss
ENV.globals["short_id"] = short_id


def render_page(
    request: Request,
    template: str,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    **context: object,
) -> HTMLResponse:
    """Render a full page inside the mobile chrome."""
    payload: dict[str, object] = {
        "csrf_token": request.app.state.csrf_token,
        "idempotency_key": secrets.token_hex(18),
        "title": "Guest",
        "hx_history": False,
        "htmx_integrity": HTMX_INTEGRITY,
        "htmx_config_integrity": HTMX_CONFIG_INTEGRITY,
    }
    payload.update(context)
    settings = request.app.state.settings
    # The banner is the fixture mode. Any configured node URL or token is node mode.
    payload["standalone"] = settings.node_url == "" and settings.app_token == ""
    payload["node_label"] = settings.node_label()
    payload["live_model"] = settings.ollama_model if settings.ollama_base_url else ""
    payload["section"] = _section(request.url.path)
    payload["notices"] = getattr(request.app.state.port, "notices", ())
    html = ENV.get_template(template).render(**payload)
    return HTMLResponse(html, status_code=status_code, headers=headers)


def render_fragment(template: str, **context: object) -> HTMLResponse:
    """Render a poll fragment. It is swapped into a page that already has chrome."""
    html = ENV.get_template(template).render(**context)
    return HTMLResponse(html)
