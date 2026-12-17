"""Jinja environment for the guest screens.

Autoescape is on for every template, not only for files selected by
extension. Amounts reach a template through ``show_money``, which inserts a
decimal point into the integer string the node sent.
"""

from __future__ import annotations

import secrets
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from starlette.requests import Request
from starlette.responses import HTMLResponse

from wwaaa_client.money import asset_label, format_amount
from wwaaa_client.port import Money

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = PACKAGE_ROOT / "templates"
STATIC_DIR = PACKAGE_ROOT / "static"

# Subresource Integrity for the vendored htmx 2.0.11 file. The token is the
# one published next to that file. This app does not fetch htmx from anywhere.
HTMX_INTEGRITY = "sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg"

ENV = Environment(
    loader=FileSystemLoader(TEMPLATE_DIR),
    autoescape=True,
)


def show_money(value: object) -> str:
    """Format one node amount for display, then its asset label.

    The two pieces are strings. This does not add amounts together.
    """
    if not isinstance(value, Money):
        return ""
    formatted = format_amount(value.amount, value.exponent)
    label = asset_label(value.asset_id)
    return formatted + " " + label


ENV.globals["show_money"] = show_money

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
}


def state_mark(name: object) -> str:
    """A shape for a decision, stage, or hold state. Unknown tokens get a bullet."""
    if not isinstance(name, str):
        return "\u2022"
    return _STATE_MARKS.get(name.upper(), "\u2022")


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
        "idempotency_key": secrets.token_urlsafe(18),
        "title": "Guest",
        "hx_history": False,
        "htmx_integrity": HTMX_INTEGRITY,
    }
    payload.update(context)
    settings = request.app.state.settings
    # The banner is the fixture mode. Any configured node URL or token is node mode.
    payload["standalone"] = settings.node_url == "" and settings.app_token == ""
    payload["node_label"] = settings.node_label()
    payload["section"] = _section(request.url.path)
    html = ENV.get_template(template).render(**payload)
    return HTMLResponse(html, status_code=status_code, headers=headers)


def render_fragment(template: str, **context: object) -> HTMLResponse:
    """Render a poll fragment. It is swapped into a page that already has chrome."""
    html = ENV.get_template(template).render(**context)
    return HTMLResponse(html)
