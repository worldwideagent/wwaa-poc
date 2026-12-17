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
    html = ENV.get_template(template).render(**payload)
    return HTMLResponse(html, status_code=status_code, headers=headers)


def render_fragment(template: str, **context: object) -> HTMLResponse:
    """Render a poll fragment. It is swapped into a page that already has chrome."""
    html = ENV.get_template(template).render(**context)
    return HTMLResponse(html)
