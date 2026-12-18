"""Request checks that do not belong to the node.

The process token is compared with ``secrets.compare_digest``. It is not a
digest of a draft. Idempotency keys are random labels the form carries to
the node; this app does not hash the body to make them.
"""

from __future__ import annotations

import re
import secrets

from starlette.requests import Request

from wwaaa_client.web.errors import ClientError

# Resource ids the screens put into paths. Anything else is not sent to the node.
# Node operation ids are 128 hex characters. The charset stays the same.
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
# Coarse region text. PoC-invented charset; the protocol has no region field.
# A colon is allowed so a node region such as ``metro:central`` can be submitted.
# Angle brackets and slashes stay refused.
REGION_RE = re.compile(r"^[A-Za-z0-9 .:-]{1,64}$")
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,80}$")
CURSOR_RE = re.compile(r"^[0-9]{1,20}$")

UNTRUSTED_CAP = 4000


def tokens_match(expected: str, got: str) -> bool:
    """Constant-time equality for the process token. Unequal lengths do not match."""
    if len(expected) != len(got):
        return False
    return secrets.compare_digest(expected, got)


def valid_id(value: str) -> bool:
    """True when ``value`` can be placed in a path and sent to the node."""
    return ID_RE.fullmatch(value) is not None


def clean_region(value: str) -> str | None:
    """Return a coarse region, or None when the text is empty or hostile.

    Matching is case-sensitive. ``Lakes`` is not ``lakes``.
    """
    text = value.strip()
    if REGION_RE.fullmatch(text) is None:
        return None
    return text


def safe_cursor(value: str) -> str:
    """A feed cursor the screen may echo. Anything else becomes empty."""
    if value == "" or CURSOR_RE.fullmatch(value):
        return value
    return ""


def cap_text(text: str) -> str:
    """Limit untrusted text before it is rendered. The cap is a length, not a hash."""
    if len(text) <= UNTRUSTED_CAP:
        return text
    return text[:UNTRUSTED_CAP]


def form_text(request: Request, name: str) -> str:
    """One string field from a POST the CSRF check already parsed."""
    form = request.state.form
    value = form.get(name)
    if isinstance(value, str):
        return value
    return ""


def require_key(request: Request) -> str:
    """The idempotency key this form render created. Missing keys are not invented here."""
    key = form_text(request, "idempotency_key")
    if KEY_RE.fullmatch(key) is None:
        raise ClientError(400, "Rejected", "The form is missing a valid idempotency key.")
    return key


async def require_csrf(request: Request) -> None:
    """Reject a POST whose origin or process token does not match.

    A missing ``Origin`` is allowed for non-browser clients. ``Origin: null``
    and any origin that is not the public origin (or loopback on that same
    port) are refused. Browsers send the real origin when the page's
    ``Referrer-Policy`` is ``same-origin`` (ruling 6). The token arrives as
    the ``csrf`` field or the ``x-csrf-token`` header.
    """
    settings = request.app.state.settings
    if not settings.origin_accepted(request.headers.get("origin")):
        raise ClientError(403, "Rejected", "This page does not accept that request.")
    try:
        form = await request.form()
    except Exception as exc:
        raise ClientError(403, "Rejected", "This page does not accept that request.") from exc
    supplied = request.headers.get("x-csrf-token", "")
    if supplied == "":
        value = form.get("csrf")
        supplied = value if isinstance(value, str) else ""
    if not tokens_match(request.app.state.csrf_token, supplied):
        raise ClientError(403, "Rejected", "This page does not accept that request.")
    request.state.form = form
