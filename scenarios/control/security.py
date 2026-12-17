"""HTTP security helpers for the demo control page (Origin, CSRF, strict CSP).

Follows Appendix G.6, Review S (S-03), and Boundary Rule 14:
- Every unsafe HTTP request (POST/PUT/PATCH/DELETE) MUST carry a valid ``Origin``
  header matching the configured allowlist; missing or foreign origins are
  refused with HTTP 403.
- Every unsafe request MUST also carry a session-bound CSRF token (in form field
  ``_csrf`` or header ``X-CSRF-Token``) matching the ``SameSite=Strict`` cookie,
  compared in constant time via ``secrets.compare_digest``.
- Strict Content-Security-Policy (``default-src 'none'`` + ``'self'`` assets
  only; no inline scripts, no framing, no external URLs).
"""

from __future__ import annotations

import secrets

from fastapi import HTTPException, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from scenarios.control.config import normalize_origin

CSRF_COOKIE_NAME = "wwaa_ctrl_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
CSRF_FIELD_NAME = "_csrf"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

STRICT_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)


def get_or_create_csrf_token(request: Request) -> tuple[str, bool]:
    """Return ``(token, is_new)`` from the request cookie or mint a fresh token."""
    existing = request.cookies.get(CSRF_COOKIE_NAME)
    if existing and len(existing) >= 16:
        return existing, False
    return secrets.token_urlsafe(24), True


def attach_csrf_cookie(response: Response, token: str) -> None:
    """Attach the ``SameSite=Strict`` ``HttpOnly`` CSRF session cookie."""
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=False,
        path="/",
    )


def verify_origin(request: Request, allowed_origins: frozenset[str]) -> None:
    """Require an explicit, allowlisted ``Origin`` header on state-changing requests."""
    raw_origin = request.headers.get("origin")
    if not raw_origin:
        raise HTTPException(status_code=403, detail="Missing Origin header")
    normalized = normalize_origin(raw_origin)
    if not normalized or normalized not in allowed_origins:
        raise HTTPException(status_code=403, detail="Cross-origin request rejected")


def verify_csrf(request: Request, form_token: str | None) -> str:
    """Validate the submitted CSRF token against the session cookie."""
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    submitted = form_token or request.headers.get(CSRF_HEADER_NAME)
    if not cookie_token or not submitted:
        raise HTTPException(status_code=403, detail="Missing CSRF token")
    if not secrets.compare_digest(cookie_token, submitted):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")
    return cookie_token


class ControlSecurityMiddleware(BaseHTTPMiddleware):
    """Enforce Origin checks on unsafe methods and attach strict security headers."""

    def __init__(self, app, *, allowed_origins: frozenset[str]) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self._allowed_origins = allowed_origins

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.method.upper() in UNSAFE_METHODS:
            raw_origin = request.headers.get("origin")
            normalized = normalize_origin(raw_origin) if raw_origin else ""
            if not raw_origin:
                response = Response(
                    content="Missing Origin header",
                    status_code=403,
                    media_type="text/plain",
                )
            elif not normalized or normalized not in self._allowed_origins:
                response = Response(
                    content="Cross-origin request rejected",
                    status_code=403,
                    media_type="text/plain",
                )
            else:
                response = await call_next(request)
        else:
            response = await call_next(request)

        response.headers.setdefault("Content-Security-Policy", STRICT_CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if not request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
