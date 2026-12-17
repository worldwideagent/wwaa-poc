"""Security headers, Origin verification, CSRF tokens, and idempotency keys.

Implements the web-layer protections from Appendix G.6 and Boundary Rule 11:
- Strict CSP (`default-src 'none'` + self-hosted assets only; no inline JS).
- Origin check on unsafe methods (POST/PUT/DELETE).
- Session-bound CSRF token verified with constant-time comparison.
- Per-form random operation keys (`uuid4`) for idempotent retries.
"""

from __future__ import annotations

import secrets
import uuid
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

CSRF_COOKIE_NAME = "nomad_csrf"
CSRF_HEADER_NAME = "X-Nomad-CSRF"
CSRF_FIELD_NAME = "csrf_token"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

STRICT_CSP = (
    "default-src 'none'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "manifest-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)


def new_operation_key() -> str:
    """Return a fresh opaque idempotency key for a form submission."""
    return f"nomad-op-{uuid.uuid4().hex}"


def get_or_create_csrf_token(request: Request) -> tuple[str, bool]:
    """Read the session CSRF token cookie or mint a new one if absent."""
    existing = request.cookies.get(CSRF_COOKIE_NAME)
    if existing and len(existing) >= 16:
        return existing, False
    return secrets.token_urlsafe(24), True


def attach_csrf_cookie(response: Response, token: str) -> None:
    """Set the SameSite=Strict HttpOnly CSRF cookie on a response."""
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=False,
        path="/",
    )


def verify_csrf_token(request: Request, form_token: str | None) -> None:
    """Validate CSRF token submitted in form body or htmx header against cookie."""
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    submitted = form_token or request.headers.get(CSRF_HEADER_NAME)
    if not cookie_token or not submitted:
        raise HTTPException(status_code=403, detail="Missing CSRF token")
    if not secrets.compare_digest(cookie_token, submitted):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


def _normalize_origin(origin: str) -> str:
    parsed = urlsplit(origin.strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


class NomadSecurityMiddleware(BaseHTTPMiddleware):
    """Apply strict CSP, anti-framing headers, and Origin enforcement."""

    def __init__(self, app, *, public_origin: str) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self.allowed_origins = {_normalize_origin(public_origin)}

    def _is_origin_allowed(self, request: Request, origin_header: str) -> bool:
        normalized = _normalize_origin(origin_header)
        if not normalized:
            return False
        if normalized in self.allowed_origins:
            return True
        req_origin = f"{request.url.scheme.lower()}://{request.url.netloc.lower()}"
        return normalized == req_origin

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.method.upper() in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            if origin is not None and not self._is_origin_allowed(request, origin):
                return Response(
                    content="Cross-origin request rejected",
                    status_code=403,
                    media_type="text/plain",
                )

        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", STRICT_CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response
