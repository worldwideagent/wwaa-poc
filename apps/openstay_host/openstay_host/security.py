"""Browser-origin, CSRF and response-header safeguards for the untrusted app UI."""

from secrets import compare_digest, token_urlsafe
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from starlette.middleware.base import RequestResponseEndpoint
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import PlainTextResponse, Response

_SESSION_COOKIE = "openstay_host_session"
_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def install_security(app: FastAPI, public_origin: str | None) -> None:
    """Install host allowlisting, Origin checks and synchroniser-token sessions."""
    configured_host = urlsplit(public_origin).hostname if public_origin else None
    allowed_hosts = {"testserver", "localhost", "127.0.0.1", "host.localhost"}
    if configured_host:
        allowed_hosts.add(configured_host)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=sorted(allowed_hosts))
    app.state.csrf_sessions = {}
    app.state.public_origin = public_origin.rstrip("/") if public_origin else None

    @app.middleware("http")
    async def protect_request(request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method in _UNSAFE_METHODS:
            origin = request.headers.get("origin")
            expected = request.app.state.public_origin
            if expected is None:
                expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
            if origin is not None and origin.rstrip("/") != expected:
                response = PlainTextResponse("Cross-origin form submission refused", status_code=403)
                response.headers["Referrer-Policy"] = "same-origin"
                return response

        health_check = request.method == "GET" and request.url.path == "/healthz"
        session_id = "" if health_check else request.cookies.get(_SESSION_COOKIE, "")
        csrf_token = None if health_check else request.app.state.csrf_sessions.get(session_id)
        is_new_session = not health_check and csrf_token is None
        if is_new_session:
            session_id = token_urlsafe(24)
            csrf_token = token_urlsafe(32)
            request.app.state.csrf_sessions[session_id] = csrf_token
        request.state.csrf_session_valid = not health_check and not is_new_session
        request.state.csrf_token = csrf_token or ""

        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; font-src 'self'; manifest-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if is_new_session:
            response.set_cookie(
                _SESSION_COOKIE,
                session_id,
                httponly=True,
                samesite="strict",
                secure=False,
                path="/",
            )
        return response


async def require_csrf(request: Request) -> None:
    """Require a token bound to the session cookie before any form mutation."""
    if not request.state.csrf_session_valid:
        raise HTTPException(status_code=403, detail="Missing or unknown form session")
    supplied = request.headers.get("x-csrf-token")
    if supplied is None:
        form = await request.form()
        candidate = form.get("csrf_token")
        supplied = candidate if isinstance(candidate, str) else None
    expected = request.state.csrf_token
    if not supplied or not compare_digest(supplied, expected):
        raise HTTPException(status_code=403, detail="Invalid form token")
