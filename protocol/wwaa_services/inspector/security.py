"""GET enforcement, problem responses, request logs, and browser security headers."""

from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

PROBLEM_JSON = "application/problem+json"


def problem_response(
    status: int,
    title: str,
    detail: str,
    *,
    code: str,
    instance: str | None = None,
) -> JSONResponse:
    """Build one RFC 9457-style refusal with no upstream or secret material."""
    body: dict[str, Any] = {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail,
        "code": code,
    }
    if instance is not None:
        body["instance"] = instance
    return JSONResponse(body, status_code=status, media_type=PROBLEM_JSON)


def install_security(app: FastAPI, public_origin: str) -> None:
    """Allow configured browser names and attach the same headers to every response."""
    configured_name = urlsplit(public_origin).hostname
    allowed_names = {"testserver", "localhost", "127.0.0.1", "inspector.localhost"}
    if configured_name:
        allowed_names.add(configured_name)

    @app.middleware("http")
    async def secure_request(request: Request, call_next: RequestResponseEndpoint) -> Response:
        started = time.perf_counter()
        request_name = (request.url.hostname or "").lower()
        if request_name not in allowed_names:
            response = problem_response(400, "Invalid request name", "Request name is not allowed", code="BAD_REQUEST")
        elif request.method != "GET":
            response = problem_response(
                405,
                "Method not allowed",
                "The inspector is read-only; use GET",
                code="METHOD_NOT_ALLOWED",
                instance=request.url.path,
            )
            response.headers["Allow"] = "GET"
        else:
            try:
                response = await call_next(request)
            except Exception:
                response = problem_response(
                    500,
                    "Inspector error",
                    "The requested view could not be produced",
                    code="INTERNAL_ERROR",
                    instance=request.url.path,
                )
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; font-src 'self'; form-action 'none'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        print(
            json.dumps(
                {
                    "event": "http.request",
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "duration_ms": elapsed_ms,
                },
                separators=(",", ":"),
            ),
            flush=True,
        )
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "Request refused"
        return problem_response(
            exc.status_code,
            "Request refused",
            detail,
            code="NOT_FOUND" if exc.status_code == 404 else "BAD_REQUEST",
            instance=request.url.path,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return problem_response(
            422,
            "Invalid request",
            "A path or query value does not match the inspector contract",
            code="SCHEMA_INVALID",
            instance=request.url.path,
        )
