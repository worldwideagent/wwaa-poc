"""Browser-origin, session CSRF, per-approval code, header, and logging guards.

Follows:
- Ruling 6 (``docs/design/RULINGS.md``): ``Referrer-Policy: same-origin`` on
  every response (never ``no-referrer``); state-changing requests require an
  explicit ``Origin`` header equal to ``public_origin`` (``Origin: null``,
  missing, and foreign origins are refused with HTTP 403 ``problem+json``).
- Appendix G §G.4 & Review S (S-03): strict ``Content-Security-Policy`` with
  ``script-src 'none'`` and ``frame-ancestors 'none'``; ``SameSite=Strict``
  ``HttpOnly`` session cookie bound to a CSRF token; single-use per-approval
  confirmation code bound to ``(session_id, approval_request_digest,
  canonical_payload_digest)`` that the owner must type back.
- Service contract rules: every error answers ``application/problem+json``
  (RFC 9457, spec p.470), and every HTTP request logs one JSON line to stdout
  containing no secret material.
"""

from __future__ import annotations

import json
import secrets
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ReasonCode

from wwaa_services.agent_node.api_contract import PROBLEM_MEDIA_TYPE
from wwaa_services.owner_console.config import normalize_origin

APPROVAL_CODE_DOMAIN_TAG = tag_for("cold.approval_code")

SESSION_COOKIE_NAME = "wwaa_owner_session"
CSRF_FIELD_NAME = "csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"
UNSAFE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Strict CSP: zero JavaScript allowed anywhere on the owner console.
APPROVAL_CSP = (
    "default-src 'none'; "
    "script-src 'none'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "font-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)

_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _code_digest(code: str) -> str:
    return digest_text(digest(APPROVAL_CODE_DOMAIN_TAG, code.encode("ascii")))


def generate_approval_code() -> str:
    """Generate a single-use human-typeable confirmation code valid for ``cold.sock``."""
    left = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(4))
    right = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(4))
    return f"{left}-{right}"


@dataclass(slots=True)
class ApprovalChallenge:
    """Per-approval confirmation code bound to session, account, node, kind, and payload digest."""

    code: str
    code_digest: str
    account_id: str
    node_id: str
    kind: str
    canonical_payload_digest: str
    consumed: bool = False


class SessionSecurityStore:
    """In-memory session CSRF store and single-use per-approval challenge registry."""

    def __init__(self) -> None:
        self._csrf_by_session: dict[str, str] = {}
        self._challenges: dict[tuple[str, str], ApprovalChallenge] = {}
        self._used_code_digests: set[str] = set()

    def get_or_create_session(self, cookie_value: str | None) -> tuple[str, str, bool]:
        """Return ``(session_id, csrf_token, is_new)`` for an incoming cookie."""
        if cookie_value and cookie_value in self._csrf_by_session:
            return cookie_value, self._csrf_by_session[cookie_value], False
        session_id = secrets.token_urlsafe(24)
        csrf_token = secrets.token_urlsafe(32)
        self._csrf_by_session[session_id] = csrf_token
        return session_id, csrf_token, True

    def verify_csrf(self, session_id: str, session_valid: bool, supplied: str | None) -> bool:
        """Constant-time validation of ``supplied`` against the session's CSRF token."""
        if not session_valid or not supplied:
            return False
        expected = self._csrf_by_session.get(session_id)
        if not expected:
            return False
        return secrets.compare_digest(supplied, expected)

    def issue_challenge(
        self,
        *,
        session_id: str,
        approval_request_digest: str,
        account_id: str,
        node_id: str,
        kind: str,
        canonical_payload_digest: str,
    ) -> str:
        """Return an active confirmation code bound to session, account, node, kind, and payload."""
        key = (session_id, approval_request_digest)
        existing = self._challenges.get(key)
        if (
            existing is not None
            and not existing.consumed
            and existing.account_id == account_id
            and existing.node_id == node_id
            and existing.kind == kind
            and existing.canonical_payload_digest == canonical_payload_digest
        ):
            return existing.code
        for _ in range(16):
            code = generate_approval_code()
            cdig = _code_digest(code)
            if cdig not in self._used_code_digests:
                self._challenges[key] = ApprovalChallenge(
                    code=code,
                    code_digest=cdig,
                    account_id=account_id,
                    node_id=node_id,
                    kind=kind,
                    canonical_payload_digest=canonical_payload_digest,
                )
                return code
        raise RuntimeError("failed to generate unique approval confirmation code")

    def verify_and_consume_code(
        self,
        *,
        session_id: str,
        approval_request_digest: str,
        account_id: str,
        node_id: str,
        kind: str,
        canonical_payload_digest: str,
        supplied_code: str | None,
    ) -> tuple[bool, str]:
        """Validate and consume a single-use per-approval confirmation code.

        Returns ``(ok, reason_detail)``. Never echoes the expected code.
        """
        if not supplied_code or not supplied_code.strip():
            return False, "Missing per-approval confirmation code."
        cleaned = supplied_code.strip()
        if not cleaned.isascii():
            return False, "Invalid per-approval confirmation code."
        supplied_digest = _code_digest(cleaned)
        if supplied_digest in self._used_code_digests:
            return False, "Per-approval confirmation code has already been used."

        key = (session_id, approval_request_digest)
        challenge = self._challenges.get(key)
        if challenge is None:
            return False, "No active approval confirmation challenge for this session."
        if challenge.consumed:
            return False, "Per-approval confirmation code has already been used."
        if (
            challenge.account_id != account_id
            or challenge.node_id != node_id
            or challenge.kind != kind
            or challenge.canonical_payload_digest != canonical_payload_digest
        ):
            return False, "Approval card binding changed since the confirmation code was issued."
        if not secrets.compare_digest(cleaned, challenge.code):
            return False, "Per-approval confirmation code does not match."

        challenge.consumed = True
        self._used_code_digests.add(challenge.code_digest)
        return True, "ok"

    def challenge_owner(self, *, session_id: str, approval_request_digest: str) -> str | None:
        """Return the owner ``account_id`` bound to an active challenge, if any."""
        challenge = self._challenges.get((session_id, approval_request_digest))
        if challenge is None or challenge.consumed:
            return None
        return challenge.account_id

    def invalidate_challenge(self, *, session_id: str, approval_request_digest: str) -> None:
        """Invalidate any open challenge for ``(session_id, approval_request_digest)``."""
        key = (session_id, approval_request_digest)
        challenge = self._challenges.get(key)
        if challenge is not None and not challenge.consumed:
            challenge.consumed = True
            self._used_code_digests.add(challenge.code_digest)


class ConsoleProblemError(Exception):
    """Structured console error rendered as RFC 9457 ``application/problem+json``."""

    def __init__(
        self,
        *,
        status: int,
        code: str,
        title: str,
        detail: str,
        reason_codes: Sequence[ReasonCode] = (),
        retryable: bool = False,
    ) -> None:
        self.status = status
        self.code = code
        self.title = title
        self.detail = detail
        self.reason_codes = tuple(reason_codes)
        self.retryable = retryable
        super().__init__(detail)


def problem_response(
    *,
    status: int,
    code: str,
    title: str,
    detail: str,
    instance: str | None = None,
    reason_codes: Sequence[ReasonCode] = (),
    retryable: bool = False,
) -> JSONResponse:
    """Build an RFC 9457 ``application/problem+json`` response with security headers."""
    payload: dict[str, Any] = {
        "type": f"urn:wwaa-poc:problem:{code}",
        "title": title,
        "status": status,
        "detail": detail,
        "instance": instance,
        "code": code,
        "reason_codes": [rc.value for rc in reason_codes],
        "retryable": retryable,
    }
    resp = JSONResponse(status_code=status, content=payload, media_type=PROBLEM_MEDIA_TYPE)
    apply_security_headers(resp)
    return resp


def apply_security_headers(response: Response) -> None:
    """Attach mandatory security headers (CSP, Referrer-Policy, framing, cache) to a response."""
    response.headers["Content-Security-Policy"] = APPROVAL_CSP
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"


def check_origin_header(raw_origin: str | None, expected_origin: str) -> tuple[bool, str]:
    """Enforce Ruling 6: accept only an explicit ``Origin`` equal to ``expected_origin``."""
    if raw_origin is None or not raw_origin.strip():
        return False, "Missing Origin header on state-changing request."
    if raw_origin.strip().lower() == "null":
        return False, "Origin: null is refused on state-changing requests."
    try:
        normalized = normalize_origin(raw_origin)
    except ValueError:
        return False, "Malformed Origin header."
    if normalized != expected_origin:
        return False, "Cross-origin state-changing request refused."
    return True, "ok"


def _emit_request_log(*, method: str, path: str, status: int, outcome: str) -> None:
    """Write one compact JSON access line to stdout containing no secret material."""
    line = json.dumps(
        {
            "service": "owner-console",
            "method": method,
            "path": path,
            "status": status,
            "outcome": outcome,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def install_console_security(
    app: FastAPI,
    *,
    public_origin: str,
    bind_address: str,
    store: SessionSecurityStore,
) -> None:
    """Install authority allowlist, Origin check, CSRF session, headers, and JSON logging."""
    expected_origin = normalize_origin(public_origin)
    origin_hostname = urlsplit(expected_origin).hostname
    allowed_names: set[str] = {"127.0.0.1", "localhost", "owner.localhost", "testserver"}
    if origin_hostname:
        allowed_names.add(origin_hostname.lower())
    if bind_address:
        allowed_names.add(bind_address.lower())

    app.state.public_origin = expected_origin
    app.state.security_store = store

    @app.middleware("http")
    async def console_security_middleware(
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        req_hostname = (request.url.hostname or "").lower()
        if req_hostname and req_hostname not in allowed_names:
            resp = problem_response(
                status=400,
                code="SCHEMA_INVALID",
                title="Invalid Request Authority",
                detail="Request authority is not on the owner-console allowlist.",
                instance=request.url.path,
            )
            _emit_request_log(
                method=request.method,
                path=request.url.path,
                status=resp.status_code,
                outcome="authority_refused",
            )
            return resp

        if request.method.upper() in UNSAFE_METHODS:
            ok_origin, origin_detail = check_origin_header(
                request.headers.get("origin"),
                expected_origin,
            )
            if not ok_origin:
                resp = problem_response(
                    status=403,
                    code="DENIED",
                    title="Origin Refused",
                    detail=origin_detail,
                    instance=request.url.path,
                    reason_codes=(ReasonCode.GRANT_RESTRICTED,),
                )
                _emit_request_log(
                    method=request.method,
                    path=request.url.path,
                    status=resp.status_code,
                    outcome="origin_refused",
                )
                return resp

        session_id, csrf_token, is_new = store.get_or_create_session(
            request.cookies.get(SESSION_COOKIE_NAME)
        )
        request.state.session_id = session_id
        request.state.csrf_token = csrf_token
        request.state.csrf_session_valid = not is_new

        response = await call_next(request)
        apply_security_headers(response)
        if is_new:
            response.set_cookie(
                key=SESSION_COOKIE_NAME,
                value=session_id,
                httponly=True,
                samesite="strict",
                secure=False,
                path="/",
            )
        _emit_request_log(
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            outcome="ok" if response.status_code < 400 else "error",
        )
        return response


__all__ = [
    "APPROVAL_CSP",
    "CSRF_FIELD_NAME",
    "CSRF_HEADER_NAME",
    "SESSION_COOKIE_NAME",
    "UNSAFE_METHODS",
    "ApprovalChallenge",
    "ConsoleProblemError",
    "SessionSecurityStore",
    "apply_security_headers",
    "check_origin_header",
    "generate_approval_code",
    "install_console_security",
    "problem_response",
]
