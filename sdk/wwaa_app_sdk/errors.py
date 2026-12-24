"""Typed error hierarchy for Local Agent API v1 problem+json responses.

Every error code mirrors ``ProblemDetail.code`` from the OpenAPI snapshot
(derived from ``wwaa_core.errors.ApiErrorCode`` plus 404/501) without
importing any protocol package.
"""

from __future__ import annotations

import json

import httpx
from pydantic import ValidationError

from wwaa_app_sdk.models import ProblemDetail, ReasonCode


class AgentApiError(Exception):
    """Base error for a request to the Local Agent API that did not succeed."""

    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        title: str,
        detail: str,
        reason_codes: tuple[ReasonCode, ...] = (),
        operation_id: str | None = None,
        retryable: bool = False,
        evidence_ref: str | None = None,
        instance: str | None = None,
        problem: ProblemDetail | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.title = title
        self.detail = detail
        self.reason_codes = reason_codes
        self.operation_id = operation_id
        self.retryable = retryable
        self.evidence_ref = evidence_ref
        self.instance = instance
        self.problem = problem
        super().__init__(f"[{status_code} {code}] {detail}")


class SchemaInvalidError(AgentApiError):
    """HTTP 400 SCHEMA_INVALID: malformed JSON, missing header or schema violation."""


class TokenInvalidError(AgentApiError):
    """HTTP 401 TOKEN_INVALID: missing, malformed or unrecognised bearer token."""


class CapabilityMissingError(AgentApiError):
    """HTTP 403 CAPABILITY_MISSING: valid token lacks the route's required capability."""


class NotFoundError(AgentApiError):
    """HTTP 404 NOT_FOUND: requested resource does not exist on this node."""


class IdempotencyKeyReusedError(AgentApiError):
    """HTTP 409 IDEMPOTENCY_KEY_REUSED: idempotency key reused with a different request body."""


class RevisionConflictError(AgentApiError):
    """HTTP 409 REVISION_CONFLICT: compare-and-swap expected head did not match."""


class ProposalTooLargeError(AgentApiError):
    """HTTP 413 PROPOSAL_TOO_LARGE: request payload exceeded the node's byte cap."""


class UnsupportedAppSchemaError(AgentApiError):
    """HTTP 422 UNSUPPORTED_APP_SCHEMA: unknown or unsupported app_schema_cid."""


class QuotaLimitError(AgentApiError):
    """HTTP 429 QUOTA_LIMIT: caller exceeded the node's rate or quota limit."""


class NotImplementedApiError(AgentApiError):
    """HTTP 501 NOT_IMPLEMENTED: backend has not implemented this endpoint."""


class VerificationUnavailableError(AgentApiError):
    """HTTP 503 VERIFICATION_UNAVAILABLE: node cannot verify state right now."""


ERROR_CLASS_BY_CODE: dict[str, type[AgentApiError]] = {
    "SCHEMA_INVALID": SchemaInvalidError,
    "TOKEN_INVALID": TokenInvalidError,
    "CAPABILITY_MISSING": CapabilityMissingError,
    "NOT_FOUND": NotFoundError,
    "IDEMPOTENCY_KEY_REUSED": IdempotencyKeyReusedError,
    "REVISION_CONFLICT": RevisionConflictError,
    "PROPOSAL_TOO_LARGE": ProposalTooLargeError,
    "UNSUPPORTED_APP_SCHEMA": UnsupportedAppSchemaError,
    "QUOTA_LIMIT": QuotaLimitError,
    "NOT_IMPLEMENTED": NotImplementedApiError,
    "VERIFICATION_UNAVAILABLE": VerificationUnavailableError,
}


class NodeUnreachable(AgentApiError):
    """The write was not sent, because no connection to the node could be opened. Nothing happened."""

    def __init__(self, *, operation: str) -> None:
        self.operation = operation
        super().__init__(
            status_code=0,
            code="NODE_UNREACHABLE",
            title="Node Unreachable",
            detail=f"{operation} was not sent: the node cannot be reached. It is safe to try again.",
            retryable=True,
        )


class OutcomeUnknown(AgentApiError):
    """The write may have reached the node, and no usable answer came back.

    Do not treat this as a refusal and do not start a new operation. Read the
    operation by ``operation_id``, or find it by ``proposal_id``. Sending the
    same body with the same ``idempotency_key`` returns the stored answer.
    ``status_code`` is 0 when no HTTP status was received.
    """

    def __init__(
        self,
        *,
        operation: str,
        why: str,
        status_code: int = 0,
        idempotency_key: str | None = None,
        proposal_id: str | None = None,
        operation_id: str | None = None,
    ) -> None:
        self.operation = operation
        self.idempotency_key = idempotency_key
        self.proposal_id = proposal_id
        super().__init__(
            status_code=status_code,
            code="OUTCOME_UNKNOWN",
            title="Outcome Unknown",
            detail=(
                f"{operation} may have been carried out: {why}. "
                "Read its status before you do anything else."
            ),
            operation_id=operation_id,
            retryable=False,
        )


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def error_from_response(response: httpx.Response, *, secret: str | None = None) -> AgentApiError:
    """Decode an error HTTP response into the matching typed ``AgentApiError`` subclass.

    Every readable member is kept when the body as a whole does not match the
    schema. Only the node can call a request retryable. ``secret`` is removed
    from all text, because a proxy may repeat the request in its error page.
    """
    body = response.text
    if secret:
        body = body.replace(secret, "<redacted>")
    try:
        raw = json.loads(body)
    except ValueError:
        raw = None
    if not isinstance(raw, dict):
        raw = {}
    try:
        problem: ProblemDetail | None = ProblemDetail.model_validate(raw)
    except ValidationError:
        problem = None

    code = _text(raw.get("code")) or "HTTP_ERROR"
    reasons = raw.get("reason_codes")
    cls = ERROR_CLASS_BY_CODE.get(code, AgentApiError)
    return cls(
        status_code=response.status_code,
        code=code,
        title=_text(raw.get("title")) or response.reason_phrase or "HTTP Error",
        detail=_text(raw.get("detail")) or body[:256] or f"HTTP {response.status_code}",
        reason_codes=tuple(ReasonCode(r) for r in reasons if _text(r)) if isinstance(reasons, list) else (),
        operation_id=_text(raw.get("operation_id")),
        retryable=raw.get("retryable") is True,
        evidence_ref=_text(raw.get("evidence_ref")),
        instance=_text(raw.get("instance")),
        problem=problem,
    )


def operation_named_in(response: httpx.Response) -> str | None:
    """Return the operation id in a body that could not be used as a whole."""
    try:
        body = response.json()
    except ValueError:
        return None
    return _text(body.get("operation_id")) if isinstance(body, dict) else None


def outcome_is_unclear(response: httpx.Response, error: Exception) -> bool:
    """Return True when an error answer to a write does not say that the node refused it.

    A server error counts as a refusal only as the node's own typed problem. An
    untyped one can come from a proxy or from a crash after the work was done.
    """
    if response.is_success:
        return True
    return response.is_server_error and getattr(error, "problem", None) is None


__all__ = [
    "AgentApiError",
    "CapabilityMissingError",
    "ERROR_CLASS_BY_CODE",
    "IdempotencyKeyReusedError",
    "NodeUnreachable",
    "NotFoundError",
    "NotImplementedApiError",
    "OutcomeUnknown",
    "ProposalTooLargeError",
    "QuotaLimitError",
    "RevisionConflictError",
    "SchemaInvalidError",
    "TokenInvalidError",
    "UnsupportedAppSchemaError",
    "VerificationUnavailableError",
    "error_from_response",
    "operation_named_in",
    "outcome_is_unclear",
]
