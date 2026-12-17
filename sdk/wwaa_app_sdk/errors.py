"""Typed error hierarchy for Local Agent API v1 problem+json responses.

Every error code mirrors ``ProblemDetail.code`` from the OpenAPI snapshot
(derived from ``wwaa_core.errors.ApiErrorCode`` plus 404/501) without
importing any protocol package.
"""

from __future__ import annotations

import httpx
from pydantic import ValidationError

from wwaa_app_sdk.models import ProblemDetail, ReasonCode


class AgentApiError(Exception):
    """Base error raised when the Local Agent API answers with a non-2xx status."""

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


def error_from_response(response: httpx.Response) -> AgentApiError:
    """Decode an error HTTP response into the matching typed ``AgentApiError`` subclass."""
    problem: ProblemDetail | None = None
    try:
        raw = response.json()
    except ValueError:
        raw = None

    if isinstance(raw, dict):
        try:
            problem = ProblemDetail.model_validate(raw)
        except ValidationError:
            problem = None

    if problem is not None:
        cls = ERROR_CLASS_BY_CODE.get(problem.code, AgentApiError)
        return cls(
            status_code=response.status_code,
            code=problem.code,
            title=problem.title,
            detail=problem.detail,
            reason_codes=tuple(problem.reason_codes),
            operation_id=problem.operation_id,
            retryable=problem.retryable,
            evidence_ref=problem.evidence_ref,
            instance=problem.instance,
            problem=problem,
        )

    fallback_code = "HTTP_ERROR"
    if isinstance(raw, dict) and isinstance(raw.get("code"), str):
        fallback_code = raw["code"]
    cls = ERROR_CLASS_BY_CODE.get(fallback_code, AgentApiError)
    return cls(
        status_code=response.status_code,
        code=fallback_code,
        title=response.reason_phrase or "HTTP Error",
        detail=response.text[:256] or f"HTTP {response.status_code}",
        retryable=response.status_code in {429, 503},
        problem=None,
    )


__all__ = [
    "AgentApiError",
    "CapabilityMissingError",
    "ERROR_CLASS_BY_CODE",
    "IdempotencyKeyReusedError",
    "NotFoundError",
    "NotImplementedApiError",
    "ProposalTooLargeError",
    "QuotaLimitError",
    "RevisionConflictError",
    "SchemaInvalidError",
    "TokenInvalidError",
    "UnsupportedAppSchemaError",
    "VerificationUnavailableError",
    "error_from_response",
]
