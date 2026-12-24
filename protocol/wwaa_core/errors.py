"""Decisions, stages and reason codes.

Spellings are reference C1 §9, after that note's superseded-spellings table.
``EXTENSION_MISSING`` is not in C1: the node ports need a fail-closed code and
C1 has none for a missing extension. It is a PoC addition.

``VERIFICATION_UNAVAILABLE`` is both an indeterminate reason (sub-state
``STALE``) and an API error (HTTP 503, no decision). The two enums keep the
same spelling for the two contexts C1 separates.
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum


class Decision(Enum):
    """Three-way result. Anything but ALLOW stops the operation (RGT-012, v5.6.2 folio 125)."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    INDETERMINATE = "INDETERMINATE"


class SubState(Enum):
    """Sub-state of INDETERMINATE only.

    C1 also lists DISPATCHED and CONFIRMED under ALLOW. Those are operation
    stages, and the plan's frozen names keep this set to three.
    """

    NEEDS_APPROVAL = "NEEDS_APPROVAL"
    PENDING = "PENDING"
    STALE = "STALE"


class Stage(Enum):
    """Operation lifecycle stage. One spelling each (plan frozen names, C1 §9)."""

    DRAFT = "DRAFT"
    ELIGIBLE = "ELIGIBLE"
    RESERVED = "RESERVED"
    DISPATCHED = "DISPATCHED"
    UNKNOWN = "UNKNOWN"
    CONFIRMED = "CONFIRMED"
    SETTLED = "SETTLED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"


class ReasonCode(Enum):
    """Gate, border and ledger reason codes.

    The first fifteen are C1's DENY row. The next six are the INDETERMINATE
    row. The border block is C1's mesh/ledger list, then the seven amendment-1
    DENY-class border codes, then the finding ``EQUIVOCATION_PROVEN``.
    ``EXTENSION_MISSING`` is a PoC addition. C1 retired
    ``RIGHTS_INDETERMINATE`` in favour of ``VERIFICATION_UNAVAILABLE``.
    ``OPERATION_ID_MISMATCH`` is the ledger refusal when a signed context
    names a different operation id from the request.
    ``APPROVAL_CONSUMED`` is the refusal when an approval was already used.
    ``PAYLOAD_DIGEST_MISMATCH`` is the gate refusal when a proposed outbound
    record does not match the draft and pinned terms. A promotion whose
    expected head moved is the API error ``REVISION_CONFLICT``, not a new
    reason code. ``HEAD_CONFLICT`` remains retired.
    """

    UNTYPED_PROPOSAL = "UNTYPED_PROPOSAL"
    ACTION_NOT_IN_MANDATE = "ACTION_NOT_IN_MANDATE"
    RECIPIENT_NOT_ALLOWED = "RECIPIENT_NOT_ALLOWED"
    DATA_SCOPE_EXCEEDED = "DATA_SCOPE_EXCEEDED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    FEE_LIMIT_EXCEEDED = "FEE_LIMIT_EXCEEDED"
    MANDATE_EXPIRED = "MANDATE_EXPIRED"
    POLICY_EPOCH_SUPERSEDED = "POLICY_EPOCH_SUPERSEDED"
    KEY_NOT_IN_KEYSET = "KEY_NOT_IN_KEYSET"
    TERMS_NOT_PINNED = "TERMS_NOT_PINNED"
    TERM_CID_MISMATCH = "TERM_CID_MISMATCH"
    UNKNOWN_CRITICAL_EXTENSION = "UNKNOWN_CRITICAL_EXTENSION"
    GRANT_RESTRICTED = "GRANT_RESTRICTED"
    DELEGATION_WIDENING = "DELEGATION_WIDENING"
    WRITER_FENCED = "WRITER_FENCED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    RESERVATION_PENDING = "RESERVATION_PENDING"
    EFFECT_UNKNOWN = "EFFECT_UNKNOWN"
    STATUS_WATERMARK_STALE = "STATUS_WATERMARK_STALE"
    VERIFICATION_UNAVAILABLE = "VERIFICATION_UNAVAILABLE"
    PROCEDURE_NOT_CURRENT = "PROCEDURE_NOT_CURRENT"
    MANDATE_ISSUER_NOT_COLD_ROOT = "MANDATE_ISSUER_NOT_COLD_ROOT"
    PRINCIPAL_MISMATCH = "PRINCIPAL_MISMATCH"
    POLICY_UPDATE_NOT_COLD_ROOT = "POLICY_UPDATE_NOT_COLD_ROOT"
    POLICY_EPOCH_CAS_CONFLICT = "POLICY_EPOCH_CAS_CONFLICT"
    ROYALTY_NO_UTILIZATION_EVENT = "ROYALTY_NO_UTILIZATION_EVENT"
    EVIDENCE_SIGNATURE_INVALID = "EVIDENCE_SIGNATURE_INVALID"
    NOT_MECHANICAL = "NOT_MECHANICAL"
    COORDINATE_ALREADY_SIGNED = "COORDINATE_ALREADY_SIGNED"
    EVIDENCE_EQUIVOCATED = "EVIDENCE_EQUIVOCATED"
    PAYLOAD_DIGEST_MISMATCH = "PAYLOAD_DIGEST_MISMATCH"
    NOT_YET_VALID = "NOT_YET_VALID"
    VALIDITY_EXPIRED = "VALIDITY_EXPIRED"
    NONCE_REPLAY = "NONCE_REPLAY"
    COSIGN_MISSING = "COSIGN_MISSING"
    COSIGN_SAME_KEY = "COSIGN_SAME_KEY"
    SLOT_MISMATCH = "SLOT_MISMATCH"
    EQUIVOCATION_PROVEN = "EQUIVOCATION_PROVEN"
    EXTENSION_MISSING = "EXTENSION_MISSING"
    OPERATION_ID_MISMATCH = "OPERATION_ID_MISMATCH"
    APPROVAL_CONSUMED = "APPROVAL_CONSUMED"


class ApiErrorCode(Enum):
    """Problem+json codes that carry no decision (C1 §9)."""

    SCHEMA_INVALID = "SCHEMA_INVALID"
    TOKEN_INVALID = "TOKEN_INVALID"
    CAPABILITY_MISSING = "CAPABILITY_MISSING"
    IDEMPOTENCY_KEY_REUSED = "IDEMPOTENCY_KEY_REUSED"
    REVISION_CONFLICT = "REVISION_CONFLICT"
    PROPOSAL_TOO_LARGE = "PROPOSAL_TOO_LARGE"
    UNSUPPORTED_APP_SCHEMA = "UNSUPPORTED_APP_SCHEMA"
    QUOTA_LIMIT = "QUOTA_LIMIT"
    VERIFICATION_UNAVAILABLE = "VERIFICATION_UNAVAILABLE"


API_ERROR_STATUS: dict[ApiErrorCode, int] = {
    ApiErrorCode.SCHEMA_INVALID: 400,
    ApiErrorCode.TOKEN_INVALID: 401,
    ApiErrorCode.CAPABILITY_MISSING: 403,
    ApiErrorCode.IDEMPOTENCY_KEY_REUSED: 409,
    ApiErrorCode.REVISION_CONFLICT: 409,
    ApiErrorCode.PROPOSAL_TOO_LARGE: 413,
    ApiErrorCode.UNSUPPORTED_APP_SCHEMA: 422,
    ApiErrorCode.QUOTA_LIMIT: 429,
    ApiErrorCode.VERIFICATION_UNAVAILABLE: 503,
}

# C1 names only POLICY_EPOCH_CAS_CONFLICT as 409. Other border statuses are the
# class defaults: DENY 403, conflict 409, INDETERMINATE 503.
BORDER_CONFLICT_CODES: frozenset[ReasonCode] = frozenset({ReasonCode.POLICY_EPOCH_CAS_CONFLICT})

DENY_REASONS: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.UNTYPED_PROPOSAL,
        ReasonCode.ACTION_NOT_IN_MANDATE,
        ReasonCode.RECIPIENT_NOT_ALLOWED,
        ReasonCode.DATA_SCOPE_EXCEEDED,
        ReasonCode.BUDGET_EXCEEDED,
        ReasonCode.FEE_LIMIT_EXCEEDED,
        ReasonCode.MANDATE_EXPIRED,
        ReasonCode.POLICY_EPOCH_SUPERSEDED,
        ReasonCode.KEY_NOT_IN_KEYSET,
        ReasonCode.TERMS_NOT_PINNED,
        ReasonCode.TERM_CID_MISMATCH,
        ReasonCode.UNKNOWN_CRITICAL_EXTENSION,
        ReasonCode.GRANT_RESTRICTED,
        ReasonCode.DELEGATION_WIDENING,
        ReasonCode.WRITER_FENCED,
    }
)

INDETERMINATE_REASONS: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.APPROVAL_REQUIRED,
        ReasonCode.RESERVATION_PENDING,
        ReasonCode.EFFECT_UNKNOWN,
        ReasonCode.STATUS_WATERMARK_STALE,
        ReasonCode.VERIFICATION_UNAVAILABLE,
        ReasonCode.PROCEDURE_NOT_CURRENT,
    }
)

BORDER_REASONS: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT,
        ReasonCode.PRINCIPAL_MISMATCH,
        ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
        ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
        ReasonCode.ROYALTY_NO_UTILIZATION_EVENT,
        ReasonCode.EVIDENCE_SIGNATURE_INVALID,
        ReasonCode.NOT_MECHANICAL,
        ReasonCode.COORDINATE_ALREADY_SIGNED,
        ReasonCode.EVIDENCE_EQUIVOCATED,
        ReasonCode.PAYLOAD_DIGEST_MISMATCH,
        ReasonCode.NOT_YET_VALID,
        ReasonCode.VALIDITY_EXPIRED,
        ReasonCode.NONCE_REPLAY,
        ReasonCode.COSIGN_MISSING,
        ReasonCode.COSIGN_SAME_KEY,
        ReasonCode.SLOT_MISMATCH,
        ReasonCode.OPERATION_ID_MISMATCH,
    }
)

FINDING_REASONS: frozenset[ReasonCode] = frozenset({ReasonCode.EQUIVOCATION_PROVEN})

POC_REASONS: frozenset[ReasonCode] = frozenset(
    {ReasonCode.EXTENSION_MISSING, ReasonCode.APPROVAL_CONSUMED}
)

# Primary indeterminate code must match the sub-state (C1's rows).
SUBSTATE_REASONS: dict[SubState, frozenset[ReasonCode]] = {
    SubState.NEEDS_APPROVAL: frozenset({ReasonCode.APPROVAL_REQUIRED}),
    SubState.PENDING: frozenset({ReasonCode.RESERVATION_PENDING, ReasonCode.EFFECT_UNKNOWN}),
    SubState.STALE: frozenset(
        {
            ReasonCode.STATUS_WATERMARK_STALE,
            ReasonCode.VERIFICATION_UNAVAILABLE,
            ReasonCode.PROCEDURE_NOT_CURRENT,
        }
    ),
}


class DecisionError(Exception):
    """A stop that carries a decision and at least one reason code.

    ``decision`` is never ALLOW. ``reason_codes[0]`` is the primary code, the
    first failure in the gate's fixed order (C1: reason_codes[0] is that failure).
    """

    def __init__(self, decision: Decision, reason_codes: Sequence[ReasonCode], detail: str = "") -> None:
        if not isinstance(decision, Decision) or decision is Decision.ALLOW:
            raise ValueError("DecisionError requires DENY or INDETERMINATE")
        if not reason_codes or any(not isinstance(code, ReasonCode) for code in reason_codes):
            raise ValueError("DecisionError requires one or more ReasonCode values")
        self.decision = decision
        self.reason_codes = tuple(reason_codes)
        self.detail = detail
        super().__init__(detail or self.reason_codes[0].value)
