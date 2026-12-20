"""Public observation checks for the watchtower and local validators."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.errors import ReasonCode
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_ledger.evidence import (
    EquivocationResult,
    SignedStatement,
    evaluate_equivocation,
    verify_equivocation_evidence,
)


def capture_decision(first: SignedStatement, second: SignedStatement, key_record: Mapping[str, Any]) -> ReasonCode:
    """Refuse capture on two verified contradictory statements for the same coordinate."""
    if any((s.body or {}).get("schema") != "wwaa-poc/obs.statement/1" for s in (first, second)):
        return ReasonCode.NOT_MECHANICAL
    result = evaluate_equivocation(first, second, key_record)
    if not result.is_equivocation:
        return result.reason_code
    if any(s.signature["ctx"]["audience"] != LEDGER_PRINCIPAL for s in (first, second)):
        return ReasonCode.RECIPIENT_NOT_ALLOWED
    return ReasonCode.EVIDENCE_EQUIVOCATED


def verify_observation_pair(
    evidence: Mapping[str, Any], key_record: Mapping[str, Any],
    first: Mapping[str, Any] | None, second: Mapping[str, Any] | None,
) -> EquivocationResult:
    """Verify a digest-only wire proof against both retained statement bodies."""
    if evidence.get("slot_type") != "observation" or first is None or second is None:
        return EquivocationResult(False, ReasonCode.NOT_MECHANICAL, "two observation bodies are required")
    result = verify_equivocation_evidence(evidence, key_record, first_body=first, second_body=second)
    if result.is_equivocation:
        for side in ("first_signature", "second_signature"):
            if evidence[side]["ctx"]["audience"] != LEDGER_PRINCIPAL:
                return EquivocationResult(False, ReasonCode.RECIPIENT_NOT_ALLOWED, "unexpected audience")
    return result
