"""Minimal canonical verification report renderer for wwaa_verify2.

Renders a deterministic verification report as RFC 8785 canonical JSON bytes so
that two independent implementations (liboqs-backed primary runtime and this
stdlib-only verifier) can compare their reports byte for byte.

A later work package builds the full exit-bundle verification layer on top of
these primitives; this module intentionally remains minimal and domain-agnostic.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .digest import tagged_digest_text
from .jcs import canonicalize, is_canonical

REPORT_SCHEMA_VERSION: str = "wwaa-poc.verify-report/1"
REPORT_DIGEST_TAG: str = "wwaa-poc/v1/verify_report"
VALID_VERDICTS: frozenset[str] = frozenset({"ALLOW", "DENY", "INDETERMINATE"})


class ReportError(ValueError):
    """Raised when a verification report has an invalid structure or verdict."""


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one named verification check inside a VerificationReport."""

    name: str
    passed: bool
    detail: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ReportError("check name must be a non-empty string")
        if not isinstance(self.passed, bool):
            raise ReportError("check passed flag must be a bool")
        if not isinstance(self.detail, Mapping):
            raise ReportError("check detail must be a mapping")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "detail": dict(self.detail),
        }


@dataclass(frozen=True)
class VerificationReport:
    """Comparable verification report rendered to canonical RFC 8785 JSON bytes."""

    verdict: str
    reason_codes: tuple[str, ...] = ()
    checks: tuple[CheckResult, ...] = ()
    summary: Mapping[str, Any] = field(default_factory=dict)
    schema_version: str = REPORT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.verdict not in VALID_VERDICTS:
            raise ReportError(
                f"invalid verdict {self.verdict!r}; expected one of {sorted(VALID_VERDICTS)}"
            )
        if not isinstance(self.schema_version, str) or not self.schema_version:
            raise ReportError("schema_version must be a non-empty string")
        for code in self.reason_codes:
            if not isinstance(code, str) or not code:
                raise ReportError(f"invalid reason code: {code!r}")
        for check in self.checks:
            if not isinstance(check, CheckResult):
                raise ReportError(f"checks entries must be CheckResult, got {type(check).__name__}")
        if not isinstance(self.summary, Mapping):
            raise ReportError("summary must be a mapping")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdict": self.verdict,
            "reason_codes": sorted(set(self.reason_codes)),
            "checks": [c.to_dict() for c in self.checks],
            "summary": dict(self.summary),
        }


def render_report(report: VerificationReport | Mapping[str, Any]) -> bytes:
    """Render a VerificationReport (or plain report mapping) to canonical JCS bytes."""
    if isinstance(report, VerificationReport):
        payload: dict[str, Any] = report.to_dict()
    elif isinstance(report, Mapping):
        verdict = report.get("verdict")
        if verdict not in VALID_VERDICTS:
            raise ReportError(
                f"invalid verdict {verdict!r}; expected one of {sorted(VALID_VERDICTS)}"
            )
        payload = dict(report)
    else:
        raise TypeError(
            f"expected VerificationReport or Mapping, got {type(report).__name__}"
        )
    return canonicalize(payload)


def report_digest(
    report: VerificationReport | Mapping[str, Any],
    *,
    tag: str = REPORT_DIGEST_TAG,
) -> str:
    """Return the ``s512:<128 hex>`` tagged digest of a rendered verification report."""
    return tagged_digest_text(tag, render_report(report))


def reports_match(report_a: bytes, report_b: bytes) -> bool:
    """Return True iff both byte strings are canonical JCS and byte-identical."""
    if not isinstance(report_a, bytes) or not isinstance(report_b, bytes):
        return False
    if not is_canonical(report_a) or not is_canonical(report_b):
        return False
    return hmac.compare_digest(report_a, report_b)
