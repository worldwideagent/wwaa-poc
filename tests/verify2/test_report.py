"""Tests for wwaa_verify2.report (canonical verification report rendering)."""

from __future__ import annotations

import pytest
from wwaa_verify2 import digest, jcs, report


@pytest.mark.unit
def test_report_canonical_bytes_and_determinism() -> None:
    r1 = report.VerificationReport(
        verdict="ALLOW",
        reason_codes=(),
        checks=(
            report.CheckResult(name="jcs", passed=True, detail={"b": 2, "a": 1}),
            report.CheckResult(name="slhdsa", passed=True, detail={"count": 3}),
        ),
        summary={"z_root": "s512:" + "0" * 128, "a_epoch": 1},
    )
    r2 = report.VerificationReport(
        verdict="ALLOW",
        reason_codes=(),
        checks=(
            report.CheckResult(name="jcs", passed=True, detail={"a": 1, "b": 2}),
            report.CheckResult(name="slhdsa", passed=True, detail={"count": 3}),
        ),
        summary={"a_epoch": 1, "z_root": "s512:" + "0" * 128},
    )

    b1 = report.render_report(r1)
    b2 = report.render_report(r2)
    assert jcs.is_canonical(b1)
    assert b1 == b2
    assert report.reports_match(b1, b2)

    d1 = report.report_digest(r1)
    assert len(digest.parse_digest(d1)) == 64
    assert d1 == report.report_digest(r2)


@pytest.mark.unit
def test_report_reason_code_dedup_and_mismatch_detection() -> None:
    r_deny = report.VerificationReport(
        verdict="DENY",
        reason_codes=("TERM_CID_MISMATCH", "BUDGET_EXCEEDED", "BUDGET_EXCEEDED"),
    )
    rendered = report.render_report(r_deny)
    parsed = jcs.verify_canonical(rendered)
    assert parsed["reason_codes"] == ["BUDGET_EXCEEDED", "TERM_CID_MISMATCH"]

    # Non-canonical whitespace formatting must never match canonical bytes.
    pretty = b'{"verdict": "DENY"}'
    assert not report.reports_match(pretty, pretty)

    r_other = report.VerificationReport(verdict="INDETERMINATE", reason_codes=("STATUS_WATERMARK_STALE",))
    assert not report.reports_match(rendered, report.render_report(r_other))


@pytest.mark.unit
def test_report_validation_rejects_bad_verdicts_and_floats() -> None:
    with pytest.raises(report.ReportError):
        report.VerificationReport(verdict="MAYBE")
    with pytest.raises(report.ReportError):
        report.CheckResult(name="", passed=True)
    with pytest.raises(report.ReportError):
        report.render_report({"verdict": "BAD"})
    with pytest.raises(jcs.JCSFloatError):
        report.render_report(report.VerificationReport(verdict="ALLOW", summary={"score": 0.5}))
