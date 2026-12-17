"""Unit tests for Part 1: pure deterministic turnover predicate computation."""

from __future__ import annotations

import math

import pytest
from pydantic import ValidationError
from turnover_oracle.predicate import (
    MODULE_ADDRESS,
    MODULE_TITLE,
    PREDICATE_VERSION,
    AcousticReadings,
    HvacReadings,
    TelemetrySummary,
    TurnoverInvariants,
    UnsignedPredicateResult,
    evaluate_turnover_predicate,
)


def _passing_summary() -> TelemetrySummary:
    return TelemetrySummary(
        acoustic=AcousticReadings(peak_db=61.5, avg_db=42.0, measurement_window_minutes=60),
        hvac=HvacReadings(
            indoor_temp_c=20.5,
            pipe_temp_c=14.0,
            ventilation_ach=0.55,
            humidity_pct=45.0,
        ),
        stay_ref="booking-2-historic-two-flat",
        observation_slot="slot-checkout-b2",
        lock_checkout_timestamp="2026-12-19T11:00:00Z",
        pre_cleaner_checklist_digest="s512:" + "a" * 128,
        post_cleaner_checklist_digest="s512:" + "b" * 128,
    )


@pytest.mark.unit
@pytest.mark.apps
def test_passing_telemetry_produces_unsigned_pass_result() -> None:
    summary = _passing_summary()
    result = evaluate_turnover_predicate(summary)

    assert isinstance(result, UnsignedPredicateResult)
    assert result.verdict == "PASS"
    assert result.passed is True
    assert result.module_title == MODULE_TITLE
    assert result.module_title == "SmartTurnover & Acoustic/HVAC Invariant Verifier v1"
    assert result.module_address == MODULE_ADDRESS
    assert result.module_address == "wwap://maya/turnover-verifier-v1"
    assert result.predicate_version == PREDICATE_VERSION
    assert result.failed_invariants == ()
    assert len(result.invariants_checked) == 7
    assert all(check.passed for check in result.invariants_checked)
    assert result.inputs_relied_on["acoustic"]["peak_db"] == 61.5
    assert result.inputs_relied_on["hvac"]["pipe_temp_c"] == 14.0
    assert result.inputs_relied_on["stay_ref"] == "booking-2-historic-two-flat"

    # Unsigned contract: no signature or signing key fields exist on the result.
    dumped = result.model_dump()
    for forbidden in ("signature", "sig", "attestation", "key_id", "signed_bytes"):
        assert forbidden not in dumped
        assert not hasattr(result, forbidden)


@pytest.mark.unit
@pytest.mark.apps
def test_predicate_is_pure_and_deterministic() -> None:
    s1 = _passing_summary()
    s2 = _passing_summary()

    r1 = evaluate_turnover_predicate(s1)
    r2 = evaluate_turnover_predicate(s2)

    assert r1 == r2
    assert r1.model_dump_json() == r2.model_dump_json()


@pytest.mark.unit
@pytest.mark.apps
def test_boundary_exact_thresholds_pass() -> None:
    inv = TurnoverInvariants()
    summary_low = TelemetrySummary(
        acoustic=AcousticReadings(peak_db=inv.max_peak_db, avg_db=inv.max_avg_db),
        hvac=HvacReadings(
            indoor_temp_c=inv.min_indoor_temp_c,
            pipe_temp_c=inv.min_pipe_temp_c,
            ventilation_ach=inv.min_ventilation_ach,
            humidity_pct=inv.max_humidity_pct,
        ),
        invariants=inv,
    )
    summary_high = TelemetrySummary(
        acoustic=AcousticReadings(peak_db=0.0, avg_db=0.0),
        hvac=HvacReadings(
            indoor_temp_c=inv.max_indoor_temp_c,
            pipe_temp_c=inv.min_pipe_temp_c,
            ventilation_ach=inv.min_ventilation_ach,
            humidity_pct=0.0,
        ),
        invariants=inv,
    )

    assert evaluate_turnover_predicate(summary_low).verdict == "PASS"
    assert evaluate_turnover_predicate(summary_high).verdict == "PASS"


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize(
    ("acoustic_overrides", "hvac_overrides", "expected_failed_id"),
    [
        ({"peak_db": 75.1}, {}, "acoustic.peak_db_max"),
        ({"peak_db": 60.0, "avg_db": 55.1}, {}, "acoustic.avg_db_max"),
        ({}, {"indoor_temp_c": 15.9}, "hvac.indoor_temp_band"),
        ({}, {"indoor_temp_c": 26.1}, "hvac.indoor_temp_band"),
        ({}, {"pipe_temp_c": 4.9}, "hvac.pipe_freeze_min"),
        ({}, {"ventilation_ach": 0.34}, "hvac.ventilation_ach_min"),
        ({}, {"humidity_pct": 65.1}, "hvac.humidity_pct_max"),
    ],
)
def test_each_invariant_violation_causes_fail(
    acoustic_overrides: dict[str, float],
    hvac_overrides: dict[str, float],
    expected_failed_id: str,
) -> None:
    acoustic_data = {"peak_db": 55.0, "avg_db": 40.0, **acoustic_overrides}
    hvac_data = {
        "indoor_temp_c": 21.0,
        "pipe_temp_c": 12.0,
        "ventilation_ach": 0.5,
        "humidity_pct": 45.0,
        **hvac_overrides,
    }
    summary = TelemetrySummary(
        acoustic=AcousticReadings(**acoustic_data),
        hvac=HvacReadings(**hvac_data),
    )

    result = evaluate_turnover_predicate(summary)
    assert result.verdict == "FAIL"
    assert result.passed is False
    assert result.failed_invariants == (expected_failed_id,)
    failed_checks = [c for c in result.invariants_checked if not c.passed]
    assert len(failed_checks) == 1
    assert failed_checks[0].invariant_id == expected_failed_id


@pytest.mark.unit
@pytest.mark.apps
def test_custom_invariants_are_respected_and_recorded() -> None:
    strict = TurnoverInvariants(
        max_peak_db=60.0,
        max_avg_db=45.0,
        min_indoor_temp_c=19.0,
        max_indoor_temp_c=23.0,
        min_pipe_temp_c=10.0,
        min_ventilation_ach=0.50,
        max_humidity_pct=55.0,
    )
    summary = TelemetrySummary(
        acoustic=AcousticReadings(peak_db=62.0, avg_db=44.0),
        hvac=HvacReadings(
            indoor_temp_c=21.0,
            pipe_temp_c=11.0,
            ventilation_ach=0.60,
            humidity_pct=50.0,
        ),
        invariants=strict,
    )
    result = evaluate_turnover_predicate(summary)
    assert result.verdict == "FAIL"
    assert result.failed_invariants == ("acoustic.peak_db_max",)
    assert result.inputs_relied_on["invariants"]["max_peak_db"] == 60.0


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize("bad_key", ["raw_audio", "audio_bytes", "audio_waveform"])
def test_raw_audio_payload_is_rejected(bad_key: str) -> None:
    with pytest.raises(ValidationError, match="Raw audio payloads are forbidden"):
        AcousticReadings.model_validate({"peak_db": 50.0, "avg_db": 40.0, bad_key: "base64..."})

    with pytest.raises(ValidationError, match="Raw audio payloads are forbidden"):
        TelemetrySummary.model_validate(
            {
                "acoustic": {"peak_db": 50.0, "avg_db": 40.0},
                "hvac": {
                    "indoor_temp_c": 20.0,
                    "pipe_temp_c": 12.0,
                    "ventilation_ach": 0.5,
                    "humidity_pct": 45.0,
                },
                bad_key: "bytes",
            }
        )


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize("bad_num", [math.nan, math.inf, -math.inf])
def test_non_finite_readings_are_rejected(bad_num: float) -> None:
    with pytest.raises(ValidationError, match="finite"):
        AcousticReadings(peak_db=bad_num, avg_db=40.0)
    with pytest.raises(ValidationError, match="finite"):
        HvacReadings(
            indoor_temp_c=bad_num,
            pipe_temp_c=10.0,
            ventilation_ach=0.5,
            humidity_pct=40.0,
        )


@pytest.mark.unit
@pytest.mark.apps
def test_inconsistent_readings_and_bounds_are_rejected() -> None:
    with pytest.raises(ValidationError):
        AcousticReadings(peak_db=40.0, avg_db=50.0)
    with pytest.raises(ValidationError):
        AcousticReadings(peak_db=-1.0, avg_db=0.0)
    with pytest.raises(ValidationError):
        TurnoverInvariants(min_indoor_temp_c=25.0, max_indoor_temp_c=20.0)
    with pytest.raises(ValidationError):
        HvacReadings(indoor_temp_c=20.0, pipe_temp_c=10.0, ventilation_ach=0.5, humidity_pct=105.0)
    with pytest.raises(TypeError):
        evaluate_turnover_predicate({"not": "a model"})  # type: ignore[arg-type]
