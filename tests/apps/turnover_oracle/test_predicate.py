"""Unit tests for Part 1: pure deterministic integer-unit turnover predicate."""

from __future__ import annotations

import math
from typing import Any

import pytest
from pydantic import ValidationError
from turnover_oracle.formatting import format_scaled_reading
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
    parse_scaled_reading,
)


def _assert_no_floats(value: Any, path: str = "$") -> None:
    assert not isinstance(value, float), f"JSON float found at {path}: {value!r}"
    if isinstance(value, dict):
        for k, v in value.items():
            _assert_no_floats(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_no_floats(item, f"{path}[{idx}]")


def _passing_summary() -> TelemetrySummary:
    return TelemetrySummary(
        acoustic=AcousticReadings(
            peak_db_x100=6150,
            avg_db_x100=4200,
            measurement_window_minutes=60,
        ),
        hvac=HvacReadings(
            indoor_temp_c_x100=2050,
            pipe_temp_c_x100=1400,
            ventilation_ach_x100=55,
            humidity_pct_x100=4500,
        ),
        stay_ref="booking-2-historic-two-flat",
        observation_slot="slot-checkout-b2",
        lock_checkout_timestamp="2026-12-19T11:00:00Z",
        pre_cleaner_checklist_digest="s512:" + "a" * 128,
        post_cleaner_checklist_digest="s512:" + "b" * 128,
    )


@pytest.mark.unit
@pytest.mark.apps
def test_passing_telemetry_produces_unsigned_pass_result_with_zero_floats() -> None:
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
    assert result.inputs_relied_on["acoustic"]["peak_db_x100"] == 6150
    assert result.inputs_relied_on["hvac"]["pipe_temp_c_x100"] == 1400
    assert result.inputs_relied_on["stay_ref"] == "booking-2-historic-two-flat"

    # Unsigned contract and strict integer JSON contract.
    dumped = result.model_dump(mode="json")
    _assert_no_floats(dumped)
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
        acoustic=AcousticReadings(
            peak_db_x100=inv.max_peak_db_x100,
            avg_db_x100=inv.max_avg_db_x100,
        ),
        hvac=HvacReadings(
            indoor_temp_c_x100=inv.min_indoor_temp_c_x100,
            pipe_temp_c_x100=inv.min_pipe_temp_c_x100,
            ventilation_ach_x100=inv.min_ventilation_ach_x100,
            humidity_pct_x100=inv.max_humidity_pct_x100,
        ),
        invariants=inv,
    )
    summary_high = TelemetrySummary(
        acoustic=AcousticReadings(peak_db_x100=0, avg_db_x100=0),
        hvac=HvacReadings(
            indoor_temp_c_x100=inv.max_indoor_temp_c_x100,
            pipe_temp_c_x100=inv.min_pipe_temp_c_x100,
            ventilation_ach_x100=inv.min_ventilation_ach_x100,
            humidity_pct_x100=0,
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
        ({"peak_db_x100": 7501}, {}, "acoustic.peak_db_max"),
        ({"peak_db_x100": 6000, "avg_db_x100": 5501}, {}, "acoustic.avg_db_max"),
        ({}, {"indoor_temp_c_x100": 1599}, "hvac.indoor_temp_band"),
        ({}, {"indoor_temp_c_x100": 2601}, "hvac.indoor_temp_band"),
        ({}, {"pipe_temp_c_x100": 499}, "hvac.pipe_freeze_min"),
        ({}, {"ventilation_ach_x100": 34}, "hvac.ventilation_ach_min"),
        ({}, {"humidity_pct_x100": 6501}, "hvac.humidity_pct_max"),
    ],
)
def test_each_invariant_violation_causes_fail(
    acoustic_overrides: dict[str, int],
    hvac_overrides: dict[str, int],
    expected_failed_id: str,
) -> None:
    acoustic_data = {"peak_db_x100": 5500, "avg_db_x100": 4000, **acoustic_overrides}
    hvac_data = {
        "indoor_temp_c_x100": 2100,
        "pipe_temp_c_x100": 1200,
        "ventilation_ach_x100": 50,
        "humidity_pct_x100": 4500,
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
    strict = TurnoverInvariants.from_decimal_strings(
        max_peak_db="60.00",
        max_avg_db="45.00",
        min_indoor_temp_c="19.00",
        max_indoor_temp_c="23.00",
        min_pipe_temp_c="10.00",
        min_ventilation_ach="0.50",
        max_humidity_pct="55.00",
    )
    summary = TelemetrySummary(
        acoustic=AcousticReadings.from_decimal_strings(peak_db="62.00", avg_db="44.00"),
        hvac=HvacReadings.from_decimal_strings(
            indoor_temp_c="21.00",
            pipe_temp_c="11.00",
            ventilation_ach="0.60",
            humidity_pct="50.00",
        ),
        invariants=strict,
    )
    result = evaluate_turnover_predicate(summary)
    assert result.verdict == "FAIL"
    assert result.failed_invariants == ("acoustic.peak_db_max",)
    assert result.inputs_relied_on["invariants"]["max_peak_db_x100"] == 6000


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize(
    ("field_name", "decimal_text", "expected_int", "expected_display"),
    [
        ("peak_db_x100", "75.00", 7500, "75.00"),
        ("peak_db_x100", "52.40", 5240, "52.40"),
        ("avg_db_x100", "41.00", 4100, "41.00"),
        ("indoor_temp_c_x100", "20.50", 2050, "20.50"),
        ("pipe_temp_c_x100", "-2.50", -250, "-2.50"),
        ("ventilation_ach_x100", "0.35", 35, "0.35"),
        ("humidity_pct_x100", "65.00", 6500, "65.00"),
        ("humidity_pct_x100", "0.00", 0, "0.00"),
    ],
)
def test_decimal_text_round_trip_to_integer_units_and_display(
    field_name: str,
    decimal_text: str,
    expected_int: int,
    expected_display: str,
) -> None:
    del field_name
    parsed = parse_scaled_reading(decimal_text)
    assert type(parsed) is int
    assert parsed == expected_int
    displayed = format_scaled_reading(parsed)
    assert displayed == expected_display


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize(
    "bad_text",
    [
        "52.405",     # too many decimal places
        "0.351",      # too many decimal places
        "75.000",     # too many decimal places (even trailing zeros beyond scale)
        "-0",         # negative zero
        "-0.0",       # negative zero
        "-0.00",      # negative zero
        "NaN",        # NaN
        "nan",        # NaN
        "Infinity",   # infinity
        "-inf",       # infinity
        "1e2",        # exponent
        "3.5E-1",     # exponent
        "",           # empty
        "+12.34",     # leading plus
        ".50",        # missing leading digit
        "50.",        # dangling decimal point
        "1_000.00",   # underscore separator
    ],
)
def test_parse_scaled_reading_rejects_invalid_and_overprecise_text(bad_text: str) -> None:
    with pytest.raises(ValueError):
        parse_scaled_reading(bad_text)


@pytest.mark.unit
@pytest.mark.apps
def test_parse_scaled_reading_rejects_binary_floats_and_bools() -> None:
    with pytest.raises(TypeError):
        parse_scaled_reading(75.0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        parse_scaled_reading(True)  # type: ignore[arg-type]


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize("bad_key", ["raw_audio", "audio_bytes", "audio_waveform"])
def test_raw_audio_payload_is_rejected(bad_key: str) -> None:
    with pytest.raises(ValidationError, match="Raw audio payloads are forbidden"):
        AcousticReadings.model_validate({"peak_db_x100": 5000, "avg_db_x100": 4000, bad_key: "base64..."})

    with pytest.raises(ValidationError, match="Raw audio payloads are forbidden"):
        TelemetrySummary.model_validate(
            {
                "acoustic": {"peak_db_x100": 5000, "avg_db_x100": 4000},
                "hvac": {
                    "indoor_temp_c_x100": 2000,
                    "pipe_temp_c_x100": 1200,
                    "ventilation_ach_x100": 50,
                    "humidity_pct_x100": 4500,
                },
                bad_key: "bytes",
            }
        )


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize("bad_num", [75.0, 52.4, math.nan, math.inf, -math.inf, True])
def test_floats_and_booleans_are_rejected_on_integer_unit_models(bad_num: Any) -> None:
    with pytest.raises(ValidationError, match="exact integer"):
        AcousticReadings(peak_db_x100=bad_num, avg_db_x100=4000)
    with pytest.raises(ValidationError, match="exact integer"):
        HvacReadings(
            indoor_temp_c_x100=bad_num,
            pipe_temp_c_x100=1000,
            ventilation_ach_x100=50,
            humidity_pct_x100=4000,
        )
    with pytest.raises(ValidationError, match="exact integer"):
        TurnoverInvariants(max_peak_db_x100=bad_num)


@pytest.mark.unit
@pytest.mark.apps
def test_inconsistent_readings_and_bounds_are_rejected() -> None:
    with pytest.raises(ValidationError):
        AcousticReadings(peak_db_x100=4000, avg_db_x100=5000)
    with pytest.raises(ValidationError):
        AcousticReadings(peak_db_x100=-100, avg_db_x100=0)
    with pytest.raises(ValidationError):
        TurnoverInvariants(min_indoor_temp_c_x100=2500, max_indoor_temp_c_x100=2000)
    with pytest.raises(ValidationError):
        HvacReadings(
            indoor_temp_c_x100=2000,
            pipe_temp_c_x100=1000,
            ventilation_ach_x100=50,
            humidity_pct_x100=10500,
        )
    with pytest.raises(TypeError):
        evaluate_turnover_predicate({"not": "a model"})  # type: ignore[arg-type]
