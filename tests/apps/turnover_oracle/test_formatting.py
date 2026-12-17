"""Tests for string-only money formatting and untrusted text sanitisation."""

from __future__ import annotations

import pytest
from turnover_oracle.formatting import (
    format_bp_percent,
    format_knc_display,
    format_micro_knc,
    format_scaled_reading,
    sanitize_untrusted_text,
)
from turnover_oracle.models import MoneyAmount


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize(
    ("micro", "expected"),
    [
        ("0", "0.000000"),
        ("-0", "0.000000"),
        ("1", "0.000001"),
        ("62350", "0.062350"),
        ("137650", "0.137650"),
        ("200000", "0.200000"),
        ("1120000", "1.120000"),
        ("1680000", "1.680000"),
        ("7000000", "7.000000"),
        ("10000000", "10.000000"),
        ("410321110", "410.321110"),
        ("-410321110", "-410.321110"),
        ("0007000000", "7.000000"),
        ("+10000000", "10.000000"),
    ],
)
def test_format_micro_knc_exact_golden_strings(micro: str, expected: str) -> None:
    assert format_micro_knc(micro) == expected
    assert format_knc_display(micro) == f"{expected} KNC"


@pytest.mark.unit
@pytest.mark.apps
def test_format_micro_knc_rejects_non_integer_strings_and_numbers() -> None:
    with pytest.raises(TypeError):
        format_micro_knc(10000000)  # type: ignore[arg-type]
    for bad in ("", " ", "10.00", "1e6", "abc", "--10", "10_000"):
        with pytest.raises(ValueError):
            format_micro_knc(bad)


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize(
    ("bp", "expected"),
    [
        ("0", "0%"),
        ("200", "2%"),
        ("2800", "28%"),
        ("4000", "40%"),
        ("6000", "60%"),
        ("7000", "70%"),
        ("10000", "100%"),
        ("1250", "12.50%"),
    ],
)
def test_format_bp_percent(bp: str, expected: str) -> None:
    assert format_bp_percent(bp) == expected


@pytest.mark.unit
@pytest.mark.apps
@pytest.mark.parametrize(
    ("scaled_value", "expected"),
    [
        (0, "0.00"),
        (35, "0.35"),
        (500, "5.00"),
        (1600, "16.00"),
        (5240, "52.40"),
        (7500, "75.00"),
        (-250, "-2.50"),
    ],
)
def test_format_scaled_reading_by_slicing(scaled_value: int, expected: str) -> None:
    assert format_scaled_reading(scaled_value) == expected


@pytest.mark.unit
@pytest.mark.apps
def test_format_scaled_reading_rejects_floats_and_bools() -> None:
    with pytest.raises(TypeError):
        format_scaled_reading(75.0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        format_scaled_reading(True)  # type: ignore[arg-type]


@pytest.mark.unit
@pytest.mark.apps
def test_money_amount_forbids_arithmetic() -> None:
    a = MoneyAmount(amount="7000000")
    b = MoneyAmount(amount="2800000")
    with pytest.raises(TypeError):
        _ = a + b  # type: ignore[operator]
    with pytest.raises(TypeError):
        _ = a - b  # type: ignore[operator]


@pytest.mark.unit
@pytest.mark.apps
def test_sanitize_untrusted_text_strips_bidi_and_control_but_preserves_visible_tags() -> None:
    raw = '<script>alert(1)</script>\u202eSPOOF\u202c\nline2\x00'
    cleaned = sanitize_untrusted_text(raw)
    assert "\u202e" not in cleaned
    assert "\u202c" not in cleaned
    assert "\x00" not in cleaned
    assert "<script>alert(1)</script>" in cleaned
    assert "SPOOF line2" in cleaned
