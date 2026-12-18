"""Tests for non-monetary display helpers and untrusted text sanitisation.

Money amounts are formatted exclusively by the node (`*_display` strings) and
never formatted, parsed, or manipulated arithmetically in the app.
"""

from __future__ import annotations

import pytest
from turnover_oracle.formatting import (
    format_bp_percent,
    format_scaled_reading,
    sanitize_untrusted_text,
)
from turnover_oracle.models import MoneyAmount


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
    a = MoneyAmount(
        amount="7000000",
        display="7.000000 KNC",
        node_route="GET /agent/v1/balances",
        node_pointer="/balances/0/live_display",
    )
    b = MoneyAmount(
        amount="2800000",
        display="2.800000 KNC",
        node_route="GET /agent/v1/balances",
        node_pointer="/balances/1/live_display",
    )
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
