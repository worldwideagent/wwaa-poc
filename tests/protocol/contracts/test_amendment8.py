"""Amendment 8: display strings for integer amounts.

Act 1 money integers come from tests/fixtures/contract/golden_numbers.json.
Where appendix V.4 writes a parenthetical decimal, the display is that decimal,
six places, a space, and the fixture label. The other money integers use the
same placement. Hour counts (terminal_epoch, time_limit) are not amounts.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from wwaa_core.canonical import CanonicalError, format_display, parse_display
from wwaa_core.dst import (
    ASSETS,
    FIXTURE_ASSET_DISPLAY_LABEL,
    FIXTURE_ASSET_EXPONENT,
    FIXTURE_ASSET_ID,
    digest_text,
)
from wwaa_core.types import REGISTRY, example_for, record_digest, validate

pytestmark = pytest.mark.unit

_GOLDEN = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "contract" / "golden_numbers.json"
_EPOCH_KEYS = frozenset({"claim_window", "terminal_epoch", "time_limit"})
_WIRE = re.compile(r"^(0|[1-9][0-9]{0,19})\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$")
_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_CONTEXT_DIGEST = (
    "s512:a0ceaabdc595d3dfc91232ef0f7586995efb42683a181b3bc6a5fe9356b5540e"
    "5dadb2d01861fafe9165d482ef9f8cdab1832caa57848f5454b164fdcabb18ec"
)
_REQUEST_DIGEST = (
    "s512:0035d2e158a8b64c445c356485d2e36d83d6fe81dbc954ff38802f828437b94d"
    "876833926edea47a93150797752586a71eaea1fdf3d2fcab8f99f2e49ee14cdc"
)

# Parenthetical decimals in appendix V.4, plus the same six-place form for the
# money integers that appendix lists only as units. The label is ruling 17.
_ACT1_DISPLAY = {
    "liens_total": "0.403119 KNC",
    "locked_total": "500.402792 KNC",
    "payer_net_cost": "400.179059 KNC",
    "primary.bond_release": "0.313418 KNC",
    "primary.carry": "0.313278 KNC",
    "primary.hold_decay": "0.134292 KNC",
    "primary.hold_live": "400.178986 KNC",
    "primary.lien": "0.313524 KNC",
    "primary.lien_decay": "0.000106 KNC",
    "primary.lien_live": "0.313418 KNC",
    "primary.locked": "400.313278 KNC",
    "primary.payee_amount": "400.000000 KNC",
    "primary.payer_rebate": "0.178986 KNC",
    "primary.principal": "400.000000 KNC",
    "secondary.bond_release": "0.089554 KNC",
    "secondary.carry": "0.089514 KNC",
    "secondary.hold_decay": "0.044767 KNC",
    "secondary.hold_live": "100.044747 KNC",
    "secondary.lien": "0.089595 KNC",
    "secondary.lien_decay": "0.000041 KNC",
    "secondary.lien_live": "0.089554 KNC",
    "secondary.locked": "100.089514 KNC",
    "secondary.payee_amount": "0.000000 KNC",
    "secondary.payer_returned": "100.044747 KNC",
    "secondary.principal": "100.000000 KNC",
}

_EDGES = (
    (0, "0.000000 KNC"),
    (1, "0.000001 KNC"),
    (999999, "0.999999 KNC"),
    (1000000, "1.000000 KNC"),
    (10**20 - 1, "99999999999999.999999 KNC"),
)

_BAD_TEXT = (
    "",
    "0.000000KNC",
    "0.000000  KNC",
    " 0.000000 KNC",
    "0.000000 KNC ",
    "0.000000 knc",
    "00.000000 KNC",
    "0.0000000 KNC",
    "0.00000 KNC",
    "+0.000000 KNC",
    "-0.000000 KNC",
    "0.000000 KNC\n",
    "1,000.000000 KNC",
    "500.402792 USD",
    "500.402792",
    "500402792 KNC",
    "0500.402792 KNC",
    "500.4027920 KNC",
    "1" + ("0" * 20) + ".000000 KNC",
)


def _golden() -> dict[str, object]:
    return json.loads(_GOLDEN.read_text(encoding="utf-8"))


def _amount_fields(node: object, prefix: str = "") -> dict[str, int]:
    found: dict[str, int] = {}
    if not isinstance(node, dict):
        return found
    for key, value in node.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            found.update(_amount_fields(value, path))
        elif isinstance(value, int) and not isinstance(value, bool) and key not in _EPOCH_KEYS:
            found[path] = value
    return found


def test_fixture_asset_declares_display_label() -> None:
    entry = ASSETS[FIXTURE_ASSET_ID]
    assert entry["exponent"] == FIXTURE_ASSET_EXPONENT == 6
    assert entry["display_label"] == FIXTURE_ASSET_DISPLAY_LABEL == "KNC"
    assert set(ASSETS) == {FIXTURE_ASSET_ID}


@pytest.mark.parametrize(("amount", "text"), _EDGES)
def test_display_round_trip_edges(amount: int, text: str) -> None:
    assert format_display(amount, FIXTURE_ASSET_ID) == text
    assert parse_display(text, FIXTURE_ASSET_ID) == amount
    assert _WIRE.fullmatch(text)


def test_act1_golden_numbers_match_the_story() -> None:
    golden = _golden()
    assert golden["asset_id"] == FIXTURE_ASSET_ID
    assert golden["exponent"] == FIXTURE_ASSET_EXPONENT
    amounts = _amount_fields(golden["act1"])
    assert set(amounts) == set(_ACT1_DISPLAY)
    for path, text in _ACT1_DISPLAY.items():
        assert format_display(amounts[path], FIXTURE_ASSET_ID) == text
        assert parse_display(text, FIXTURE_ASSET_ID) == amounts[path]
        assert _WIRE.fullmatch(text)


def test_epoch_counts_are_not_display_amounts() -> None:
    amounts = _amount_fields(_golden()["act1"])
    for hold in ("primary", "secondary"):
        for key in ("claim_window", "terminal_epoch", "time_limit"):
            assert key in _golden()["act1"][hold]
            assert f"{hold}.{key}" not in amounts


@pytest.mark.parametrize("amount", [-1, True, False, 1.0, "0", None, 10**20])
def test_format_display_refuses_bad_amounts(amount: object) -> None:
    with pytest.raises(CanonicalError):
        format_display(amount, FIXTURE_ASSET_ID)


def test_unknown_asset_is_refused() -> None:
    with pytest.raises(CanonicalError):
        format_display(0, "knc:missing")
    with pytest.raises(CanonicalError):
        parse_display("0.000000 KNC", "knc:missing")
    with pytest.raises(CanonicalError):
        format_display(0, "")
    with pytest.raises(CanonicalError):
        format_display(0, None)


@pytest.mark.parametrize("text", _BAD_TEXT)
def test_parse_display_refuses_non_canonical_text(text: str) -> None:
    with pytest.raises(CanonicalError):
        parse_display(text, FIXTURE_ASSET_ID)


@pytest.mark.parametrize("text", [None, 0, b"0.000000 KNC"])
def test_parse_display_refuses_non_strings(text: object) -> None:
    with pytest.raises(CanonicalError):
        parse_display(text, FIXTURE_ASSET_ID)


def test_published_examples_keep_their_bytes() -> None:
    for type_id in REGISTRY:
        validate(type_id, example_for(type_id))
    assert digest_text(record_digest("ledger.checkpoint", example_for("ledger.checkpoint"))) == (
        _CHECKPOINT_DIGEST
    )
    assert digest_text(record_digest("signed.context", example_for("signed.context"))) == _CONTEXT_DIGEST
    assert digest_text(record_digest("signer.request", example_for("signer.request"))) == _REQUEST_DIGEST
