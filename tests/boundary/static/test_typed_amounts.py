"""Every typed copy of an Act 1 amount equals the golden file.

Act 1's amounts are typed again in the README, the design documents, the sample data of three apps, the
story fixtures, the stub node and many tests. When a rule of the hold changes, all of them have to change.
This test reads every such file and refuses three things: an amount that the booking would have without its
claim window, an amount close to a golden figure that is not that figure, and a listed copy that is missing.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

REPOSITORY = Path(__file__).resolve().parents[3]
GOLDEN = REPOSITORY / "tests/fixtures/contract/golden_numbers.json"
MANDATE_LIMIT = 600_000_000
SPENDABLE = 1_000_000_000

SUFFIXES = {".py", ".json", ".md", ".html", ".txt", ".toml", ".yml", ".js", ".mjs", ".cjs"}
ROOTS = ("README.md", "SECURITY.md", "BOUNDARIES.md", "apps", "deploy", "docs", "protocol", "scenarios", "sdk", "tests", "tools")
# Dated records say what was measured or proposed on their day. They get a note, not new figures.
RECORDS = ("docs/design/notes/", "docs/design/reviews/", "docs/design/ACT1-MOBILE.md")
# The rogue seller's hold of attack 4 names no claim window, so these amounts are right there.
WITHOUT_WINDOW = {
    "scenarios/fixtures/attacks.json",
    "tests/fixtures/contract/golden_numbers.json",
    "tests/protocol/drills/test_decisions.py",
}
IGNORED = ("protocol/schemas/vectors/", "tests/boundary/static/test_typed_amounts.py")

# Micro-units (78320, 78,320, 78_320) or whole units with six decimals (0.078320).
NUMBER = re.compile(r"(?<![\w.,-])(\d{1,3}(?:[,_]\d{3})+|\d+\.\d{6}|\d{5,10})(?!\w|[.,]\d)")
# The claim window moves the largest figure by 0.011194. A copy left behind is within this distance.
NEAR = 12_000


def _amounts(value: object) -> Iterator[int]:
    if isinstance(value, dict):
        for entry in value.values():
            yield from _amounts(entry)
    elif isinstance(value, list):
        for entry in value:
            yield from _amounts(entry)
    elif isinstance(value, int):
        yield value


def _booking(primary: dict[str, int], secondary: dict[str, int]) -> dict[str, int]:
    """The amounts of the whole booking that a page, a receipt or a wallet shows."""
    locked = primary["locked"] + secondary["locked"]
    decay = primary["hold_decay"] + secondary["hold_decay"]
    refund = primary["payer_rebate"] + secondary["hold_live"]
    return {
        **{f"secondary.{key}": secondary[key] for key in ("carry", "locked", "lien", "lien_live", "hold_live", "hold_decay")},
        "locked_total": locked,
        "carry_total": primary["carry"] + secondary["carry"],
        "liens_total": primary["lien"] + secondary["lien"],
        "decay_total": decay,
        "refund_total": refund,
        "payer_net_cost": locked - refund,
        "mandate_left_locked": MANDATE_LIMIT - locked,
        "mandate_left_settled": MANDATE_LIMIT - (locked - refund),
        "spendable_locked": SPENDABLE - locked,
        "spendable_settled": SPENDABLE - (locked - refund),
    }


@pytest.fixture(scope="module")
def golden() -> dict:
    return json.loads(GOLDEN.read_text("utf-8"))


@pytest.fixture(scope="module")
def booking(golden: dict) -> dict[str, int]:
    act = golden["act1"]
    figures = _booking(act["primary"], act["secondary"])
    for name in ("locked_total", "liens_total", "payer_net_cost"):
        assert figures[name] == act[name]
    return figures


def _files() -> Iterator[tuple[str, str]]:
    for root in ROOTS:
        base = REPOSITORY / root
        for path in [base] if base.is_file() else sorted(base.rglob("*")):
            name = path.relative_to(REPOSITORY).as_posix()
            if path.suffix not in SUFFIXES or not path.is_file() or "node_modules" in path.parts:
                continue
            if not name.startswith(RECORDS + IGNORED):
                yield name, path.read_text("utf-8")


def _value(text: str) -> int:
    return int(re.sub(r"[.,_]", "", text))


def _stale(name: str, text: str, right: set[int], without: set[int], figures: list[int]) -> Iterator[str]:
    for found in NUMBER.finditer(text):
        value = _value(found[1])
        if value in right or (value in without and name in WITHOUT_WINDOW):
            continue
        # A bare number of five or six digits is often a port, a size or a count.
        typed_as_amount = value >= 10**8 or not found[1].isdigit()
        near = typed_as_amount and any(0 < abs(value - figure) <= NEAR for figure in figures if value > figure // 2)
        if value in without or near:
            line = text.count("\n", 0, found.start()) + 1
            yield f"{name}:{line}: {found[1]}"


# Not amounts of the booking, although they are close to one.
KNOWN = {
    "tests/protocol/inspector/test_pages.py": {"0.033600"},
    "tests/protocol/ledger_service/test_property_differential.py": {"80_000"},
    "tests/protocol/journal/test_hypothesis.py": {"50_000"},
    "tests/protocol/owner_console/test_config_audit_boundaries.py": {"32_768"},
    "tests/protocol/money/test_accrual_spec.py": {"86_400"},
    "docs/design/TOPOLOGY-FINDINGS.md": {"82,794"},
}


def test_no_copy_of_an_act_one_amount_is_left_behind(golden: dict, booking: dict[str, int]) -> None:
    without = set(_booking(golden["act1"]["primary"], golden["attack4"]).values()) - set(booking.values())
    right = (set(_amounts(golden)) | set(booking.values())) - without
    figures = sorted(booking.values())
    found = [
        entry
        for name, text in _files()
        for entry in _stale(name, text, right, without, figures)
        if entry.rsplit(": ", 1)[1] not in KNOWN.get(name, set())
    ]
    assert found == []


def _shown(amount: int) -> str:
    return f"{amount // 10**6}.{amount % 10**6:06d}"


@pytest.mark.parametrize(
    ("name", "shown", "names"),
    [
        ("README.md", True, ["carry_total", "locked_total", "secondary.locked", "secondary.hold_live", "secondary.hold_decay", "payer_net_cost"]),
        ("docs/design/ACT-WALK.md", True, ["secondary.hold_live", "payer_net_cost"]),
        ("docs/design/PLAN.md", True, ["locked_total", "secondary.carry", "liens_total", "secondary.hold_decay", "payer_net_cost"]),
        ("apps/openstay_host/openstay_host/fixture.py", True, ["locked_total", "secondary.locked", "secondary.lien", "secondary.hold_live", "payer_net_cost"]),
        ("apps/wwaaa_client/wwaaa_client/fixture.py", True, ["carry_total", "locked_total", "secondary.locked", "secondary.hold_live", "secondary.hold_decay", "payer_net_cost", "mandate_left_locked", "mandate_left_settled"]),
        ("apps/wwaaa_client/wwaaa_client/fixture.py", False, ["carry_total", "locked_total", "secondary.locked", "secondary.hold_live", "secondary.hold_decay", "payer_net_cost", "mandate_left_locked", "mandate_left_settled"]),
        ("apps/wwaaa_client/wwaaa_client/proposer/catalogue.py", False, ["locked_total"]),
        ("apps/nomad_client/nomad_client/fixture_port.py", True, ["carry_total", "locked_total", "liens_total", "decay_total", "refund_total", "payer_net_cost", "mandate_left_locked"]),
        ("apps/nomad_client/nomad_client/fixture_port.py", False, ["carry_total", "locked_total", "liens_total", "decay_total", "refund_total", "payer_net_cost", "mandate_left_locked"]),
        ("scenarios/fixtures/acts.json", False, ["locked_total", "liens_total", "payer_net_cost", "mandate_left_settled", *(f"secondary.{key}" for key in ("carry", "locked", "lien", "lien_live", "hold_live", "hold_decay"))]),
        ("tests/stubnode/act1.py", False, ["carry_total", "locked_total", "liens_total", "payer_net_cost", "mandate_left_locked", "mandate_left_settled", "spendable_locked", "spendable_settled", *(f"secondary.{key}" for key in ("carry", "locked", "hold_live", "hold_decay"))]),
    ],
)
def test_the_listed_copies_carry_the_golden_amounts(
    booking: dict[str, int], name: str, shown: bool, names: list[str]
) -> None:
    text = (REPOSITORY / name).read_text("utf-8")
    found = {match[1] for match in NUMBER.finditer(text)}
    missing = {key: booking[key] for key in names if (_shown(booking[key]) if shown else str(booking[key])) not in found}
    assert missing == {}


def test_a_copy_left_behind_is_found(golden: dict, booking: dict[str, int]) -> None:
    """The search itself: old figures in every form, and figures that are only nearly right."""
    without = set(_booking(golden["act1"]["primary"], golden["attack4"]).values()) - set(booking.values())
    right = (set(_amounts(golden)) | set(booking.values())) - without
    total, old = booking["locked_total"], golden["attack4"]["carry"]
    text = f"{total} {_shown(total)} {old}\n{old:,} {_shown(old)} {total + 1} {_shown(total - 11_000)} port 9081 65536\n"
    found = list(_stale("README.md", text, right, without, sorted(booking.values())))
    assert found == [
        f"README.md:1: {old}",
        f"README.md:2: {old:,}",
        f"README.md:2: {_shown(old)}",
        f"README.md:2: {total + 1}",
        f"README.md:2: {_shown(total - 11_000)}",
    ]
    assert list(_stale("scenarios/fixtures/attacks.json", str(old), right, without, sorted(booking.values()))) == []
