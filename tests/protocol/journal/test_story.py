"""Replay the story and the sixty-day case against golden_numbers.json.

Each figure in the fixture is asserted. Two replicas of the same sequence
agree on every sub-state digest.
"""

from __future__ import annotations

import pytest
from wwaa_core.demurrage_q64 import ALPHA_Q, Account, decay_at, index_at, value_at
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_ledger.journal import Journal
from wwaa_ledger.state import state_digest, substate_digests

from tests.protocol.journal.conftest import Script, amount, index, marker

pytestmark = pytest.mark.ledger

PAYER = "spendable:payer-1"
PAYEE = "spendable:payee-1"
BASE = "spendable:base-1"
PUBLISHER = "spendable:publisher-1"
UP_A = "spendable:upstream-1"
UP_B = "spendable:upstream-2"


def _booked(journal: Journal, account_ref: str) -> int:
    row = journal.account(account_ref)
    assert row is not None
    return row.booked


def _live(journal: Journal, account_ref: str) -> int:
    row = journal.account(account_ref)
    assert row is not None
    return value_at(Account(row.booked, row.ref_epoch), journal.clock())


def _issue_and_bond(script: Script, payer_amount: int, bonds: list[tuple[str, int]]) -> None:
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(payer_amount)})
    for bond_account, posted in bonds:
        script.apply(
            "BOND_POST",
            {
                "bond_terms_digest": marker("terms-" + bond_account),
                "payer_account": PAYER,
                "bond_account": bond_account,
                "amount": amount(posted),
            },
            {"claimant_account": PAYEE},
        )


def _open(
    script: Script, hold_id: str, principal: int, limit: int, bond: str, default: str, cap: int | None, window: int = 0
) -> None:
    supplement: dict = {"bond_account": bond, "default_action": default}
    if window:
        supplement["claim_window_epochs"] = index(window)
    if cap is not None:
        budget_digest = marker("payer-budget")
        script.journal.register_budget("payer-1", budget_digest, FIXTURE_ASSET_ID, cap)
        supplement["budget_authority_id"] = budget_digest
    return script.apply(
        "HOLD_OPEN",
        {
            "hold_id": hold_id,
            "term_cid": marker("term-" + hold_id),
            "dispatch_digest": marker("dispatch-" + hold_id),
            "payer_account": PAYER,
            "hold_account": "hold:" + hold_id,
            "amount": amount(principal),
            "max_hold_epochs": index(limit),
        },
        supplement,
    )


def _finish(journal: Journal, other: Journal | None = None) -> None:
    journal.verify()
    if other is not None:
        other.verify()
        assert substate_digests(journal) == substate_digests(other)
        assert state_digest(journal) == state_digest(other)


def test_fixture_identity(golden: dict) -> None:
    """The journal's asset and index are the ones the golden file was built from."""
    assert golden["asset_id"] == FIXTURE_ASSET_ID
    assert golden["exponent"] == FIXTURE_ASSET_EXPONENT
    assert golden["alpha_q"] == ALPHA_Q
    for epoch, value in golden["index"].items():
        assert index_at(int(epoch)) == value


def test_act1(golden: dict) -> None:
    """Two holds: one settles at 72, one releases at 96. Budget spent is the net cost."""
    left = Journal.open()
    replica = Journal.open()
    try:
        _play_act1(left, golden)
        _play_act1(replica, golden)
        _finish(left, replica)
    finally:
        left.close()
        replica.close()


def _play_act1(journal: Journal, golden: dict) -> None:
    story = golden["act1"]
    primary = story["primary"]
    secondary = story["secondary"]
    script = Script(journal, "act1")
    _issue_and_bond(
        script,
        story["locked_total"] + story["liens_total"],
        [("bond_free:cover-a", primary["lien"]), ("bond_free:cover-b", secondary["lien"])],
    )
    opened = _open(script, "primary-1", primary["principal"], primary["time_limit"], "bond_free:cover-a", "settle", 600_000_000)
    assert opened.effects["principal"] == primary["principal"]
    assert opened.effects["carry"] == primary["carry"]
    assert opened.effects["lien"] == primary["lien"]
    assert opened.effects["locked"] == primary["locked"]
    assert opened.effects["limit_epoch"] - opened.effects["opened_epoch"] == primary["time_limit"]
    second = _open(
        script,
        "secondary-1",
        secondary["principal"],
        secondary["time_limit"],
        "bond_free:cover-b",
        "release",
        600_000_000,
        secondary["claim_window"],
    )
    assert second.effects["carry"] == secondary["carry"]
    assert second.effects["lien"] == secondary["lien"]
    assert second.effects["locked"] == secondary["locked"]
    assert opened.effects["locked"] + second.effects["locked"] == story["locked_total"]
    assert opened.effects["lien"] + second.effects["lien"] == story["liens_total"]
    script.advance(primary["terminal_epoch"])
    assert _live(journal, "hold:primary-1") == primary["hold_live"]
    assert _live(journal, "lien:primary-1") == primary["lien_live"]
    assert _booked(journal, "hold:primary-1") == primary["locked"]
    settled = script.apply(
        "HOLD_SETTLE",
        {
            "hold_id": "primary-1",
            "hold_account": "hold:primary-1",
            "payee_account": PAYEE,
            "amount": amount(primary["principal"]),
            "basis_digest": marker("basis-primary"),
        },
    )
    assert settled.effects["payee_amount"] == primary["payee_amount"]
    assert settled.effects["payer_amount"] == primary["payer_rebate"]
    assert settled.effects["hold_decay"] == primary["hold_decay"]
    assert settled.effects["lien_decay"] == primary["lien_decay"]
    assert settled.effects["bond_release"] == primary["bond_release"]
    assert settled.effects["commons_fee"] == 0
    assert settled.effects["commons_decay"] == primary["hold_decay"] + primary["lien_decay"]
    script.advance(secondary["terminal_epoch"] - primary["terminal_epoch"])
    assert _live(journal, "hold:secondary-1") == secondary["hold_live"]
    assert _live(journal, "lien:secondary-1") == secondary["lien_live"]
    released = script.apply(
        "HOLD_RELEASE",
        {
            "hold_id": "secondary-1",
            "hold_account": "hold:secondary-1",
            "payer_account": PAYER,
            "amount": amount(secondary["payer_returned"]),
            "basis_digest": marker("basis-secondary"),
        },
    )
    assert released.effects["payer_amount"] == secondary["payer_returned"]
    assert released.effects["payee_amount"] == secondary["payee_amount"]
    assert released.effects["hold_decay"] == secondary["hold_decay"]
    assert released.effects["lien_decay"] == secondary["lien_decay"]
    assert released.effects["bond_release"] == secondary["bond_release"]
    assert released.effects["commons_decay"] == secondary["hold_decay"] + secondary["lien_decay"]
    budget = journal.budget_for("payer-1", marker("payer-budget"))
    assert budget is not None
    assert budget.spent == story["payer_net_cost"]
    assert budget.in_flight == 0
    # The primary rebate sits on the payer from epoch 72 until the secondary
    # release sweeps it. That idle decay is collected too; it is not a golden
    # hold figure.
    idle = decay_at(Account(primary["payer_rebate"], primary["terminal_epoch"]), secondary["terminal_epoch"])
    assert _booked(journal, "commons:collector") == (
        primary["hold_decay"]
        + primary["lien_decay"]
        + secondary["hold_decay"]
        + secondary["lien_decay"]
        + idle
    )
    assert _booked(journal, "bond_free:cover-a") == primary["bond_release"]
    assert _booked(journal, "bond_free:cover-b") == secondary["bond_release"]
    assert _booked(journal, PAYEE) == primary["payee_amount"]
    journal.verify()


def test_act2(golden: dict) -> None:
    """A fee split is inside the settlement. The reserve receives the net fee."""
    left = Journal.open()
    replica = Journal.open()
    try:
        _play_act2(left, golden)
        _play_act2(replica, golden)
        _finish(left, replica)
    finally:
        left.close()
        replica.close()


def _play_act2(journal: Journal, golden: dict) -> None:
    story = golden["act2"]
    script = Script(journal, "act2")
    _issue_and_bond(script, story["locked"] + story["lien"], [("bond_free:cover-1", story["lien"])])
    opened = _open(script, "hold-2", story["principal"], story["time_limit"], "bond_free:cover-1", "settle", story["locked"])
    assert opened.effects["carry"] == story["carry"]
    assert opened.effects["lien"] == story["lien"]
    assert opened.effects["locked"] == story["locked"]
    script.advance(story["terminal_epoch"])
    assert _live(journal, "hold:hold-2") == story["hold_live"]
    assert _live(journal, "lien:hold-2") == story["lien_live"]
    weights = [
        {"beneficiary": PUBLISHER, "weight": 70},
        {
            "beneficiary": "spendable:pool-1",
            "weight": 28,
            "children": [
                {"beneficiary": UP_A, "weight": 60},
                {"beneficiary": UP_B, "weight": 40},
            ],
        },
        {"beneficiary": "commons:reserve", "weight": 2},
    ]
    settled = script.apply(
        "HOLD_SETTLE",
        {
            "hold_id": "hold-2",
            "hold_account": "hold:hold-2",
            "payee_account": BASE,
            "amount": amount(story["principal"]),
            "basis_digest": marker("basis-act2"),
        },
        {"fee": amount(story["fee"]), "weights": weights},
    )
    assert settled.effects["payee_amount"] == story["payee_amount"]
    assert settled.effects["payer_amount"] == story["payer_rebate"]
    assert settled.effects["hold_decay"] == story["hold_decay"]
    assert settled.effects["lien_decay"] == story["lien_decay"]
    assert settled.effects["bond_release"] == story["bond_release"]
    assert settled.effects["commons_fee"] == story["commons_net"]
    assert settled.effects["commons_decay"] == story["hold_decay"] + story["lien_decay"]
    assert story["commons_offset"] == story["hold_decay"]
    assert story["publisher_amount"] + story["upstream_pool"] + story["commons_gross"] == story["fee"]
    assert story["commons_net"] + story["commons_offset"] == story["commons_gross"]
    assert story["principal"] - story["commons_gross"] == story["payee_amount"]
    assert story["upstream_pool"] == story["upstream_first"] + story["upstream_second"]
    assert story["base_payee_amount"] + story["publisher_amount"] + story["upstream_pool"] == story["payee_amount"]
    assert _booked(journal, BASE) == story["base_payee_amount"]
    assert _booked(journal, PUBLISHER) == story["publisher_amount"]
    assert _booked(journal, UP_A) == story["upstream_first"]
    assert _booked(journal, UP_B) == story["upstream_second"]
    assert _booked(journal, "commons:reserve") == story["commons_net"]
    assert _booked(journal, "commons:collector") == story["hold_decay"] + story["lien_decay"]
    assert _booked(journal, PAYER) == story["payer_rebate"]
    assert _booked(journal, "bond_free:cover-1") == story["bond_release"]
    budget = journal.budget_for("payer-1", marker("payer-budget"))
    assert budget is not None
    assert budget.spent == story["payer_net_cost"]
    journal.verify()


def test_act3(golden: dict) -> None:
    """Freeze a slice, settle the rest, then dispose the slice back to the payer."""
    left = Journal.open()
    replica = Journal.open()
    try:
        _play_act3(left, golden)
        _play_act3(replica, golden)
        _finish(left, replica)
    finally:
        left.close()
        replica.close()


def _play_act3(journal: Journal, golden: dict) -> None:
    story = golden["act3"]
    script = Script(journal, "act3")
    _issue_and_bond(script, story["locked"] + story["lien"], [("bond_free:cover-1", story["lien"])])
    opened = _open(script, "hold-3", story["principal"], story["time_limit"], "bond_free:cover-1", "settle", story["locked"])
    assert opened.effects["carry"] == story["carry"]
    assert opened.effects["lien"] == story["lien"]
    assert opened.effects["locked"] == story["locked"]
    script.advance(story["freeze_epoch"])
    assert _live(journal, "hold:hold-3") == story["live_at_freeze"]
    assert _booked(journal, "hold:hold-3") == story["locked"]
    assert journal.account("hold:hold-3").ref_epoch == 0
    frozen = script.apply(
        "HOLD_FREEZE_SLICE",
        {
            "hold_id": "hold-3",
            "slice_id": "slice-1",
            "hold_account": "hold:hold-3",
            "frozen_account": "lien:slice-1",
            "amount": amount(story["frozen_slice"]),
        },
    )
    assert frozen.effects["frozen_slice"] == story["frozen_slice"]
    assert _booked(journal, "hold:hold-3") == story["locked"]
    assert journal.account("hold:hold-3").ref_epoch == 0
    hold = journal.hold("hold-3")
    assert hold is not None and hold.frozen_slice == story["frozen_slice"]
    script.advance(story["settle_epoch"] - story["freeze_epoch"])
    settled = script.apply(
        "HOLD_SETTLE",
        {
            "hold_id": "hold-3",
            "hold_account": "hold:hold-3",
            "payee_account": PAYEE,
            "amount": amount(story["principal"] - story["frozen_slice"]),
            "basis_digest": marker("basis-act3"),
        },
    )
    assert settled.effects["payee_amount"] == story["settle_payee"]
    assert settled.effects["hold_decay"] == story["settle_decay"]
    assert settled.effects["payer_amount"] == 0
    assert settled.effects["bond_release"] == 0
    assert settled.effects["lien_decay"] == 0
    assert _booked(journal, "hold:hold-3") == story["remainder"]
    assert journal.account("hold:hold-3").ref_epoch == story["settle_epoch"]
    assert value_at(Account(story["remainder"], story["settle_epoch"]), story["time_limit"]) - story["frozen_slice"] == story["slack_at_limit"]
    script.advance(story["disposition_epoch"] - story["settle_epoch"])
    disposed = script.apply(
        "HOLD_DISPOSE",
        {
            "hold_id": "hold-3",
            "disposition_digest": marker("disposition-act3"),
            "frozen_account": "lien:slice-1",
            "amount": amount(story["frozen_slice"]),
        },
        {"payer_principal": amount(story["frozen_slice"]), "payee_principal": amount(0)},
    )
    assert disposed.effects["payer_amount"] == story["payer_returned"]
    assert disposed.effects["payee_amount"] == 0
    assert disposed.effects["hold_decay"] == story["disposition_decay"]
    assert disposed.effects["lien_decay"] == story["lien_decay_at_disposition"]
    assert disposed.effects["bond_release"] == story["lien_live_at_disposition"]
    assert disposed.effects["commons_decay"] == story["disposition_decay"] + story["lien_decay_at_disposition"]
    budget = journal.budget_for("payer-1", marker("payer-budget"))
    assert budget is not None
    assert budget.spent == story["payer_net_cost"]
    assert _booked(journal, PAYEE) == story["settle_payee"]
    assert _booked(journal, PAYER) == story["payer_returned"]
    assert _booked(journal, "bond_free:cover-1") == story["lien_live_at_disposition"]
    assert _booked(journal, "commons:collector") == (
        story["settle_decay"] + story["disposition_decay"] + story["lien_decay_at_disposition"]
    )
    journal.verify()


def test_attack_sixty_days(golden: dict) -> None:
    """A refund at epoch 1416 restores the original lock. The pair's loss is the decay."""
    left = Journal.open()
    replica = Journal.open()
    try:
        _play_attack(left, golden)
        _play_attack(replica, golden)
        _finish(left, replica)
    finally:
        left.close()
        replica.close()


def _play_attack(journal: Journal, golden: dict) -> None:
    story = golden["attack5"]
    script = Script(journal, "attack")
    _issue_and_bond(script, story["locked"] + story["lien"], [("bond_free:cover-1", story["lien"])])
    opened = _open(script, "hold-attack", story["principal"], story["time_limit"], "bond_free:cover-1", "release", story["locked"])
    assert opened.effects["carry"] == story["carry"]
    assert opened.effects["lien"] == story["lien"]
    assert opened.effects["locked"] == story["locked"]
    script.advance(story["terminal_epoch"])
    assert journal.clock() == story["terminal_epoch"]
    assert _live(journal, "hold:hold-attack") == story["hold_live"]
    assert _live(journal, "lien:hold-attack") == story["lien_live"]
    assert _live(journal, "lien:hold-attack") == story["bond_release"]
    refunded = script.apply(
        "HOLD_REFUND_BREACH",
        {
            "hold_id": "hold-attack",
            "hold_account": "hold:hold-attack",
            "payer_account": PAYER,
            "amount": amount(story["payer_recovered"]),
            "basis_digest": marker("basis-attack"),
        },
    )
    assert refunded.effects["payer_amount"] == story["payer_recovered"]
    assert refunded.effects["bond_release"] == story["seller_returned"]
    assert refunded.effects["hold_decay"] == story["hold_decay"]
    assert refunded.effects["lien_decay"] == story["lien_decay"]
    assert refunded.effects["commons_decay"] == story["pair_loss"]
    assert story["pair_loss"] == story["control_pair_loss"]
    assert story["pair_loss"] == story["hold_decay"] + story["lien_decay"]
    assert story["bond_release"] - story["hold_decay"] == story["seller_returned"]
    assert _booked(journal, PAYER) == story["payer_recovered"]
    assert _booked(journal, "bond_free:cover-1") == story["seller_returned"]
    assert _booked(journal, "commons:collector") == story["pair_loss"]
    budget = journal.budget_for("payer-1", marker("payer-budget"))
    assert budget is not None
    assert budget.spent == 0
    assert budget.in_flight == 0
    journal.verify()
