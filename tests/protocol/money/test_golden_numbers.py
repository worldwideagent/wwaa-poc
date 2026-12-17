"""Reproduce every golden figure through the protocol implementation."""

import subprocess
import sys
from pathlib import Path

from wwaa_core.demurrage_q64 import ALPHA_Q, ASSET_ID, EXPONENT, Account, decay_at, index_at, value_at
from wwaa_core.vouch import legs_sum
from wwaa_core.vouch.bond import BondTerms, scheduled_loss
from wwaa_core.vouch.dispute import Disposition, resolve_slice
from wwaa_core.vouch.holds import (
    freeze_slice,
    open_hold,
    refund_on_breach,
    release,
    settle,
    settle_around_slice,
)
from wwaa_core.vouch.royalty import PolicyWeight, RoyaltyPolicy, allocate, commons_leg


def test_constants_and_index(golden: dict) -> None:
    assert ASSET_ID == golden["asset_id"]
    assert EXPONENT == golden["exponent"]
    assert ALPHA_Q == golden["alpha_q"]
    for epoch, expected in golden["index"].items():
        assert index_at(int(epoch)) == expected


def test_act_one(golden: dict) -> None:
    expected = golden["act1"]
    first = expected["primary"]
    opened = open_hold(first["principal"], 0, first["time_limit"])
    assert opened.payer_lock == first["locked"]
    assert opened.seller_lien == first["lien"]
    assert opened.hold.carry == first["carry"]
    result = settle(opened.hold, first["terminal_epoch"])
    assert value_at(opened.hold.account, first["terminal_epoch"]) == first["hold_live"]
    assert result.hold_decay == first["hold_decay"]
    assert result.lien_decay == first["lien_decay"]
    assert result.bond_release == first["bond_release"]
    assert result.payee_amount == first["payee_amount"]
    assert result.payer_rebate == first["payer_rebate"]
    assert legs_sum(result.postings) == 0

    second = expected["secondary"]
    opened_second = open_hold(second["principal"], 0, second["time_limit"])
    assert opened_second.payer_lock == second["locked"]
    assert opened_second.seller_lien == second["lien"]
    assert opened_second.hold.carry == second["carry"]
    released = release(opened_second.hold, second["terminal_epoch"])
    assert released.payer_amount == second["payer_returned"]
    assert released.hold_decay == second["hold_decay"]
    assert released.lien_decay == second["lien_decay"]
    assert released.bond_release == second["bond_release"]
    assert legs_sum(released.postings) == 0

    assert opened.payer_lock + opened_second.payer_lock == expected["locked_total"]
    assert opened.seller_lien + opened_second.seller_lien == expected["liens_total"]
    net_cost = expected["locked_total"] - result.payer_amount - released.payer_amount
    assert net_cost == expected["payer_net_cost"]


def test_act_two(golden: dict) -> None:
    expected = golden["act2"]
    policy = RoyaltyPolicy((
        PolicyWeight("publisher", 70),
        PolicyWeight("upstream", 28, (PolicyWeight("first", 60), PolicyWeight("second", 40))),
        PolicyWeight("commons", 2),
    ))
    allocation = allocate(expected["fee"], policy)
    assert allocation.amount_for("publisher") == expected["publisher_amount"]
    upstream = allocation.amount_for("first") + allocation.amount_for("second")
    assert upstream == expected["upstream_pool"]
    assert allocation.amount_for("first") == expected["upstream_first"]
    assert allocation.amount_for("second") == expected["upstream_second"]
    assert allocation.amount_for("commons") == expected["commons_gross"]
    assert allocation.total == expected["fee"]

    opened = open_hold(expected["principal"], 0, expected["time_limit"])
    assert opened.payer_lock == expected["locked"]
    assert opened.seller_lien == expected["lien"]
    assert opened.hold.carry == expected["carry"]
    result = settle(
        opened.hold,
        expected["terminal_epoch"],
        payee_amount=expected["payee_amount"],
        commons_share=expected["commons_gross"],
    )
    fee = commons_leg(expected["commons_gross"], result.hold_decay)
    assert value_at(opened.hold.account, expected["terminal_epoch"]) == expected["hold_live"]
    assert result.hold_decay == expected["hold_decay"]
    assert result.lien_decay == expected["lien_decay"]
    assert result.bond_release == expected["bond_release"]
    assert result.payer_amount == expected["payer_rebate"]
    assert fee.payer_offset == expected["commons_offset"]
    assert result.commons_fee == fee.commons_amount == expected["commons_net"]
    assert opened.payer_lock - result.payer_amount == expected["payer_net_cost"]
    assert legs_sum(result.postings) == 0


def test_act_three(golden: dict) -> None:
    expected = golden["act3"]
    opened = open_hold(expected["principal"], 0, expected["time_limit"])
    assert opened.payer_lock == expected["locked"]
    assert opened.seller_lien == expected["lien"]
    assert opened.hold.carry == expected["carry"]
    frozen = freeze_slice(opened.hold, expected["frozen_slice"])
    assert frozen.account == opened.hold.account
    assert value_at(frozen.account, expected["freeze_epoch"]) == expected["live_at_freeze"]

    partial = settle_around_slice(frozen, expected["settle_epoch"])
    assert partial.payee_amount == expected["settle_payee"]
    assert partial.hold_decay == expected["settle_decay"]
    assert partial.hold.account.booked == expected["remainder"]
    assert partial.hold.account.ref == expected["settle_epoch"]
    assert legs_sum(partial.postings) == 0
    slack = value_at(partial.hold.account, expected["time_limit"]) - expected["frozen_slice"]
    assert slack == expected["slack_at_limit"]

    disposition = Disposition(expected["frozen_slice"], 0)
    disposed = resolve_slice(partial.hold, expected["disposition_epoch"], disposition)
    assert disposed.hold_decay == expected["disposition_decay"]
    assert disposed.payer_amount == expected["payer_returned"]
    assert disposed.lien_decay == expected["lien_decay_at_disposition"]
    assert disposed.bond_release == expected["lien_live_at_disposition"]
    assert opened.payer_lock - disposed.payer_amount == expected["payer_net_cost"]
    assert legs_sum(disposed.postings) == 0


def test_attack_five(golden: dict) -> None:
    expected = golden["attack5"]
    opened = open_hold(expected["principal"], 0, expected["time_limit"])
    assert opened.payer_lock == expected["locked"]
    assert opened.seller_lien == expected["lien"]
    assert opened.hold.carry == expected["carry"]
    result = refund_on_breach(opened.hold, expected["terminal_epoch"])
    assert value_at(opened.hold.account, expected["terminal_epoch"]) == expected["hold_live"]
    assert result.hold_decay == expected["hold_decay"]
    assert result.lien_decay == expected["lien_decay"]
    assert result.payer_amount == expected["payer_recovered"]
    assert result.bond_release == expected["seller_returned"]
    assert result.commons_decay == expected["pair_loss"]
    assert legs_sum(result.postings) == 0

    epoch = expected["terminal_epoch"]
    control = decay_at(Account(expected["locked"], 0), epoch)
    control += decay_at(Account(expected["lien"], 0), epoch)
    assert control == expected["control_pair_loss"] == result.commons_decay


def test_bond_schedule_golden(golden: dict) -> None:
    terms = BondTerms()
    assert scheduled_loss(terms, 1) == golden["bond_schedule"]["first"]
    assert scheduled_loss(terms, 2) == golden["bond_schedule"]["second"]


def test_generator_reproduces_committed_json(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[3]
    output = tmp_path / "golden.json"
    subprocess.run(
        [sys.executable, str(root / "tools/golden_numbers.py"), "--output", str(output)],
        check=True,
        cwd=root,
    )
    committed = root / "tests/fixtures/contract/golden_numbers.json"
    assert output.read_bytes() == committed.read_bytes()
