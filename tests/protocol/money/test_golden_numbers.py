"""Reproduce every golden figure through the protocol implementation."""

import shutil
import subprocess
import sys
from pathlib import Path

from wwaa_core.demurrage_q64 import ALPHA_Q, ASSET_ID, EXPONENT, Account, decay_at, index_at, value_at
from wwaa_core.vouch import legs_sum
from wwaa_core.vouch.bond import BondTerms, forfeit, free_cover, freeze, lien, post, scheduled_loss
from wwaa_core.vouch.dispute import Disposition, resolve_slice
from wwaa_core.vouch.holds import (
    close_slice,
    freeze_slice,
    open_hold,
    refund_on_breach,
    release,
    release_around_slice,
    settle,
    settle_around_slice,
    time_limit_default,
)
from wwaa_core.vouch.royalty import PolicyWeight, RoyaltyPolicy, allocate, commons_leg, largest_remainder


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
    assert value_at(opened.hold.lien, first["terminal_epoch"]) == first["lien_live"]
    assert result.hold_decay == first["hold_decay"]
    assert result.lien_decay == first["lien_decay"]
    assert result.bond_release == first["bond_release"]
    assert result.payee_amount == first["payee_amount"]
    assert result.payer_rebate == first["payer_rebate"]
    assert legs_sum(result.postings) == 0

    second = expected["secondary"]
    opened_second = open_hold(second["principal"], 0, second["time_limit"], claim_window=second["claim_window"])
    assert second["claim_window"] == 24
    assert opened_second.payer_lock == second["locked"]
    assert opened_second.seller_lien == second["lien"]
    assert opened_second.hold.carry == second["carry"]
    released = release(opened_second.hold, second["terminal_epoch"])
    assert value_at(opened_second.hold.account, second["terminal_epoch"]) == second["hold_live"]
    assert value_at(opened_second.hold.lien, second["terminal_epoch"]) == second["lien_live"]
    assert released.payee_amount == second["payee_amount"] == 0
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
    assert expected["base_payee_amount"] == expected["principal"] - allocation.total
    assert result.payee_amount == expected["principal"] - allocation.amount_for("commons")
    assert value_at(opened.hold.account, expected["terminal_epoch"]) == expected["hold_live"]
    assert value_at(opened.hold.lien, expected["terminal_epoch"]) == expected["lien_live"]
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
    # The fixture's bond_release is the live lien before the breach takes the loss out of it.
    # The function reports what is left for the seller, which the fixture calls seller_returned.
    assert value_at(opened.hold.lien, expected["terminal_epoch"]) == expected["lien_live"] == expected["bond_release"]
    assert result.bond_release == expected["seller_returned"] == expected["lien_live"] - expected["hold_decay"]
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


def test_rule_checks(golden: dict) -> None:
    """Figures that pin a rule's edge: no idle carry, the fee offset reaching zero, the cap on a bond loss."""
    checks = golden["rule_checks"]

    for expected in checks["at_limit"].values():
        limit, window = expected["time_limit"], expected["claim_window"]
        opened = open_hold(expected["principal"], 0, limit, claim_window=window)
        end = opened.hold.funded_epoch
        assert (opened.hold.carry, end) == (expected["carry"], limit + window)
        # The carry is exactly enough and no more: one unit less locked is short when it ends. With
        # a claim window it also covers the one unit that the payout at the limit can drop.
        target = expected["principal"] + (1 if window else 0)
        assert value_at(opened.hold.account, end) == expected["hold_live"] == target
        assert value_at(Account(opened.payer_lock - 1, 0), end) == expected["hold_live_one_unit_less_locked"] < target
        assert value_at(opened.hold.lien, end) == expected["lien_live"] == expected["carry"]

    boundary = checks["fee_offset_boundary"]
    for name in ("last_positive", "first_zero"):
        expected = boundary[name]
        opened = open_hold(boundary["principal"], 0, boundary["time_limit"])
        result = settle(opened.hold, expected["epoch"], commons_share=boundary["commons_gross"])
        assert result.hold_decay == expected["hold_decay"]
        assert result.commons_fee == expected["commons_net"]
        assert result.payer_rebate == expected["payer_rebate"]
        assert commons_leg(boundary["commons_gross"], result.hold_decay).commons_amount == expected["commons_net"]
        assert legs_sum(result.postings) == 0
    assert boundary["last_positive"]["commons_net"] > 0 == boundary["first_zero"]["commons_net"]

    story, award = golden["act3"], checks["slice_awarded_to_payee"]
    frozen = freeze_slice(open_hold(story["principal"], 0, story["time_limit"]).hold, story["frozen_slice"])
    partial = settle_around_slice(frozen, story["settle_epoch"])
    to_payee = resolve_slice(partial.hold, award["epoch"], Disposition(0, story["frozen_slice"]))
    assert to_payee.payee_amount == award["payee_amount"]
    assert to_payee.payer_amount == award["payer_amount"]
    assert legs_sum(to_payee.postings) == 0

    breach = checks["breach_after_slice"]
    whole = open_hold(breach["principal"], 0, breach["time_limit"])
    left_open = resolve_slice(
        freeze_slice(whole.hold, breach["slice"]), breach["slice_epoch"], Disposition(breach["slice"], 0)
    ).hold
    assert left_open.reference == breach["reference_after_slice"]
    assert value_at(left_open.account, breach["refund_epoch"]) == breach["hold_live"]
    refund = refund_on_breach(left_open, breach["refund_epoch"])
    assert refund.payer_amount == breach["payer_refund"] == breach["hold_live"] + breach["paid_by_lien"]
    assert refund.bond_release == breach["bond_release"]
    assert legs_sum(refund.postings) == 0

    window = checks["slice_through_window"]
    disputed = freeze_slice(
        open_hold(window["principal"], 0, window["time_limit"], claim_window=window["claim_window"]).hold,
        window["slice"],
    )
    around = time_limit_default(disputed, window["time_limit"])
    assert around.payer_amount == window["payer_returned_at_limit"] > window["principal"] - window["slice"]
    assert around.hold.account.booked == window["slice_booked"]
    closed = close_slice(
        around.hold, around.hold.funded_epoch, payee_awards=(window["slice"],), status="disposed"
    )
    assert (closed.payee_paid, closed.open_total) == ((window["payee_amount"],), 0)
    assert closed.result.payer_amount == window["payer_rest"]

    late = checks["slice_closed_late"]
    alone = freeze_slice(open_hold(late["principal"], 0, late["time_limit"]).hold, late["principal"])
    assert value_at(alone.account, late["epoch"]) == late["hold_live"] < late["principal"]
    fee, breached = late["with_fee"], late["breached"]
    whole_awards = close_slice(
        alone,
        late["epoch"],
        payee_awards=tuple(fee["payee_awards"]),
        commons_share=fee["commons_gross"],
        status="settled",
    )
    assert (whole_awards.payee_paid, whole_awards.open_total) == (tuple(fee["payee_awards"]), 0)
    assert whole_awards.result.commons_fee == fee["commons_net"]
    assert whole_awards.result.payer_amount == fee["payer_amount"]
    short = close_slice(
        alone,
        late["epoch"],
        payee_awards=(breached["payee_award"],),
        payer_award=breached["payer_award"],
        status="disposed",
    )
    assert short.payee_paid == (breached["payee_paid"],)
    assert short.result.payer_amount == breached["payer_paid"]
    assert (short.payee_open, short.payer_open) == ((breached["payee_open"],), breached["payer_open"])
    assert (whole_awards.result.hold.status, short.result.hold.status) == ("settled", "breached")

    for name, fault in checks["proven_fault"].items():
        if name in {"before_remainder", "after_the_limit"}:
            continue
        whole = open_hold(fault["principal"], 0, fault["time_limit"]).hold
        closing = close_slice(
            freeze_slice(whole, fault["principal"]),
            fault["epoch"],
            payee_awards=(fault["payee_award"],),
            payer_award=fault["payer_award"],
            status="disposed",
            payee_at_fault=True,
        )
        assert value_at(whole.account, fault["epoch"]) == fault["hold_live"]
        assert value_at(whole.lien, fault["epoch"]) == fault["lien_live"]
        assert closing.result.restitution == fault["paid_by_lien"] <= fault["due_from_lien"]
        assert (closing.result.payer_amount, closing.payee_paid) == (fault["payer_amount"], (fault["payee_amount"],))
        assert (closing.payer_open, closing.payee_open) == (fault["payer_open"], (fault["payee_open"],))
        assert closing.result.bond_release == fault["bond_release"]
        assert closing.result.hold.status == ("breached" if fault["payer_open"] or fault["payee_open"] else "disposed")
        assert legs_sum(closing.result.postings) == 0
    # The same fault costs the seller the same with and without a dispute.
    fault = checks["proven_fault"]["whole_to_payer"]
    undisputed = refund_on_breach(open_hold(fault["principal"], 0, fault["time_limit"]).hold, fault["epoch"])
    assert (undisputed.payer_amount, undisputed.bond_release) == (fault["payer_amount"], fault["bond_release"])

    steps = checks["proven_fault"]["before_remainder"]
    first = resolve_slice(
        freeze_slice(open_hold(steps["principal"], 0, steps["time_limit"]).hold, steps["slice"]),
        steps["slice_epoch"],
        Disposition(steps["slice"], 0, payee_at_fault=True),
    )
    assert (first.restitution, first.payer_amount) == (steps["paid_by_lien"], steps["payer_amount"])
    assert first.hold.lien == Account(steps["lien_left"], steps["slice_epoch"])
    second = refund_on_breach(first.hold, steps["refund_epoch"])
    assert (second.payer_amount, second.bond_release) == (steps["payer_refund"], steps["bond_release"])
    assert first.payer_amount + second.payer_amount == steps["payer_total"] == steps["locked"]
    assert legs_sum(first.postings) == legs_sum(second.postings) == 0

    late = checks["proven_fault"]["after_the_limit"]
    hold = open_hold(late["principal"], 0, late["time_limit"], claim_window=late["claim_window"]).hold
    default = release_around_slice(freeze_slice(hold, late["slice"]), late["time_limit"])
    assert (default.payer_amount, default.hold.reference) == (late["payer_returned_at_limit"], late["slice_reference"])
    closing = close_slice(
        default.hold,
        late["epoch"],
        payee_awards=(0,),
        payer_award=late["slice"],
        status="disposed",
        payee_at_fault=True,
    )
    assert value_at(default.hold.account, late["epoch"]) == late["slice_live"]
    assert closing.result.restitution == late["paid_by_lien"]
    assert closing.result.payer_amount == late["payer_amount"] == late["slice_reference"]
    assert (closing.result.bond_release, closing.open_total) == (late["bond_release"], 0)

    uneven = checks["uneven_split"]
    weights = tuple(PolicyWeight(f"share-{position}", weight) for position, weight in enumerate(uneven["weights"]))
    assert list(largest_remainder(uneven["total"], weights)) == uneven["shares"]

    nested = checks["nested_split"]
    policy = RoyaltyPolicy((
        PolicyWeight("publisher", 70),
        PolicyWeight("upstream", 28, (
            PolicyWeight("first", 60, (PolicyWeight("first-retained", 75), PolicyWeight("first-forwarded", 25))),
            PolicyWeight("second", 40),
        )),
        PolicyWeight("clearing", 2),
    ))
    allocation = allocate(nested["total"], policy)
    assert allocation.amount_for("publisher") == nested["publisher"]
    assert allocation.amount_for("first-retained") == nested["first_retained"]
    assert allocation.amount_for("first-forwarded") == nested["first_forwarded"]
    assert allocation.amount_for("second") == nested["second"]
    upstream = ("first-retained", "first-forwarded", "second")
    assert sum(allocation.amount_for(name) for name in upstream) == nested["upstream_pool"]
    assert allocation.amount_for("clearing") == nested["clearing"]
    assert allocation.total == nested["total"]

    cover = checks["bond_cover"]
    assert value_at(Account(cover["posted"], 0), cover["epoch"]) == cover["posted_live"]
    encumbered = lien(post(cover["posted"], 0), cover["open_liens"], 0)
    assert free_cover(encumbered.bond, cover["epoch"]) == cover["free_cover"]
    frozen_bond = freeze(encumbered.bond, cover["epoch"]).bond
    for findings, name in ((1, "first"), (2, "second")):
        loss = forfeit(frozen_bond, BondTerms(), cover["epoch"], findings)
        assert loss.scheduled_loss == cover[f"{name}_loss_claim"]
        assert loss.forfeited == cover[f"{name}_loss_paid"]
        # Open liens are not part of the cover a loss can reach.
        assert loss.bond.open_liens == encumbered.bond.open_liens
        assert legs_sum(loss.postings) == 0
    assert loss.shortfall == cover["second_loss_shortfall"]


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

    # The make target that guards the fixture must itself fail on a difference. Run its recipe on a
    # copy of the two files: it passes clean and fails once a figure in the committed file differs.
    lines = (root / "mk/MONEY.mk").read_text(encoding="utf-8").splitlines()
    recipe = [line[1:] for line in lines[lines.index("golden-check:") + 1:] if line.startswith("\t")]
    last = next(position for position, line in enumerate(recipe) if not line.endswith("\\"))
    # Make turns $$ into $ and drops the leading @ before handing the joined lines to the shell.
    script = "\n".join(recipe[: last + 1]).lstrip("@").replace("$$", "$")
    assert "tools/golden_numbers.py" in script and "diff" in script
    tree = tmp_path / "tree"
    (tree / "tools").mkdir(parents=True)
    (tree / "tests/fixtures/contract").mkdir(parents=True)
    shutil.copy(root / "tools/golden_numbers.py", tree / "tools/golden_numbers.py")
    copy = tree / "tests/fixtures/contract/golden_numbers.json"
    shutil.copy(committed, copy)
    clean = subprocess.run(["bash", "-c", script], cwd=tree, capture_output=True, text=True, check=False)
    assert clean.returncode == 0, clean.stderr
    assert "golden numbers ok" in clean.stdout
    copy.write_text(copy.read_text(encoding="utf-8").replace("403119", "403120", 1), encoding="utf-8")
    changed = subprocess.run(["bash", "-c", script], cwd=tree, capture_output=True, text=True, check=False)
    assert changed.returncode != 0
    assert "golden numbers ok" not in changed.stdout
    assert "403120" in changed.stdout
