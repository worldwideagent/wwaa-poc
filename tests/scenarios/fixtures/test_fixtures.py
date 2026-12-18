"""Validate fixture identifiers, integer amounts, story arithmetic and timelines."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

import pytest

from scenarios.fixtures import load_fixture
from tests.scenarios.fixtures.conftest import by_id, golden_value, micro


@pytest.mark.parametrize("container", by_id(load_fixture("acts")["acts"] + load_fixture("attacks")["attacks"]))
def test_hour_offsets_are_ordered(container: Mapping[str, Any]) -> None:
    offsets = [step["hour_offset"] for step in container["steps"]]
    assert all(isinstance(offset, int) and not isinstance(offset, bool) and offset >= 0 for offset in offsets)
    assert offsets == sorted(offsets)


def test_print_timeline_is_ordered() -> None:
    offsets = [step["hour_offset"] for step in load_fixture("print_job")["steps"]]
    assert offsets == [0, 0, 1, 12, 24]


def test_key_story_offsets() -> None:
    acts = {act["id"]: act for act in load_fixture("acts")["acts"]}
    attacks = {attack["id"]: attack for attack in load_fixture("attacks")["attacks"]}
    assert [step["hour_offset"] for step in acts["act1"]["steps"][-2:]] == [72, 96]
    assert acts["act2"]["steps"][-1]["hour_offset"] == 72
    assert [step["hour_offset"] for step in acts["act3"]["steps"] if step["id"] in {"a3-dispute", "a3-partial-settle", "a3-disposition"}] == [48, 72, 80]
    assert attacks["rt4"]["steps"][2]["hour_offset"] == 96
    assert attacks["rt4"]["steps"][3]["hour_offset"] == 97
    assert attacks["rt5"]["steps"][-1]["hour_offset"] == 1416


def test_all_stable_ids_are_unique() -> None:
    cast = load_fixture("cast")["cast"]
    cast_ids = [person["id"] for person in cast]
    assert len(cast_ids) == len(set(cast_ids))
    assert {"sam", "alex", "maya", "acoustic-lab", "hvac-coop", "nomad", "attacker-key", "cleaner", "k-old", "rhost", "rguest", "syb-buyer", "syb-seller", "trainer", "farmer"} == set(cast_ids)
    for fixture_name, collection_name in (("acts", "acts"), ("attacks", "attacks")):
        containers = load_fixture(fixture_name)[collection_name]
        container_ids = [container["id"] for container in containers]
        assert len(container_ids) == len(set(container_ids))
        for container in containers:
            step_ids = [step["id"] for step in container["steps"]]
            assert len(step_ids) == len(set(step_ids))


@pytest.mark.parametrize("container", by_id(load_fixture("acts")["acts"] + load_fixture("attacks")["attacks"] + (load_fixture("print_job"),)))
def test_amounts_are_decimal_integer_strings_matching_golden_keys(
    container: Mapping[str, Any], golden: Mapping[str, Any]
) -> None:
    for amount in container["amounts"].values():
        assert set(amount) <= {"micro", "golden_key"}
        assert isinstance(amount["micro"], str)
        assert re.fullmatch(r"[0-9]+", amount["micro"])
        if "golden_key" in amount:
            assert amount["micro"] == str(golden_value(golden, amount["golden_key"]))


@pytest.mark.parametrize("container", by_id(load_fixture("acts")["acts"] + load_fixture("attacks")["attacks"] + (load_fixture("print_job"),)))
def test_amount_and_mandate_references_resolve(container: Mapping[str, Any]) -> None:
    amount_keys = set(container["amounts"])
    for step in container["steps"]:
        assert set(step.get("amount_keys", ())) <= amount_keys
    for mandate in container["mandates"]:
        assert mandate["limit"] in amount_keys
        assert isinstance(mandate["duration_hours"], int) and mandate["duration_hours"] > 0
        assert isinstance(mandate["granted_actions"], tuple)
        assert isinstance(mandate["denied_rights"], tuple)
        assert set(mandate.get("fee_limits", {}).values()) <= amount_keys


def test_hold_references_and_limits_resolve() -> None:
    containers = load_fixture("acts")["acts"] + load_fixture("attacks")["attacks"]
    for container in containers:
        for hold in container.get("holds", ()):
            assert set(hold) >= {"locked", "principal", "carry", "lien", "time_limit_hours"}
            for key in ("locked", "principal", "carry", "lien"):
                assert hold[key] in container["amounts"]
            assert isinstance(hold["time_limit_hours"], int) and hold["time_limit_hours"] > 0


def test_attack_outcomes_use_frozen_decisions_and_named_reasons() -> None:
    attacks = load_fixture("attacks")["attacks"]
    assert len(attacks) == 6
    for attack in attacks:
        outcome = attack["expected_outcome"]
        assert outcome["decisions"]
        assert set(outcome["decisions"]) <= {"ALLOW", "DENY", "INDETERMINATE"}
        assert outcome["reasons"] or outcome["decisions"] == ("ALLOW",)
        for step in attack["steps"]:
            decision = step["expected"]["decision"]
            assert decision in {None, "ALLOW", "DENY", "INDETERMINATE"}
            assert "reason" in step["expected"]


def test_act1_money_conservation() -> None:
    act = load_fixture("acts")["acts"][0]
    assert micro(act, "primary_locked") == micro(act, "primary_principal") + micro(act, "primary_carry")
    assert micro(act, "secondary_locked") == micro(act, "secondary_principal") + micro(act, "secondary_carry")
    assert micro(act, "locked_total") == micro(act, "primary_locked") + micro(act, "secondary_locked")
    assert micro(act, "liens_total") == micro(act, "primary_lien") + micro(act, "secondary_lien")
    assert micro(act, "primary_hold_live") == micro(act, "primary_payee_amount") + micro(act, "primary_payer_rebate")
    assert micro(act, "primary_hold_live") + micro(act, "primary_hold_decay") == micro(act, "primary_locked")
    assert micro(act, "secondary_hold_live") == micro(act, "secondary_payer_returned")
    assert micro(act, "secondary_hold_live") + micro(act, "secondary_hold_decay") == micro(act, "secondary_locked")
    assert micro(act, "payer_net_cost") == micro(act, "primary_principal") + micro(act, "primary_hold_decay") + micro(act, "secondary_hold_decay")
    assert micro(act, "mandate_remaining") == micro(act, "mandate_limit") - micro(act, "payer_net_cost")
    for prefix in ("primary", "secondary"):
        assert micro(act, f"{prefix}_lien_live") + micro(act, f"{prefix}_lien_decay") == micro(act, f"{prefix}_lien")
        assert micro(act, f"{prefix}_bond_release") == micro(act, f"{prefix}_lien_live")


def test_act2_fee_split_and_settlement_conservation() -> None:
    act = load_fixture("acts")["acts"][1]
    assert micro(act, "principal") == micro(act, "base_payee_amount") + micro(act, "fee")
    assert micro(act, "locked") == micro(act, "principal") + micro(act, "carry")
    assert micro(act, "fee") == micro(act, "publisher_amount") + micro(act, "upstream_pool") + micro(act, "commons_gross")
    assert micro(act, "upstream_pool") == micro(act, "upstream_first") + micro(act, "upstream_second")
    assert micro(act, "commons_gross") == micro(act, "commons_net") + micro(act, "commons_offset")
    assert micro(act, "commons_offset") == micro(act, "hold_decay")
    assert micro(act, "payer_net_cost") == micro(act, "principal")
    assert micro(act, "mandate_remaining") == micro(act, "mandate_limit") - micro(act, "payer_net_cost")
    settled = sum(micro(act, key) for key in ("base_payee_amount", "publisher_amount", "upstream_first", "upstream_second", "commons_net", "commons_offset", "payer_rebate"))
    assert settled == micro(act, "locked")
    assert micro(act, "hold_live") + micro(act, "hold_decay") == micro(act, "locked")
    assert micro(act, "lien_live") + micro(act, "lien_decay") == micro(act, "lien")
    assert micro(act, "commons_gross") == micro(act, "boundary_104_decay") + micro(act, "boundary_104_commons_net")
    assert micro(act, "boundary_105_decay") > micro(act, "commons_gross")
    assert micro(act, "boundary_105_commons_net") == 0
    assert micro(act, "boundary_105_rebate") == micro(act, "carry") - micro(act, "boundary_105_decay") + micro(act, "commons_gross")


def test_act3_partial_settlement_and_disposition_conservation() -> None:
    act = load_fixture("acts")["acts"][2]
    assert micro(act, "locked") == micro(act, "principal") + micro(act, "carry")
    assert micro(act, "settle_payee") + micro(act, "frozen_slice") == micro(act, "principal")
    assert micro(act, "settle_payee") + micro(act, "settle_decay") + micro(act, "remainder") == micro(act, "locked")
    assert micro(act, "payer_returned") + micro(act, "disposition_decay") == micro(act, "remainder")
    assert micro(act, "payer_net_cost") == micro(act, "settle_payee") + micro(act, "settle_decay") + micro(act, "disposition_decay")
    assert micro(act, "lien_live_at_disposition") + micro(act, "lien_decay_at_disposition") == micro(act, "lien")


def test_rt4_and_rt5_attack_arithmetic() -> None:
    attacks = {attack["id"]: attack for attack in load_fixture("attacks")["attacks"]}
    rt4 = attacks["rt4"]
    assert micro(rt4, "hold_locked") == micro(rt4, "hold_principal") + micro(rt4, "hold_carry")
    assert micro(rt4, "forfeit") == micro(rt4, "low_cover") + micro(rt4, "low_cover_shortfall")
    rt5 = attacks["rt5"]
    assert micro(rt5, "locked") == micro(rt5, "principal") + micro(rt5, "carry")
    assert micro(rt5, "hold_live") + micro(rt5, "hold_decay") == micro(rt5, "locked")
    assert micro(rt5, "payer_recovered") == micro(rt5, "hold_live") + micro(rt5, "hold_decay")
    assert micro(rt5, "lien_live") + micro(rt5, "lien_decay") == micro(rt5, "lien")
    assert micro(rt5, "seller_returned") + micro(rt5, "hold_decay") == micro(rt5, "lien_live")
    assert micro(rt5, "pair_loss") == micro(rt5, "hold_decay") + micro(rt5, "lien_decay")
    assert micro(rt5, "pair_loss") == micro(rt5, "control_pair_loss")


def test_print_control_has_one_hold_and_conserved_settlement() -> None:
    control = load_fixture("print_job")
    assert control["domain"] == "print"
    assert [step["id"] for step in control["steps"]] == ["print-quote", "print-hold", "print-key-sealed", "print-delivery-observed", "print-settled"]
    assert micro(control, "locked") == micro(control, "principal") + micro(control, "carry")
    assert micro(control, "payee_amount") + micro(control, "hold_decay") + micro(control, "payer_rebate") == micro(control, "locked")
    assert micro(control, "payer_net_cost") == micro(control, "principal") + micro(control, "hold_decay")


def test_act1_hold_release_actor_is_primary_hold_payee() -> None:
    """Rulings 15 and 23: only the payee drafts HOLD_RELEASE for the refundable hold."""
    cast = {person["id"]: person for person in load_fixture("cast")["cast"]}
    act1 = next(act for act in load_fixture("acts")["acts"] if act["id"] == "act1")
    settle_steps = [
        step for step in act1["steps"] if "primary_payee_amount" in step.get("amount_keys", ())
    ]
    assert len(settle_steps) == 1
    primary_payee = settle_steps[0]["actor"]
    assert cast[primary_payee]["role"] == "host"

    release_steps = [
        step for step in act1["steps"] if "HOLD_RELEASE" in step.get("action_kinds", ())
    ]
    assert [step["id"] for step in release_steps] == ["a1-secondary-release"]
    release = release_steps[0]
    assert release["actor"] == primary_payee
    assert release["actor"] not in {mandate["owner"] for mandate in act1["mandates"]}
    assert "host" in release["expected"].lower()
    assert "refundable" in release["expected"].lower()
    assert "claim window" in release["expected"].lower()
    assert act1["operation_id"] == "op-1"
