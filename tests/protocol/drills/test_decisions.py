"""Numerical and signature controls for the isolated red-team fixtures."""

from __future__ import annotations

import json
from pathlib import Path
from threading import Barrier

import pytest
from wwaa_core.errors import ReasonCode
from wwaa_core.vouch.holds import carry_buffer
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.drills import control_pair, decisions


def test_watchtower_and_bond_restitution(monkeypatch):
    replays = []
    replay = decisions.translation.execute_verified_envelopes
    voters = Barrier(3, timeout=30)
    vote = decisions.create_validator_vote

    def observe_vote(*args, **kwargs):
        # All three voters must be active together for every signed checkpoint.
        voters.wait()
        return vote(*args, **kwargs)

    def observe_replay(**kwargs):
        rows = replay(**kwargs)
        replays.append([tx["op"] for tx in rows])
        return rows

    monkeypatch.setattr(decisions.translation, "execute_verified_envelopes", observe_replay)
    monkeypatch.setattr(decisions, "create_validator_vote", observe_vote)
    result = decisions.check(profile=SigningProfile.TEST_128F)
    assert result["status"] == "passed", result
    # Three voters independently derive each block, for both levels of cover.
    assert replays == ([["DECISION_RECORD", "BOND_FREEZE"]] * 3 + [["CLOCK_ADVANCE", "BOND_SLASH"]] * 3) * 2
    assert result["verdict"] == "DENY"
    assert result["reason_codes"] == ["EVIDENCE_EQUIVOCATED"]
    assert result["rejecting_component"] == "watchtower"
    main, control = (result["metrics"][name] for name in ("full", "limited"))
    assert (main["paid"], main["shortfall"]) == (100_000_000, 0)
    assert (control["paid"], control["shortfall"]) == (70_000_000, 30_000_000)
    for case in (main, control):
        assert case["signing_profile"] == SigningProfile.TEST_128F.value
        assert case["scheduled"] == 100_000_000
        assert case["reserved"] == case["paid"] + carry_buffer(case["paid"], 0, 1)
        assert case["replay_postings"] == 0
        assert case["lien"] == 78_382
        assert case["freeze_height"] < case["slash_height"]
    assert result["ledger_journal_ref"] == main["checkpoint"] != control["checkpoint"]
    assert "secret" not in json.dumps(result)


def test_watchtower_refuses_invalid_observations():
    buyer, seller = decisions.Actor("rguest"), decisions.Actor("rhost")
    evidence, first, second, _ = decisions._proof(buyer, seller, decisions.reference("contract"))
    verify = decisions.verify_observation_pair
    assert verify(evidence, seller.key, first, second).is_equivocation
    assert verify(evidence, seller.key, first, None).reason_code == ReasonCode.NOT_MECHANICAL
    assert not verify(evidence, seller.key, first, first).is_equivocation
    assert not verify(evidence, buyer.key, first, second).is_equivocation
    assert not verify(evidence, seller.key, first, {**second, "observation_slot": "poc:s2"}).is_equivocation


def test_control_pair_matches_golden_journal():
    fixture = Path(__file__).resolve().parents[2] / "fixtures/contract/golden_numbers.json"
    expected = json.loads(fixture.read_text(encoding="utf-8"))["attack5"]
    result = control_pair.check(profile=SigningProfile.TEST_128F)
    assert result["status"] == "passed", result
    assert result["verdict"] == "ALLOW" and not result["reason_codes"]
    amounts = result["metrics"]
    assert amounts["signing_profile"] == SigningProfile.TEST_128F.value
    for field in ("principal", "locked", "lien", "terminal_epoch", "hold_decay", "lien_decay",
                  "payer_recovered", "seller_returned", "pair_loss", "control_pair_loss"):
        assert amounts[field] == expected[field], field
    assert amounts["collector_gain"] == amounts["hold_decay"] + amounts["lien_decay"]
    assert amounts["pair_loss"] == amounts["collector_gain"]
    assert "secret" not in json.dumps(result)


@pytest.mark.parametrize("module", [decisions, control_pair])
def test_corrupt_signature_fails_closed(monkeypatch, module):
    def broken_signature(self, suite, message):
        return bytes(17_088)

    monkeypatch.setattr(decisions.Actor, "sign", broken_signature)
    result = module.check(profile=SigningProfile.TEST_128F)
    assert result["status"] == "failed" and result["verdict"] == "INDETERMINATE"
    assert "ledger_journal_ref" not in result
