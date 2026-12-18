"""Journal-level reproduction tests for Round 6 Part B money findings (S12, S18; Ruling 20).

Verifies exact arithmetic, explicit ``shortfall`` in transaction ``effects``,
and exact per-asset posting conservation for past-limit slice settlement and
past-limit slice disposal.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import pytest
from wwaa_core.canonical import format_amount, parse_amount
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_core.vouch.holds import carry_buffer
from wwaa_ledger.journal import Journal

from tests.protocol.journal.conftest import Script, amount, index, marker, pack

pytestmark = pytest.mark.ledger


def _assert_postings_conserve(postings: tuple[dict[str, Any], ...]) -> None:
    totals: dict[str, int] = defaultdict(int)
    for p in postings:
        amt = parse_amount(p["amount"])
        asset = str(p["asset_id"])
        totals[asset] += amt if p["direction"] == "CREDIT" else -amt
    assert totals, "expected non-empty postings"
    for asset, net in totals.items():
        assert net == 0, f"unbalanced postings for {asset}: {net}"


def _seed_funded_hold_with_full_freeze(
    journal: Journal,
    *,
    prefix: str,
    hold_id: str,
    principal: int,
    max_hold_epochs: int,
    default_action: str,
) -> Script:
    """Issue funds, post Alex's bond, open hold, and freeze 100% of principal."""
    script = Script(journal, prefix)
    r_i1 = script.apply(
        "ISSUE_FIXTURE", {"beneficiary_account": "spendable:sam", "amount": amount(500_000_000)}
    )
    _assert_postings_conserve(r_i1.postings)
    r_i2 = script.apply(
        "ISSUE_FIXTURE", {"beneficiary_account": "spendable:alex", "amount": amount(500_000_000)}
    )
    _assert_postings_conserve(r_i2.postings)
    r_b = script.apply(
        "BOND_POST",
        {
            "bond_terms_digest": marker(f"{prefix}-bond"),
            "payer_account": "spendable:alex",
            "bond_account": "bond_free:alex",
            "amount": amount(200_000_000),
        },
        {"claimant_account": "spendable:sam"},
    )
    _assert_postings_conserve(r_b.postings)
    r_o = script.apply(
        "HOLD_OPEN",
        {
            "hold_id": hold_id,
            "term_cid": marker(f"{prefix}-term"),
            "dispatch_digest": marker(f"{prefix}-disp"),
            "payer_account": "spendable:sam",
            "hold_account": f"hold:{hold_id}",
            "amount": amount(principal),
            "max_hold_epochs": index(max_hold_epochs),
        },
        {"bond_account": "bond_free:alex", "default_action": default_action},
    )
    _assert_postings_conserve(r_o.postings)
    r_f = script.apply(
        "HOLD_FREEZE_SLICE",
        {
            "hold_id": hold_id,
            "slice_id": f"slice-{hold_id}",
            "hold_account": f"hold:{hold_id}",
            "frozen_account": f"lien:slice-{hold_id}",
            "amount": amount(principal),
        },
    )
    _assert_postings_conserve(r_f.postings)
    return script


def _apply_ledger(
    script: Script, op: str, fields: dict[str, Any], supplement: dict[str, Any] | None = None
) -> Any:
    script.n += 1
    tx_id = f"{script.prefix}-{script.n:04d}"
    tx, payload = pack(tx_id, op, fields, principal=LEDGER_PRINCIPAL)
    res = script.journal.apply(tx, payload, supplement)
    script.journal.verify_conservation()
    return res


def _advance_clock(script: Script, to_epoch: int) -> None:
    cur = script.journal.clock()
    for e in range(cur, to_epoch):
        _apply_ledger(
            script,
            "CLOCK_ADVANCE",
            {"from_epoch": index(e), "to_epoch": index(e + 1)},
        )


@pytest.mark.xfail(strict=True, reason="S12: past-limit rights settle credits post-limit offset to payer instead of payee")
def test_s12_journal_past_limit_rights_settle_fixes_payer_rebate_at_limit() -> None:
    """S12: Past-limit rights settle fixes payer rebate at limit_epoch; post-limit offset returns to payee."""
    principal = 100_000_000
    fee = 10_000_000
    carry = carry_buffer(principal, 0, 24)
    assert carry == 11_185
    booked = principal + carry
    live_at_24 = value_at(Account(booked, 0), 24)
    live_at_48 = value_at(Account(booked, 0), 48)
    assert live_at_24 == 100_000_000
    assert live_at_48 == 99_988_816

    # Case 1 (exact LEDGER-RECHECK-2 S12 numbers): 2% commons:reserve (200,000), 98% maya (9,800,000).
    j1 = Journal.open(":memory:", ledger_principal=LEDGER_PRINCIPAL)
    try:
        s1 = _seed_funded_hold_with_full_freeze(
            j1,
            prefix="s12c",
            hold_id="h-s12-commons",
            principal=principal,
            max_hold_epochs=24,
            default_action="settle",
        )
        _advance_clock(s1, 48)
        res1 = _apply_ledger(
            s1,
            "HOLD_SETTLE",
            {
                "hold_id": "h-s12-commons",
                "hold_account": "hold:h-s12-commons",
                "payee_account": "spendable:alex",
                "amount": format_amount(live_at_48),
                "basis_digest": marker("s12-basis-1"),
            },
            {
                "fee": str(fee),
                "weights": [
                    {"beneficiary": "commons:reserve", "weight": 200},
                    {"beneficiary": "spendable:maya", "weight": 9800},
                ],
            },
        )
        _assert_postings_conserve(res1.postings)
        j1.verify_conservation()

        # Payer's rebate MUST stay fixed at epoch 24's 11,185 (NEVER 22,369!).
        assert res1.effects["payer_amount"] == 11_185
        # Post-limit offset returns to payee: Alex gets 90,000,000 + Maya gets 9,800,000 = 99,800,000.
        assert res1.effects["payee_amount"] == 99_800_000
        assert res1.effects["commons_fee"] == 200_000 - 22_369
        assert res1.effects["shortfall"] == 0
        credits_by_acct = {
            p["account"]: parse_amount(p["amount"])
            for p in res1.postings
            if p["direction"] == "CREDIT"
        }
        assert credits_by_acct["spendable:sam"] == 11_185
        assert credits_by_acct["spendable:alex"] == 90_000_000
        assert credits_by_acct["spendable:maya"] == 9_800_000
        assert credits_by_acct["commons:reserve"] == 177_631
        assert credits_by_acct["commons:collector"] == 22_369 + res1.effects["lien_decay"]
    finally:
        j1.close()

    # Case 2: 0% commons (100% maya): post-limit decay falls on payee Alex, and shortfall == 11,184 is recorded!
    j2 = Journal.open(":memory:", ledger_principal=LEDGER_PRINCIPAL)
    try:
        s2 = _seed_funded_hold_with_full_freeze(
            j2,
            prefix="s12n",
            hold_id="h-s12-nocommons",
            principal=principal,
            max_hold_epochs=24,
            default_action="settle",
        )
        _advance_clock(s2, 48)
        res2 = _apply_ledger(
            s2,
            "HOLD_SETTLE",
            {
                "hold_id": "h-s12-nocommons",
                "hold_account": "hold:h-s12-nocommons",
                "payee_account": "spendable:alex",
                "amount": format_amount(live_at_48),
                "basis_digest": marker("s12-basis-2"),
            },
            {
                "fee": str(fee),
                "weights": [{"beneficiary": "spendable:maya", "weight": 10000}],
            },
        )
        _assert_postings_conserve(res2.postings)
        j2.verify_conservation()

        assert res2.effects["payer_amount"] == 0
        assert res2.effects["payee_amount"] == live_at_48
        assert res2.effects["shortfall"] == principal - live_at_48 == 11_184
        credits2 = {
            p["account"]: parse_amount(p["amount"])
            for p in res2.postings
            if p["direction"] == "CREDIT"
        }
        assert credits2["spendable:alex"] == 89_988_816
        assert credits2["spendable:maya"] == 10_000_000
    finally:
        j2.close()


@pytest.mark.xfail(strict=True, reason="S18: past-limit HOLD_DISPOSE does not record explicit shortfall in effects")
def test_s18_journal_past_limit_dispose_records_explicit_shortfall() -> None:
    """S18: Past-limit HOLD_DISPOSE records explicit shortfall against the award in effects and conserves value."""
    principal = 100_000_000
    booked = principal + carry_buffer(principal, 0, 24)
    live_at_48 = value_at(Account(booked, 0), 48)
    expected_shortfall = principal - live_at_48
    assert expected_shortfall == 11_184

    # Case A: 100% payee award -> payee absorbs post-limit decay, shortfall == 11,184 recorded.
    ja = Journal.open(":memory:", ledger_principal=LEDGER_PRINCIPAL)
    try:
        sa = _seed_funded_hold_with_full_freeze(
            ja,
            prefix="s18a",
            hold_id="h-s18-payee",
            principal=principal,
            max_hold_epochs=24,
            default_action="settle",
        )
        _advance_clock(sa, 48)
        ra = _apply_ledger(
            sa,
            "HOLD_DISPOSE",
            {
                "hold_id": "h-s18-payee",
                "disposition_digest": marker("s18-disp-a"),
                "frozen_account": "lien:slice-h-s18-payee",
                "amount": amount(principal),
            },
            {
                "payer_principal": "0",
                "payee_principal": str(principal),
                "payee_account": "spendable:alex",
            },
        )
        _assert_postings_conserve(ra.postings)
        ja.verify_conservation()
        assert ra.effects["payee_amount"] == live_at_48
        assert ra.effects["payer_amount"] == 0
        assert ra.effects["shortfall"] == expected_shortfall
        assert ra.effects["payee_shortfall"] == expected_shortfall
        assert ra.effects["payer_shortfall"] == 0
    finally:
        ja.close()

    # Case B: 100% payer award -> payer absorbs post-limit decay, shortfall == 11,184 recorded.
    jb = Journal.open(":memory:", ledger_principal=LEDGER_PRINCIPAL)
    try:
        sb = _seed_funded_hold_with_full_freeze(
            jb,
            prefix="s18b",
            hold_id="h-s18-payer",
            principal=principal,
            max_hold_epochs=24,
            default_action="release",
        )
        _advance_clock(sb, 48)
        rb = _apply_ledger(
            sb,
            "HOLD_DISPOSE",
            {
                "hold_id": "h-s18-payer",
                "disposition_digest": marker("s18-disp-b"),
                "frozen_account": "lien:slice-h-s18-payer",
                "amount": amount(principal),
            },
            {
                "payer_principal": str(principal),
                "payee_principal": "0",
            },
        )
        _assert_postings_conserve(rb.postings)
        jb.verify_conservation()
        assert rb.effects["payer_amount"] == live_at_48
        assert rb.effects["payee_amount"] == 0
        assert rb.effects["shortfall"] == expected_shortfall
        assert rb.effects["payer_shortfall"] == expected_shortfall
        assert rb.effects["payee_shortfall"] == 0
    finally:
        jb.close()
