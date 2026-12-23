"""Service-level reproduction tests for Round 6 Part B money findings (LEDGER-RECHECK-2.md, Ruling 20).

Covers S3 (fee charged once per hold line, recorded in state digest, slice default never asks
for a second receipt or charges twice), S4 (freeze leaving less than line's fee undisputed
refused with FEE_LIMIT_EXCEEDED; decayed full-freeze pays the fee's payee instead of
releasing to payer), S13 (terms with more than one rights dependency refused), and S12/S18
(awards before the payer's rebate, a coverage breach with its open claims, per-asset conservation
across all blocks on sequencer and all 3 validator replicas).

Each settlement fixture binds the dependency fee to Sam, who signs the
terms. Alex receives the settlement. The Act 2 suite separately requires
PRINCIPAL_MISMATCH when a dependency names Alex as payer.
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.vouch.holds import carry_buffer
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import LedgerOpRequest
from wwaa_services.ledger_node.sequencer.translation import ReplicaMetadata, replica_substates

from .conftest import (
    SessionCryptoRig,
    register_account_mandate,
    sign_wwap_envelope,
)
from .test_recheck1_repro import _make_terms, _snapshot_state


def _assert_all_blocks_conserve_and_agree(ledger: Any) -> None:
    """Assert per-asset posting conservation on every finalised block and replica agreement."""
    seq = ledger._sequencer  # noqa: SLF001
    assert seq is not None
    seq_cp = ledger.client.get_latest_checkpoint()
    seq_height = parse_index(seq_cp.body["sequence"])
    seq_substates = replica_substates(seq._journal, seq._meta)  # noqa: SLF001
    seq._journal.verify_conservation()  # noqa: SLF001
    for h in range(seq_height + 1):
        prop = seq._store.get_proposal_archive(h)  # noqa: SLF001
        assert prop is not None
        for tx in prop["transactions"]:
            totals: dict[str, int] = defaultdict(int)
            for posting in tx["postings"]:
                amt = parse_amount(posting["amount"])
                asset = str(posting["asset_id"])
                totals[asset] += amt if posting["direction"] == "CREDIT" else -amt
            for asset, net in totals.items():
                assert net == 0, f"block {h} tx {tx['tx_id']} unbalanced for {asset}: {net}"
    assert ledger.wait_for_final_delivery(timeout=15.0)
    for vid, vsvc in ledger._validators.items():  # noqa: SLF001
        assert vsvc._meta is not None  # noqa: SLF001
        assert replica_substates(vsvc._journal, vsvc._meta) == seq_substates, f"{vid} substates diverged"
        vsvc._journal.verify_conservation()  # noqa: SLF001


def _register_royalty_and_receipt(
    rig: SessionCryptoRig,
    ledger: Any,
    *,
    tag: str,
    fee_split: list[dict[str, Any]],
    receipt_count: int = 1,
) -> tuple[str, str, str, list[str]]:
    """Register one royalty_policy and ``receipt_count`` distinct rights.use_receipts."""
    client = ledger.client
    bom_dig = digest_text(digest("wwaa-poc/v1/spine.bom", f"bom-{tag}".encode("ascii")))
    lic_dig = digest_text(digest("wwaa-poc/v1/rights.grant", f"lic-{tag}".encode("ascii")))
    rpol = validate(
        "royalty_policy",
        {
            "schema": "wwaa-poc/royalty_policy/1",
            "bom_revision_digest": bom_dig,
            "license_digest": lic_dig,
            "fee_split": fee_split,
            "pool_account_id": "maya",
            "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
            "cascade": "NONE",
        },
    )
    rpol_dig = digest_text(record_digest("royalty_policy", rpol))
    reg_p = client.submit_ledger_op(
        LedgerOpRequest(
            operation_id=f"op-rpol-{tag}",
            envelope=sign_wwap_envelope(
                rig,
                ledger.genesis,
                account_id="maya",
                payload_type="royalty_policy",
                payload=rpol,
                operation_id=f"op-rpol-{tag}",
            ),
            wait_ms=0,
        ),
        idempotency_key=f"idem-rpol-{tag}",
    )
    assert reg_p.status == "FINAL"

    util_digs = [_register_receipt(rig, ledger, tag, i, rpol_dig, bom_dig) for i in range(receipt_count)]
    return rpol_dig, bom_dig, lic_dig, util_digs


def _register_receipt(rig: SessionCryptoRig, ledger: Any, tag: str, i: int, rpol_dig: str, bom_dig: str) -> str:
    util_dig = digest_text(digest("wwaa-poc/v1/rights.use_receipt", f"util-{tag}-{i}".encode("ascii")))
    rec = validate(
        "rights.use_receipt",
        {
            "schema": "wwaa-poc/rights.use_receipt/1",
            "royalty_policy_digest": rpol_dig,
            "bom_revision_digest": bom_dig,
            "utilization_event_digest": util_dig,
            "usage_policy_digest": digest_text(digest("wwaa-poc/v1/rights.grant", f"up-{tag}".encode("ascii"))),
            "result_digest": digest_text(digest("wwaa-poc/v1/spine.revision", f"res-{tag}-{i}".encode("ascii"))),
            "quantity": "1",
        },
    )
    _submit(rig, ledger, "maya", "rights.use_receipt", rec, f"op-rec-{tag}-{i}")
    return util_dig


def _submit(
    rig: SessionCryptoRig, ledger: Any, account_id: str, payload_type: str, payload: Any, op_id: str, **extra: Any
) -> None:
    envelope = sign_wwap_envelope(
        rig,
        ledger.genesis,
        account_id=account_id,
        payload_type=payload_type,
        payload=payload,
        operation_id=op_id,
        **extra,
    )
    response = ledger.client.submit_ledger_op(
        LedgerOpRequest(operation_id=op_id, envelope=envelope, wait_ms=0), idempotency_key=f"idem-{op_id}"
    )
    assert response.status == "FINAL", response.reason_codes


def _spendable_live(ledger: Any, account_id: str) -> int:
    resp = ledger.client.get_ledger_account(account_id)
    return sum(parse_amount(a.live) for a in resp.accounts if a.kind == "spendable")


def test_s3_rights_slice_default_charges_fee_once_and_never_takes_second_receipt(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S3: Remainder settle records fee charged in state digest; slice default pays payee with no 2nd receipt or 2nd fee."""
    # Also verify ReplicaMetadata.state_digest() covers rights_fee_charged_holds directly.
    meta_a = ReplicaMetadata.from_genesis(crypto_rig.genesis_128f)
    meta_b = meta_a.clone()
    assert hasattr(meta_b, "rights_fee_charged_holds")
    meta_b.rights_fee_charged_holds.add("hold-s3-digest-check")
    assert meta_a.state_digest() != meta_b.state_digest()

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        seq = ledger._sequencer  # noqa: SLF001
        assert hooks is not None and seq is not None

        m_dig = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-s3-sam",
            operation_id="op-s3-m-sam",
        )
        # Register policy P (100% maya) and TWO receipts R1, R2 for (P, B):
        # proving both that a single receipt is enough AND a second receipt R2 is NEVER consumed!
        rpol_dig, bom_dig, lic_dig, util_digs = _register_royalty_and_receipt(
            crypto_rig,
            ledger,
            tag="s3",
            fee_split=[{"payee_account_id": "maya", "basis_points": 10000}],
            receipt_count=2,
        )

        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, term_cid = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s3-1",
                    "amount": "100000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "royalty_policy_digest": rpol_dig,
                    "bom_revision_digest": bom_dig,
                    "license_digest": lic_dig,
                    "payer_account_id": "sam",
                    "fee": "10000000",
                }
            ],
            tag="s3-terms",
        )
        open_r = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s3-open",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-s3-open",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s3-open",
        )
        assert open_r.status == "FINAL", open_r.reason_codes

        # Sam freezes 90,000,000, leaving exactly 10,000,000 (== fee) undisputed.
        frz_body = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "case_id": "case-s3-1",
                "term_cid": term_cid,
                "hold_id": "hold-s3-1",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "alleged_rule": "poc:rule",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "held_amount": "90000000",
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"s3")),
                "opened_at": "0",
            },
        )
        frz_r = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s3-frz",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="dispute.case_intent",
                    payload=frz_body,
                    operation_id="op-s3-frz",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s3-frz",
        )
        assert frz_r.status == "FINAL"

        alex_before = _spendable_live(ledger, "alex")
        maya_before = _spendable_live(ledger, "maya")
        alex_at_24_without_payout = value_at(Account(alex_before, 0), 24)
        maya_at_24_without_payout = value_at(Account(maya_before, 0), 24)

        # Advance 24h: at epoch 24 remainder settles 10M (10M fee to Maya, 0 to Alex, consumes 1 receipt)
        # AND slice default disposes 90M to Alex with NO second fee and NO second receipt consumed!
        clk = hooks.advance_clock(
            ClockAdvanceRequest(hours=24, reason="s3 limit crossing"),
            idempotency_key="clk-s3-24",
        )
        assert parse_index(clk.new_epoch) == 24
        assert _spendable_live(ledger, "alex") - alex_at_24_without_payout == 90_000_000
        assert _spendable_live(ledger, "maya") - maya_at_24_without_payout == 10_000_000
        # Exactly ONE of the two receipts was consumed; the second remains available!
        assert len(seq._meta.used_utilization_events) == 1  # noqa: SLF001
        assert "hold-s3-1" in seq._meta.rights_fee_charged_holds  # noqa: SLF001
        assert set(util_digs) - seq._meta.used_utilization_events  # noqa: SLF001
        _assert_all_blocks_conserve_and_agree(ledger)


def test_s4_freeze_leaving_less_than_fee_refused_and_decayed_full_freeze_keeps_the_fee_claim(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S4: Freeze leaving 0 < undisputed < fee is refused FEE_LIMIT_EXCEEDED; a decayed full freeze pays what is there to the fee's payee."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        m_dig = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-s4-sam",
            operation_id="op-s4-m-sam",
        )
        rpol_dig, bom_dig, lic_dig, _ = _register_royalty_and_receipt(
            crypto_rig,
            ledger,
            tag="s4",
            fee_split=[{"payee_account_id": "maya", "basis_points": 10000}],
            receipt_count=1,
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))

        # Part 1: 100M line with 10M fee; Sam attempts to freeze 90,000,001 (leaves 9,999,999 < 10M) -> REFUSED FEE_LIMIT_EXCEEDED.
        terms1, term_cid1 = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s4-partial",
                    "amount": "100000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "royalty_policy_digest": rpol_dig,
                    "bom_revision_digest": bom_dig,
                    "license_digest": lic_dig,
                    "payer_account_id": "sam",
                    "fee": "10000000",
                }
            ],
            tag="s4-t1",
        )
        r_open1 = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s4-open1",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms1,
                    operation_id="op-s4-open1",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s4-open1",
        )
        assert r_open1.status == "FINAL", r_open1.reason_codes

        snap_before = _snapshot_state(ledger, holds=("hold-s4-partial",))
        bad_frz = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "case_id": "case-s4-bad",
                "term_cid": term_cid1,
                "hold_id": "hold-s4-partial",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "alleged_rule": "poc:rule",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "held_amount": "90000001",
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"s4-bad")),
                "opened_at": "0",
            },
        )
        rej = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s4-bad-frz",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="dispute.case_intent",
                    payload=bad_frz,
                    operation_id="op-s4-bad-frz",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s4-bad-frz",
        )
        assert rej.status == "REJECTED"
        assert ReasonCode.FEE_LIMIT_EXCEEDED in rej.reason_codes
        assert _snapshot_state(ledger, holds=("hold-s4-partial",)) == snap_before

        # Part 2 (S4 decay variant): amount == fee == 10M, fully frozen (0 undisputed), claim_window=24.
        # At epoch 48 live < 10M; the slice default pays Maya what is left and keeps the rest of the fee as a claim (NOT released to Sam!).
        rpol_dig2, bom_dig2, lic_dig2, _ = _register_royalty_and_receipt(
            crypto_rig,
            ledger,
            tag="s4v2",
            fee_split=[{"payee_account_id": "maya", "basis_points": 10000}],
            receipt_count=1,
        )
        terms2, term_cid2 = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s4-full",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "claim_window_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "royalty_policy_digest": rpol_dig2,
                    "bom_revision_digest": bom_dig2,
                    "license_digest": lic_dig2,
                    "payer_account_id": "sam",
                    "fee": "10000000",
                }
            ],
            tag="s4-t2",
        )
        r_open2 = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s4-open2",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms2,
                    operation_id="op-s4-open2",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s4-open2",
        )
        assert r_open2.status == "FINAL"
        full_frz = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "case_id": "case-s4-full",
                "term_cid": term_cid2,
                "hold_id": "hold-s4-full",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "alleged_rule": "poc:rule",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "held_amount": "10000000",
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"s4-full")),
                "opened_at": "0",
            },
        )
        r_frz2 = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s4-frz2",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="dispute.case_intent",
                    payload=full_frz,
                    operation_id="op-s4-frz2",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s4-frz2",
        )
        assert r_frz2.status == "FINAL"

        sam_before = _spendable_live(ledger, "sam")
        sam_at_48_no_refund = value_at(Account(sam_before, 0), 48)
        booked2 = 10_000_000 + carry_buffer(10_000_000, 0, 24)
        expected_live_48 = value_at(Account(booked2, 0), 48)
        assert expected_live_48 < 10_000_000

        clk = hooks.advance_clock(
            ClockAdvanceRequest(hours=48, reason="s4 full freeze decay past limit"),
            idempotency_key="clk-s4-48",
        )
        assert parse_index(clk.new_epoch) == 48
        settled = client.get_ledger_hold("hold-s4-full")
        assert settled.state == "SETTLED"
        assert [(claim.account_ref, claim.amount) for claim in settled.open_claims] == [
            ("spendable:maya", str(10_000_000 - expected_live_48))
        ]
        # Sam gets 0 back (did NOT receive the ~10M slice!).
        assert _spendable_live(ledger, "sam") == sam_at_48_no_refund
        _assert_all_blocks_conserve_and_agree(ledger)


def test_late_receipt_charges_a_small_slice_no_more_than_its_principal(crypto_rig: SessionCryptoRig) -> None:
    """The remainder went back without a fee, then a receipt came. The fee is larger than the slice that is left."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        hooks = ledger.hooks_client
        assert hooks is not None
        mandate = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-late-sam",
            operation_id="op-late-m-sam",
        )
        policy, bom, licence, _ = _register_royalty_and_receipt(
            crypto_rig,
            ledger,
            tag="late",
            fee_split=[{"payee_account_id": "maya", "basis_points": 10000}],
            receipt_count=0,
        )
        terms, term_cid = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-late",
                    "amount": "100000000",
                    "release_rule_digest": digest_text(digest("wwaa-poc/v1/terms", b"default:settle")),
                    "max_hold_epochs": "24",
                    "claim_window_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "royalty_policy_digest": policy,
                    "bom_revision_digest": bom,
                    "license_digest": licence,
                    "payer_account_id": "sam",
                    "fee": "10000000",
                }
            ],
            tag="late",
        )
        _submit(crypto_rig, ledger, "sam", "terms", terms, "op-late-open", mandate_digest=mandate)
        freeze = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "case_id": "case-late",
                "term_cid": term_cid,
                "hold_id": "hold-late",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "alleged_rule": "poc:rule",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "held_amount": "5000000",
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"late")),
                "opened_at": "0",
            },
        )
        _submit(crypto_rig, ledger, "sam", "dispute.case_intent", freeze, "op-late-frz")
        hooks.advance_clock(ClockAdvanceRequest(hours=24, reason="late receipt: limit"), idempotency_key="clk-late-24")
        left = ledger.client.get_ledger_hold("hold-late")
        assert (left.state, left.principal_amount, left.carry_amount) == ("FROZEN", "5000000", "0")

        _register_receipt(crypto_rig, ledger, "late", 0, policy, bom)
        maya_later = value_at(Account(_spendable_live(ledger, "maya"), 24), 48)
        hooks.advance_clock(ClockAdvanceRequest(hours=24, reason="late receipt: window"), idempotency_key="clk-late-48")

        # The clock runs. The whole slice is the fee's, and what it lost since the limit is Maya's claim.
        live = value_at(Account(5_000_000, 24), 48)
        closed = ledger.client.get_ledger_hold("hold-late")
        assert closed.state == "SETTLED"
        assert _spendable_live(ledger, "maya") - maya_later == live
        assert [(claim.account_ref, claim.amount) for claim in closed.open_claims] == [
            ("spendable:maya", str(5_000_000 - live))
        ]
        _assert_all_blocks_conserve_and_agree(ledger)


def test_s13_terms_with_more_than_one_rights_dependency_refused(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S13: Terms declaring more than one rights dependency are refused with state unchanged."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        m_dig = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-s13-sam",
            operation_id="op-s13-m-sam",
        )
        rpol1, bom1, lic1, _ = _register_royalty_and_receipt(
            crypto_rig,
            ledger,
            tag="s13-p1",
            fee_split=[{"payee_account_id": "maya", "basis_points": 10000}],
            receipt_count=1,
        )
        rpol2, bom2, lic2, _ = _register_royalty_and_receipt(
            crypto_rig,
            ledger,
            tag="s13-p2",
            fee_split=[{"payee_account_id": "maya", "basis_points": 10000}],
            receipt_count=0,
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s13-multi",
                    "amount": "100000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "royalty_policy_digest": rpol1,
                    "bom_revision_digest": bom1,
                    "license_digest": lic1,
                    "payer_account_id": "sam",
                    "fee": "5000000",
                },
                {
                    "royalty_policy_digest": rpol2,
                    "bom_revision_digest": bom2,
                    "license_digest": lic2,
                    "payer_account_id": "sam",
                    "fee": "5000000",
                },
            ],
            tag="s13-multi",
        )
        snap_before = _snapshot_state(ledger, holds=("hold-s13-multi",))
        rej = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s13-multi",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-s13-multi",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s13-multi",
        )
        assert rej.status == "REJECTED"
        assert ReasonCode.GRANT_RESTRICTED in rej.reason_codes
        assert _snapshot_state(ledger, holds=("hold-s13-multi",)) == snap_before
        _assert_all_blocks_conserve_and_agree(ledger)


def test_s12_s18_service_past_limit_rights_settle_and_dispose_exact_amounts_and_conservation(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S12 + S18 end-to-end: past-limit rights settle fixes rebate at limit; past-limit dispose records shortfall."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        seq = ledger._sequencer  # noqa: SLF001
        assert hooks is not None and seq is not None

        m_dig = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-s12-sam",
            operation_id="op-s12-m-sam",
        )
        # Policy with 2% commons:reserve (200,000) and 98% maya (9,800,000) — exact S12 scenario!
        rpol_dig, bom_dig, lic_dig, _ = _register_royalty_and_receipt(
            crypto_rig,
            ledger,
            tag="s12-svc",
            fee_split=[
                {"payee_account_id": "commons:reserve", "basis_points": 200},
                {"payee_account_id": "maya", "basis_points": 9800},
            ],
            receipt_count=1,
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))

        # Hold 1 (S12): rights line, 100M, limit 24, claim_window 24, full freeze -> settles at epoch 48.
        t1, tcid1 = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s12-svc",
                    "amount": "100000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "claim_window_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "royalty_policy_digest": rpol_dig,
                    "bom_revision_digest": bom_dig,
                    "license_digest": lic_dig,
                    "payer_account_id": "sam",
                    "fee": "10000000",
                }
            ],
            tag="s12-svc-t1",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-s12-open1",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t1,
                        operation_id="op-s12-open1",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-s12-open1",
            ).status
            == "FINAL"
        )
        # Hold 2 (S18): plain settle line (no rights), 100M, limit 24, claim_window 24, full freeze -> disposes at epoch 48.
        t2, tcid2 = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s18-svc",
                    "amount": "100000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "claim_window_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            tag="s18-svc-t2",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-s18-open2",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t2,
                        operation_id="op-s18-open2",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-s18-open2",
            ).status
            == "FINAL"
        )

        # Freeze 100M on both holds.
        for hid, tcid, cid, op_f in (
            ("hold-s12-svc", tcid1, "case-s12-svc", "op-s12-frz"),
            ("hold-s18-svc", tcid2, "case-s18-svc", "op-s18-frz"),
        ):
            frz = validate(
                "dispute.case_intent",
                {
                    "schema": "wwaa-poc/dispute.case_intent/1",
                    "case_id": cid,
                    "term_cid": tcid,
                    "hold_id": hid,
                    "claimant_authority_id": "sam",
                    "respondent_authority_id": "alex",
                    "alleged_rule": "poc:rule",
                    "asset_id": FIXTURE_ASSET_ID,
                    "exponent": FIXTURE_ASSET_EXPONENT,
                    "held_amount": "100000000",
                    "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", cid.encode())),
                    "opened_at": "0",
                },
            )
            assert (
                client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=op_f,
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="sam",
                            payload_type="dispute.case_intent",
                            payload=frz,
                            operation_id=op_f,
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-{op_f}",
                ).status
                == "FINAL"
            )

        sam_before = _spendable_live(ledger, "sam")
        alex_before = _spendable_live(ledger, "alex")
        maya_before = _spendable_live(ledger, "maya")
        sam_48_base = value_at(Account(sam_before, 0), 48)
        alex_48_base = value_at(Account(alex_before, 0), 48)
        maya_48_base = value_at(Account(maya_before, 0), 48)

        clk = hooks.advance_clock(
            ClockAdvanceRequest(hours=48, reason="s12+s18 past limit"),
            idempotency_key="clk-s12-s18-48",
        )
        assert parse_index(clk.new_epoch) == 48

        # Exact payouts at epoch 48:
        # - hold-s12-svc: the awards are whole, Alex 90,000,000 and Maya 9,800,000; Sam gets the 11,185 left over.
        # - hold-s18-svc: Sam == 0, Alex == 99,988,816; the missing 11,184 are kept as Alex's claim.
        assert _spendable_live(ledger, "sam") - sam_48_base == 11_185
        assert _spendable_live(ledger, "alex") - alex_48_base == 90_000_000 + 99_988_816
        assert _spendable_live(ledger, "maya") - maya_48_base == 9_800_000

        # The breach stands in the journal log and in the public view of the hold.
        disp_rows = [
            json.loads(op.result_json)
            for op in seq._journal.operations()  # noqa: SLF001
            if op.op == "HOLD_DISPOSE"
        ]
        assert len(disp_rows) == 1
        assert disp_rows[0]["effects"]["coverage_breach_open"] == 11_184
        assert disp_rows[0]["effects"]["coverage_breach_secured"] == 0
        breached = client.get_ledger_hold("hold-s18-svc")
        assert [(claim.account_ref, claim.amount) for claim in breached.open_claims] == [("spendable:alex", "11184")]
        assert client.get_ledger_hold("hold-s12-svc").open_claims == []

        _assert_all_blocks_conserve_and_agree(ledger)
