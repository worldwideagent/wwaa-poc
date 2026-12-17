"""Tests proving strict separation between ledger logical clock (``ledger_epoch``) and account ``policy_epoch``."""

from __future__ import annotations

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    BudgetLedger,
    GateSnapshot,
    PinnedTermsEntry,
    ProposedEffect,
    SignerKeyRecord,
    evaluate,
    recheck_gated_send,
    recheck_stateless,
)
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import (
    PolicyWatermark,
    mandate_digest,
    verify_mandate_chain,
)
from wwaa_core.types.signing import KeyRole, SignerOp

from tests.protocol.gate.helpers import (
    CHECKPOINT_E2,
    EXECUTION_DOMAIN,
    WRITER_FENCE_2,
    GateKeyRing,
    make_draft,
    make_terms,
)

pytestmark = [pytest.mark.broker, pytest.mark.crypto, pytest.mark.slow]


def test_divergent_ledger_epoch_1000_and_policy_epoch_2_are_never_interchanged(
    keyring: GateKeyRing,
) -> None:
    """With ledger_epoch=1000 (hours) and policy_epoch=2 (counter), neither is compared with the other."""
    # Root mandate signed at policy_epoch=2, valid for ledger epochs [900, 1500)
    mandate_e2 = keyring.root_mandate_epoch2_high_clock

    # 1. verify_mandate_chain accepts ledger_epoch=1000 with account policy_epoch=2
    ver_ok = verify_mandate_chain(
        (mandate_e2,),
        keyring.account_state_e2,
        ledger_epoch=1000,
    )
    assert ver_ok.valid is True
    assert ver_ok.reason_codes == ()

    # Backwards-compatible alias current_epoch=1000 also works
    ver_alias = verify_mandate_chain(
        (mandate_e2,),
        keyring.account_state_e2,
        current_epoch=1000,
    )
    assert ver_alias.valid is True

    # Conflicting ledger_epoch and current_epoch alias raises ValueError
    with pytest.raises(ValueError, match="disagree"):
        verify_mandate_chain(
            (mandate_e2,),
            keyring.account_state_e2,
            ledger_epoch=1000,
            current_epoch=2,
        )

    # Ledger clock before not_before (ledger_epoch=2 == policy_epoch, which MUST fail as expired/not-yet-valid)
    ver_wrong_clock = verify_mandate_chain(
        (mandate_e2,),
        keyring.account_state_e2,
        ledger_epoch=2,
    )
    assert ver_wrong_clock.valid is False
    assert ver_wrong_clock.reason_codes == (ReasonCode.MANDATE_EXPIRED,)

    # Ledger clock past expires_at (ledger_epoch=1500) triggers MANDATE_EXPIRED, never POLICY_EPOCH_SUPERSEDED
    ver_expired = verify_mandate_chain(
        (mandate_e2,),
        keyring.account_state_e2,
        ledger_epoch=1500,
    )
    assert ver_expired.valid is False
    assert ReasonCode.MANDATE_EXPIRED in ver_expired.reason_codes
    assert ReasonCode.POLICY_EPOCH_SUPERSEDED not in ver_expired.reason_codes

    # 2. Gate evaluate() at ledger_epoch=1000 and policy_epoch=2 -> ALLOW with distinct fields in signed_context
    terms, term_cid = make_terms()
    draft = make_draft(
        action_kind=ActionKind.PAY_HOLD.value,
        term_cid=term_cid,
        expires_at="1400",
    )
    watermark = PolicyWatermark(
        observed_epoch=998,
        max_status_age=5,
        checkpoint_digest=CHECKPOINT_E2,
    )
    assert watermark.observed_ledger_epoch == 998

    snap = GateSnapshot(
        account_state=keyring.account_state_e2,
        ledger_epoch=1000,
        watermark=watermark,
        mandate_chain=(mandate_e2,),
        budget_ledger=BudgetLedger.empty(),
        execution_domain_digest=EXECUTION_DOMAIN,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=1300,
                carry_amount=391_598,
                payee_account_id="acct-provider",
            )
        },
        audience="aud:market",
        node_writer_fence=WRITER_FENCE_2,
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    assert snap.ledger_epoch == 1000
    assert snap.current_epoch == 1000

    ev = evaluate(draft, snap)
    assert ev.decision is Decision.ALLOW
    assert ev.signed_context is not None
    assert ev.signed_context_bytes is not None
    assert ev.dispatch_envelope is None
    assert ev.effect_payload_bytes is not None
    assert ev.action_intent is not None
    assert ev.authorization is not None
    # policy_epoch in signed_context is the small counter "2"; validity window is ledger clock [1000, 1300)
    assert ev.signed_context["policy_epoch"] == "2"
    assert ev.signed_context["validity_and_fence"]["not_before"] == "1000"
    assert ev.signed_context["validity_and_fence"]["expires_at"] == "1300"

    # Conflicting GateSnapshot aliases raise ValueError
    with pytest.raises(ValueError, match="disagree"):
        GateSnapshot(
            account_state=keyring.account_state_e2,
            ledger_epoch=1000,
            current_epoch=2,
            watermark=watermark,
            mandate_chain=(mandate_e2,),
            budget_ledger=BudgetLedger.empty(),
            execution_domain_digest=EXECUTION_DOMAIN,
        )

    # 3. recheck_gated_send and recheck_stateless keep ledger_epoch=1000 and policy_epoch=2 separate
    assert (
        recheck_gated_send(
            signed_context=ev.signed_context_bytes,
            payload_type="terms",
            payload=ev.effect_payload_bytes,
            action_intent=ev.action_intent,
            authorization=ev.authorization,
            mandate_chain=ev.verified_mandate_chain,
            public_keys=keyring.account_state_e2.keys,
            cold_root_key_id=keyring.cold_key_id,
            signer_delegate_key_id=keyring.delegate_key_id,
            signer_policy_epoch=2,
            delegate_bindings=keyring.account_state_e2.delegate_bindings,
        )
        == []
    )
    assert ReasonCode.POLICY_EPOCH_SUPERSEDED in recheck_gated_send(
        signed_context=ev.signed_context_bytes,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e2.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=3,
        delegate_bindings=keyring.account_state_e2.delegate_bindings,
    )

    sign_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-epoch-sep-1",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": "acct-owner",
        "m": ev.signed_context,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [mandate_digest(mandate_e2.body)],
            "approval_digest": None,
            "policy_head_digest": CHECKPOINT_E2,
        },
    }
    key_info = SignerKeyRecord(
        keyring.delegate_record,
        KeyRole.DELEGATE,
        frozenset({SignerOp.SIGN_WWAP_ENVELOPE}),
    )

    # Matching ledger_epoch=1000 and policy_epoch=2 -> passes
    assert (
        recheck_stateless(
            sign_req,
            key_info,
            ledger_epoch=1000,
            policy_epoch=2,
            payload_type="terms",
            payload_body=terms,
            mandate_chain=(mandate_e2,),
            public_keys=keyring.account_state_e2.keys,
            cold_root_key_id=keyring.cold_key_id,
            amount=500_391_598,
            asset_id=FIXTURE_ASSET_ID,
        )
        == []
    )

    # Backwards-compatible current_epoch=1000 alias also passes
    assert (
        recheck_stateless(
            sign_req,
            key_info,
            current_epoch=1000,
            policy_epoch=2,
            payload_type="terms",
            payload_body=terms,
            mandate_chain=(mandate_e2,),
            public_keys=keyring.account_state_e2.keys,
            cold_root_key_id=keyring.cold_key_id,
            amount=500_391_598,
            asset_id=FIXTURE_ASSET_ID,
        )
        == []
    )

    # Bumping policy_epoch to 3 while ledger_epoch stays 1000 -> POLICY_EPOCH_SUPERSEDED (not MANDATE_EXPIRED)
    reasons_pe_old = recheck_stateless(
        sign_req,
        key_info,
        ledger_epoch=1000,
        policy_epoch=3,
        payload_type="terms",
        payload_body=terms,
        mandate_chain=(mandate_e2,),
        public_keys=keyring.account_state_e2.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_391_598,
        asset_id=FIXTURE_ASSET_ID,
    )
    assert ReasonCode.POLICY_EPOCH_SUPERSEDED in reasons_pe_old
    assert ReasonCode.MANDATE_EXPIRED not in reasons_pe_old

    # Signer policy_epoch behind request (policy_epoch=1 < 2) -> STATUS_WATERMARK_STALE (not MANDATE_EXPIRED)
    reasons_pe_ahead = recheck_stateless(
        sign_req,
        key_info,
        ledger_epoch=1000,
        policy_epoch=1,
        payload_type="terms",
        payload_body=terms,
        mandate_chain=(mandate_e2,),
        public_keys=keyring.account_state_e2.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_391_598,
        asset_id=FIXTURE_ASSET_ID,
    )
    assert ReasonCode.STATUS_WATERMARK_STALE in reasons_pe_ahead
    assert ReasonCode.MANDATE_EXPIRED not in reasons_pe_ahead

    # Advancing ledger_epoch to 1500 while policy_epoch stays 2 -> MANDATE_EXPIRED (not POLICY_EPOCH_SUPERSEDED)
    reasons_clock_exp = recheck_stateless(
        sign_req,
        key_info,
        ledger_epoch=1500,
        policy_epoch=2,
        payload_type="terms",
        payload_body=terms,
        mandate_chain=(mandate_e2,),
        public_keys=keyring.account_state_e2.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_391_598,
        asset_id=FIXTURE_ASSET_ID,
    )
    assert ReasonCode.MANDATE_EXPIRED in reasons_clock_exp
    assert ReasonCode.POLICY_EPOCH_SUPERSEDED not in reasons_clock_exp
