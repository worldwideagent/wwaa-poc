"""Regression tests for TRUST-PATH-REVIEW-1 findings 2, 9, 18, 19, 20, 21, and 30.

Every test uses real SLH-DSA-128s/128f cryptography via session fixtures
(no mocks).
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    EFFECT_SPECS,
    BudgetKey,
    BudgetLedger,
    PinnedTermsEntry,
    ProposedEffect,
    SignerKeyRecord,
    confirm,
    evaluate,
    recheck_gated_send,
    recheck_stateless,
    release,
    reserve,
)
from wwaa_core.canonical import dumps
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import (
    AccountStateSnapshot,
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
    check_attenuation,
    mandate_digest,
    verify_mandate_chain,
)
from wwaa_core.types import example_for, record_digest, validate
from wwaa_core.types.signing import KeyRole, SignerOp, SignPurpose

from tests.protocol.gate.helpers import (
    EXECUTION_DOMAIN,
    NONCE_2,
    WRITER_FENCE_1,
    GateKeyRing,
    make_draft,
    make_effect_for_draft,
    make_snapshot,
    make_terms,
    sign_context_block,
)

pytestmark = [pytest.mark.broker, pytest.mark.crypto, pytest.mark.slow]


def test_finding_02_gate_binds_outbound_record_and_emits_wwap_envelope_context(
    keyring: GateKeyRing,
) -> None:
    """Finding 2 (gate side): outbound record is required input; ALLOW returns WWAP_ENVELOPE context + bindings."""
    # Closed table covers every frozen ActionKind
    assert set(EFFECT_SPECS.keys()) == set(ActionKind)

    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap_base = make_snapshot(
        keyring,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-provider",
            )
        },
    )

    # 1. Outbound kind with no ProposedEffect MUST NOT be ALLOW.
    ev_missing = evaluate(draft, snap_base)
    assert ev_missing.decision is Decision.DENY
    assert ReasonCode.UNTYPED_PROPOSAL in ev_missing.reason_codes

    # 2. Record type disallowed for PAY_HOLD (route.interest) -> DENY GRANT_RESTRICTED.
    bad_type_eff = ProposedEffect(
        payload_type="route.interest",
        payload=example_for("route.interest"),
        audience="ledger",
    )
    ev_bad_type = evaluate(draft, snap_base, proposed_effect=bad_type_eff)
    assert ev_bad_type.decision is Decision.DENY
    assert ReasonCode.GRANT_RESTRICTED in ev_bad_type.reason_codes

    # 3. Wrong audience for PAY_HOLD (recipient instead of ledger issuer) -> DENY RECIPIENT_NOT_ALLOWED.
    bad_aud_eff = ProposedEffect(payload_type="terms", payload=terms, audience="acct-provider")
    ev_bad_aud = evaluate(draft, snap_base, proposed_effect=bad_aud_eff)
    assert ev_bad_aud.decision is Decision.DENY
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in ev_bad_aud.reason_codes

    # 4. Tampered outbound terms (different amount) -> DENY TERM_CID_MISMATCH.
    tampered_terms, _ = make_terms(price="999000000")
    ev_tampered = evaluate(
        draft,
        snap_base,
        proposed_effect=ProposedEffect(payload_type="terms", payload=tampered_terms, audience="ledger"),
    )
    assert ev_tampered.decision is Decision.DENY
    assert ReasonCode.TERM_CID_MISMATCH in ev_tampered.reason_codes

    # 5. Retired purpose DISPATCH -> DENY GRANT_RESTRICTED.
    snap_dispatch = make_snapshot(
        keyring,
        pinned_terms=dict(snap_base.pinned_terms),
        signer_purpose=SignPurpose.DISPATCH,
    )
    ev_dispatch = evaluate(
        draft,
        snap_dispatch,
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    assert ev_dispatch.decision is Decision.DENY
    assert ReasonCode.GRANT_RESTRICTED in ev_dispatch.reason_codes

    # 6. Valid ProposedEffect -> ALLOW with complete signer inputs and dispatch_envelope=None.
    ev = evaluate(
        draft,
        snap_base,
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    assert ev.decision is Decision.ALLOW
    assert ev.dispatch_envelope is None
    assert ev.signed_context is not None
    assert ev.signed_context["purpose"] == SignPurpose.WWAP_ENVELOPE.value
    assert ev.signed_context["audience"] == "ledger"
    assert ev.signed_context["payload_digest"] == term_cid
    assert ev.signed_context["mandate_digest"] == mandate_digest(keyring.root_mandate_standard.body)
    assert ev.action_intent is not None
    assert ev.action_intent["effect_payload_type"] == "terms"
    assert ev.action_intent["effect_payload_digest"] == term_cid
    assert ev.action_intent["audience"] == "ledger"
    assert ev.effect_payload_type == "terms"
    assert ev.effect_payload_bytes == dumps(terms)
    assert ev.verified_mandate_chain == (keyring.root_mandate_standard,)


def test_finding_02_recheck_gated_send_enforces_links_and_closed_table(
    keyring: GateKeyRing,
) -> None:
    """Finding 2/3/19: recheck_gated_send verifies links, chain, leaf key binding, and record value without caller-asserted amount/action/clock."""
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        keyring,
        mandate_chain=(keyring.root_mandate_hex_delegate,),
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-provider",
            )
        },
    )
    ev = evaluate(
        draft,
        snap,
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    assert ev.decision is Decision.ALLOW
    assert ev.signed_context is not None
    assert ev.signed_context_bytes is not None
    assert ev.effect_payload_bytes is not None
    assert ev.action_intent is not None
    assert ev.authorization is not None

    # 1. Valid gated send passes with ONLY the 10 committed kwargs (no delegate_bindings, no amount/action/clock).
    reasons = recheck_gated_send(
        signed_context=ev.signed_context_bytes,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
    )
    assert reasons == []

    # 2. Missing cold_root_key_id -> VERIFICATION_UNAVAILABLE
    r_no_cold = recheck_gated_send(
        signed_context=ev.signed_context_bytes,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=None,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
    )
    assert ReasonCode.VERIFICATION_UNAVAILABLE in r_no_cold

    # 3. Empty mandate_chain -> VERIFICATION_UNAVAILABLE
    r_no_chain = recheck_gated_send(
        signed_context=ev.signed_context_bytes,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=(),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
    )
    assert ReasonCode.VERIFICATION_UNAVAILABLE in r_no_chain

    # 4. Tampered payload -> PAYLOAD_DIGEST_MISMATCH
    other_terms, _ = make_terms(price="123000000")
    r_bad_payload = recheck_gated_send(
        signed_context=ev.signed_context_bytes,
        payload_type="terms",
        payload=other_terms,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
    )
    assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in r_bad_payload

    # 5. Wrong signer_delegate_key_id (leaf does not bind sub_key_id) -> KEY_NOT_IN_KEYSET
    r_wrong_del = recheck_gated_send(
        signed_context=ev.signed_context_bytes,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.sub_key_id,
        signer_policy_epoch=1,
    )
    assert ReasonCode.KEY_NOT_IN_KEYSET in r_wrong_del

    # 6. Retired DISPATCH purpose -> GRANT_RESTRICTED
    bad_ctx_purpose = copy.deepcopy(ev.signed_context)
    bad_ctx_purpose["purpose"] = SignPurpose.DISPATCH.value
    r_dispatch = recheck_gated_send(
        signed_context=bad_ctx_purpose,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
    )
    assert ReasonCode.GRANT_RESTRICTED in r_dispatch

    # 7. Signer policy_epoch advanced -> POLICY_EPOCH_SUPERSEDED; behind -> STATUS_WATERMARK_STALE
    r_pe_old = recheck_gated_send(
        signed_context=ev.signed_context_bytes,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=2,
    )
    assert ReasonCode.POLICY_EPOCH_SUPERSEDED in r_pe_old

    r_pe_ahead = recheck_gated_send(
        signed_context=ev.signed_context_bytes,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=0,
    )
    assert ReasonCode.STATUS_WATERMARK_STALE in r_pe_ahead

    # 8. Malformed validity window (not_before >= expires_at) -> UNTYPED_PROPOSAL
    bad_win_ctx = copy.deepcopy(ev.signed_context)
    bad_win_ctx["validity_and_fence"]["not_before"] = "200"
    bad_win_ctx["validity_and_fence"]["expires_at"] = "200"
    r_bad_win = recheck_gated_send(
        signed_context=bad_win_ctx,
        payload_type="terms",
        payload=ev.effect_payload_bytes,
        action_intent=ev.action_intent,
        authorization=ev.authorization,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
    )
    assert ReasonCode.UNTYPED_PROPOSAL in r_bad_win

    # 9. Value read from outbound record exceeding per-action cap (TRANSFER cap 200 KNC, payload 250 KNC)
    #    even if a rogue node re-computes all digests consistently!
    big_transfer = validate(
        "vouch.instruction",
        {
            "schema": "wwaa-poc/vouch.instruction/1",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "hold_id": "tx-big",
            "op": "HOLD_SETTLE",
            "amount": "250000000",
            "basis_digest": EXECUTION_DOMAIN,
        },
    )
    big_tx_digest = digest_text(record_digest("vouch.instruction", big_transfer))
    rogue_intent = copy.deepcopy(ev.action_intent)
    rogue_intent["action_kind"] = ActionKind.TRANSFER.value
    rogue_intent["term_cid"] = None
    rogue_intent["all_in_asset_limits"] = [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "250000000"}]
    rogue_intent["effect_payload_type"] = "vouch.instruction"
    rogue_intent["effect_payload_digest"] = big_tx_digest
    from wwaa_core.broker import action_intent_digest_with_effect

    rogue_auth = validate(
        "authorization",
        {
            "schema": "wwaa-poc/authorization/1",
            "action_intent_digest": action_intent_digest_with_effect(rogue_intent),
            "binding_kind": "MANDATE",
            "binding_digest": mandate_digest(keyring.root_mandate_hex_delegate.body),
        },
    )
    rogue_ctx = copy.deepcopy(ev.signed_context)
    rogue_ctx["payload_digest"] = big_tx_digest
    r_over_cap = recheck_gated_send(
        signed_context=rogue_ctx,
        payload_type="vouch.instruction",
        payload=big_transfer,
        action_intent=rogue_intent,
        authorization=rogue_auth,
        mandate_chain=ev.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
    )
    assert ReasonCode.BUDGET_EXCEEDED in r_over_cap

    # 10. Unbound human delegate label ("delegate-main") without delegate_bindings -> KEY_NOT_IN_KEYSET
    ev_label = evaluate(
        draft,
        make_snapshot(
            keyring,
            mandate_chain=(keyring.root_mandate_standard,),
            pinned_terms=dict(snap.pinned_terms),
        ),
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    assert ev_label.decision is Decision.ALLOW
    assert ev_label.signed_context_bytes is not None and ev_label.effect_payload_bytes is not None
    assert ev_label.action_intent is not None and ev_label.authorization is not None
    r_unbound = recheck_gated_send(
        signed_context=ev_label.signed_context_bytes,
        payload_type="terms",
        payload=ev_label.effect_payload_bytes,
        action_intent=ev_label.action_intent,
        authorization=ev_label.authorization,
        mandate_chain=ev_label.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
    )
    assert ReasonCode.KEY_NOT_IN_KEYSET in r_unbound
    # With explicit delegate_bindings it passes
    r_bound = recheck_gated_send(
        signed_context=ev_label.signed_context_bytes,
        payload_type="terms",
        payload=ev_label.effect_payload_bytes,
        action_intent=ev_label.action_intent,
        authorization=ev_label.authorization,
        mandate_chain=ev_label.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
        delegate_bindings=keyring.account_state_e1.delegate_bindings,
    )
    assert r_bound == []


def test_finding_09_payee_from_pinned_terms_checked_against_draft_and_mandate(
    keyring: GateKeyRing,
) -> None:
    """Finding 9: value-carrying kinds require attested bond payee matching draft recipient and recipient_rules; fee legs are NOT checked against recipient_rules."""
    terms, term_cid = make_terms()
    draft = make_draft(
        action_kind=ActionKind.PAY_HOLD.value,
        recipient_authority_id="acct-provider",
        term_cid=term_cid,
    )
    effect = ProposedEffect(payload_type="terms", payload=terms, audience="ledger")

    # 1. Missing payee_account_id on value-carrying PAY_HOLD -> RECIPIENT_NOT_ALLOWED
    snap_missing = make_snapshot(
        keyring,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=402_792)},
    )
    ev_missing = evaluate(draft, snap_missing, proposed_effect=effect)
    assert ev_missing.decision is Decision.DENY
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in ev_missing.reason_codes

    # 2. Bond payee differs from draft recipient and is outside recipient_rules -> RECIPIENT_NOT_ALLOWED
    snap_mismatch = make_snapshot(
        keyring,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-unlisted-bond-owner",
            )
        },
    )
    ev_mismatch = evaluate(draft, snap_mismatch, proposed_effect=effect)
    assert ev_mismatch.decision is Decision.DENY
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in ev_mismatch.reason_codes

    # 3. Ruling 14: fee leg payable to a third-party commons account NOT in recipient_rules
    #    is ALLOWED when bond payee matches draft & recipient_rules and fee fits fee_limits.
    terms_with_fee, cid_fee = make_terms(
        fees=[{"fee_id": "fee-commons", "payee_account_id": "acct-commons-treasury", "amount": "5000000"}]
    )
    draft_fee = make_draft(
        action_kind=ActionKind.PAY_HOLD.value,
        recipient_authority_id="acct-provider",
        term_cid=cid_fee,
    )
    snap_fee = make_snapshot(
        keyring,
        pinned_terms={
            cid_fee: PinnedTermsEntry(
                terms=terms_with_fee,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-provider",
            )
        },
    )
    ev_fee = evaluate(
        draft_fee,
        snap_fee,
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms_with_fee, audience="ledger"),
    )
    assert ev_fee.decision is Decision.ALLOW


def test_finding_18_mandate_body_per_action_limits_enforced_and_attenuated(
    keyring: GateKeyRing,
) -> None:
    """Finding 18: per_action_limits in the mandate body itself are enforced by evaluate() and attenuated by check_attenuation()."""
    parent_body = keyring.root_mandate_body_action_cap.body

    # 1. Attenuation check on body per_action_limits without any side map rejects widening (100 -> 600).
    child_wide = build_child_mandate(
        parent_body,
        mandate_id="child-wide-body-cap",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        per_action_limits={(ActionKind.PAY_HOLD, FIXTURE_ASSET_ID): 600_000_000},
        validate_attenuation=False,
    )
    assert ReasonCode.DELEGATION_WIDENING in check_attenuation(parent_body, child_wide)

    # 2. Narrower child body per_action_limits (100 -> 80) is accepted.
    child_narrow = build_child_mandate(
        parent_body,
        mandate_id="child-narrow-body-cap",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        per_action_limits={(ActionKind.PAY_HOLD, FIXTURE_ASSET_ID): 80_000_000},
    )
    assert check_attenuation(parent_body, child_narrow) == ()

    # 3. Gate evaluate() with NO snapshot.per_action_limits side map enforces body per_action_limits (100 < 500).
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        keyring,
        mandate_chain=(keyring.root_mandate_body_action_cap,),
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-provider",
            )
        },
    )
    ev = evaluate(
        draft,
        snap,
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    assert ev.decision is Decision.DENY
    assert ReasonCode.BUDGET_EXCEEDED in ev.reason_codes


def test_finding_19_stateless_recheck_refuses_empty_mandate_chain(
    keyring: GateKeyRing,
) -> None:
    """Finding 19: recheck_stateless refuses SIGN_DISPATCH (retired) and SIGN_WWAP_ENVELOPE with no mandate chain or no cold root."""
    terms, term_cid = make_terms()
    ctx_wwap = validate(
        "signed.context",
        {
            "schema": "wwaa-poc/signed.context/1",
            "protocol_id": "wwaa-poc",
            "profile_version": "1",
            "suite_id": SUITE_SLH_DSA_128F,
            "execution_domain_digest": EXECUTION_DOMAIN,
            "account_id": "acct-owner",
            "policy_epoch": "1",
            "authority_id": "delegate-main",
            "purpose": SignPurpose.WWAP_ENVELOPE.value,
            "audience": "ledger",
            "operation_id": "op-no-chain",
            "nonce": NONCE_2,
            "validity_and_fence": {"not_before": "0", "expires_at": "200", "writer_fence": None},
            "keyset_commitment": keyring.keyset_e1_commitment,
            "payload_digest": term_cid,
        },
    )
    req_wwap = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-no-chain",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": "acct-owner",
        "m": ctx_wwap,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
    }
    reasons_no_chain = recheck_stateless(
        req_wwap,
        SignerKeyRecord(keyring.delegate_record, KeyRole.DELEGATE),
        ledger_epoch=10,
        policy_epoch=1,
        payload_type="terms",
        payload_body=terms,
        mandate_chain=None,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
    )
    assert ReasonCode.VERIFICATION_UNAVAILABLE in reasons_no_chain

    # Missing cold_root_key_id even with a real chain -> VERIFICATION_UNAVAILABLE
    req_with_chain = copy.deepcopy(req_wwap)
    req_with_chain["evidence"]["mandate_chain"] = [mandate_digest(keyring.root_mandate_standard.body)]
    reasons_no_cold = recheck_stateless(
        req_with_chain,
        SignerKeyRecord(keyring.delegate_record, KeyRole.DELEGATE),
        ledger_epoch=10,
        policy_epoch=1,
        payload_type="terms",
        payload_body=terms,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=None,
    )
    assert ReasonCode.VERIFICATION_UNAVAILABLE in reasons_no_cold

    # Retired SIGN_DISPATCH is always refused (GRANT_RESTRICTED + VERIFICATION_UNAVAILABLE when no chain)
    dispatch = example_for("dispatch.envelope")
    dispatch_digest = digest_text(record_digest("dispatch.envelope", dispatch))
    ctx_disp = copy.deepcopy(ctx_wwap)
    ctx_disp["purpose"] = SignPurpose.DISPATCH.value
    ctx_disp["payload_digest"] = dispatch_digest
    req_disp = copy.deepcopy(req_wwap)
    req_disp["type"] = SignerOp.SIGN_DISPATCH.value
    req_disp["m"] = ctx_disp
    reasons_disp = recheck_stateless(
        req_disp,
        SignerKeyRecord(keyring.delegate_record, KeyRole.DELEGATE),
        ledger_epoch=10,
        policy_epoch=1,
        payload_type="dispatch.envelope",
        payload_body=dispatch,
        mandate_chain=None,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
    )
    assert ReasonCode.GRANT_RESTRICTED in reasons_disp
    assert ReasonCode.VERIFICATION_UNAVAILABLE in reasons_disp


def test_finding_20_unbound_delegate_label_refused_at_child_and_leaf(
    keyring: GateKeyRing,
) -> None:
    """Finding 20: an unbound delegate label is refused at the leaf and at every child link."""
    unbound_bindings = {
        k: v for k, v in keyring.account_state_e1.delegate_bindings.items() if k != "delegate-main"
    }
    unbound_snap = AccountStateSnapshot(
        policy_state=keyring.policy_state_e1,
        keyset=keyring.keyset_e1,
        keys=keyring.account_state_e1.keys,
        delegate_bindings=unbound_bindings,
        active_writer_fence=WRITER_FENCE_1,
    )

    # (a) Unbound leaf delegate label -> KEY_NOT_IN_KEYSET (or VERIFICATION_UNAVAILABLE when stale)
    res_leaf = verify_mandate_chain((keyring.root_mandate_standard,), unbound_snap, ledger_epoch=10)
    assert res_leaf.valid is False
    assert ReasonCode.KEY_NOT_IN_KEYSET in res_leaf.reason_codes

    res_leaf_stale = verify_mandate_chain(
        (keyring.root_mandate_standard,),
        unbound_snap,
        ledger_epoch=10,
        check_policy_freshness=False,
    )
    assert res_leaf_stale.valid is False
    assert ReasonCode.VERIFICATION_UNAVAILABLE in res_leaf_stale.reason_codes

    # (b) Child signed by another enrolled delegate key (sub_kp) when parent delegate_id is unbound -> KEY_NOT_IN_KEYSET
    child_body = build_child_mandate(
        keyring.root_mandate_standard.body,
        mandate_id="child-unbound-parent",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.sub_key_id,
        depth_remaining=1,
    )
    child_ctx = build_mandate_signed_context(
        child_body,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="delegate-main",
        operation_id="op-unbound-child",
        nonce=NONCE_2,
        not_before="0",
        expires_at=child_body["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    child_sig = sign_context_block(
        ctx=child_ctx,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=keyring.sub_key_id,
        secret_key=keyring.sub_kp.secret_key,
    )
    res_child = verify_mandate_chain(
        (keyring.root_mandate_standard, SignedMandate(body=child_body, signature=child_sig)),
        unbound_snap,
        ledger_epoch=10,
    )
    assert res_child.valid is False
    assert ReasonCode.KEY_NOT_IN_KEYSET in res_child.reason_codes


def test_finding_21_zero_value_kinds_charge_nothing_and_pay_hold_reserves_once(
    keyring: GateKeyRing,
) -> None:
    """Finding 21: zero-value kinds citing a term_cid check the term and charge nothing; PAY_HOLD reserves once per term_cid."""
    small_mandate = keyring.root_mandate_small_zero_val
    terms, term_cid = make_terms()  # 500 KNC holds > 150 KNC cap
    pinned_big = {
        term_cid: PinnedTermsEntry(
            terms=terms,
            expires_at=200,
            carry_amount=402_792,
            payee_account_id="acct-provider",
        )
    }

    # 1. HOLD_RELEASE, QUOTE_ACCEPT, and DISPUTE_SUBMIT cite 500 KNC terms under a 150 KNC cap -> ALLOW, reserve nothing
    for kind, extra in (
        (ActionKind.HOLD_RELEASE, {"hold_id": "hold-primary"}),
        (ActionKind.QUOTE_ACCEPT, None),
        (ActionKind.DISPUTE_SUBMIT, {"hold_id": "hold-primary"}),
    ):
        d_zv = make_draft(
            proposal_id=f"prop-zv-{kind.value.lower()}",
            action_kind=kind.value,
            term_cid=term_cid,
            extra_params=extra,
        )
        eff_zv = make_effect_for_draft(d_zv, terms=terms, carry_amount=402_792)
        snap_zv = make_snapshot(keyring, mandate_chain=(small_mandate,), pinned_terms=pinned_big)
        ev_zv = evaluate(d_zv, snap_zv, proposed_effect=eff_zv)
        assert ev_zv.decision is Decision.ALLOW, f"{kind.value} denied: {ev_zv.reason_codes}"
        assert ev_zv.budget_reservation is None

    # 2. PAY_HOLD reserves once per term_cid (refused while in-flight and after confirm; retry allowed after release)
    terms_small, cid_small = make_terms(
        price="50000000",
        holds=[
            {
                "hold_id": "hold-once",
                "amount": "50000000",
                "release_rule_digest": EXECUTION_DOMAIN,
                "max_hold_epochs": "24",
            }
        ],
    )
    pinned_small = {
        cid_small: PinnedTermsEntry(
            terms=terms_small,
            expires_at=200,
            payee_account_id="acct-provider",
        )
    }
    eff_small = ProposedEffect(payload_type="terms", payload=terms_small, audience="ledger")

    d1 = make_draft(proposal_id="prop-ph-1", action_kind=ActionKind.PAY_HOLD.value, term_cid=cid_small)
    s1 = make_snapshot(keyring, mandate_chain=(small_mandate,), pinned_terms=pinned_small)
    ev1 = evaluate(d1, s1, proposed_effect=eff_small)
    assert ev1.decision is Decision.ALLOW
    assert ev1.budget_reservation is not None
    assert ev1.budget_reservation.term_cid == cid_small

    bkey = BudgetKey("acct-owner", "budget-small-1", FIXTURE_ASSET_ID)
    ledger_inflight = reserve(BudgetLedger.empty(), ev1.budget_reservation, 150_000_000)
    assert ledger_inflight.reservations[0][1].key == bkey

    # Second PAY_HOLD while in-flight -> DENY NONCE_REPLAY
    d2 = make_draft(proposal_id="prop-ph-2", action_kind=ActionKind.PAY_HOLD.value, term_cid=cid_small)
    s2 = make_snapshot(
        keyring,
        mandate_chain=(small_mandate,),
        budget_ledger=ledger_inflight,
        pinned_terms=pinned_small,
    )
    ev2 = evaluate(d2, s2, proposed_effect=eff_small)
    assert ev2.decision is Decision.DENY
    assert ReasonCode.NONCE_REPLAY in ev2.reason_codes

    # After confirm() -> still DENY NONCE_REPLAY
    ledger_confirmed = confirm(ledger_inflight, ev1.budget_reservation.reservation_id)
    s3 = make_snapshot(
        keyring,
        mandate_chain=(small_mandate,),
        budget_ledger=ledger_confirmed,
        pinned_terms=pinned_small,
    )
    ev3 = evaluate(d2, s3, proposed_effect=eff_small)
    assert ev3.decision is Decision.DENY
    assert ReasonCode.NONCE_REPLAY in ev3.reason_codes

    # After release() of unconfirmed reservation -> retry is ALLOWed
    ledger_released = release(ledger_inflight, ev1.budget_reservation.reservation_id)
    s4 = make_snapshot(
        keyring,
        mandate_chain=(small_mandate,),
        budget_ledger=ledger_released,
        pinned_terms=pinned_small,
    )
    ev4 = evaluate(d2, s4, proposed_effect=eff_small)
    assert ev4.decision is Decision.ALLOW


def test_finding_30_unchecked_proposed_params_keys_refused(
    keyring: GateKeyRing,
) -> None:
    """Finding 30: proposed_params keys the gate does not check for an action kind are refused."""
    terms, term_cid = make_terms()
    pinned = {
        term_cid: PinnedTermsEntry(
            terms=terms,
            expires_at=200,
            carry_amount=402_792,
            payee_account_id="acct-provider",
        )
    }
    eff_terms = ProposedEffect(payload_type="terms", payload=terms, audience="ledger")

    for bad_key, bad_val in (
        ("amount", "999000000000"),
        ("hold_id", "hold-not-in-terms"),
        ("evidence_digest", EXECUTION_DOMAIN),
        ("disposition_digest", EXECUTION_DOMAIN),
        ("fault_authority_id", "acct-provider"),
    ):
        draft = make_draft(
            action_kind=ActionKind.PAY_HOLD.value,
            term_cid=term_cid,
            extra_params={bad_key: bad_val},
        )
        snap = make_snapshot(keyring, pinned_terms=pinned)
        ev = evaluate(draft, snap, proposed_effect=eff_terms)
        assert ev.decision is Decision.DENY, f"unchecked key {bad_key} was not denied"
        assert ReasonCode.UNTYPED_PROPOSAL in ev.reason_codes


def test_a_named_fault_is_signed_only_as_the_draft_says(keyring: GateKeyRing) -> None:
    """Ruling 20: the gate refuses a fault that the draft does not name, a dropped one, one of the
    payer, and one in a claim or in evidence."""
    terms, term_cid = make_terms()
    pinned = {
        term_cid: PinnedTermsEntry(
            terms=terms, expires_at=200, carry_amount=402_792, payee_account_id="acct-provider"
        )
    }

    def decide(drafted: str | None, signed: str | None, *, claim: bool = False) -> Any:
        fault = {} if drafted is None else {"fault_authority_id": drafted}
        draft = make_draft(
            action_kind=ActionKind.DISPUTE_SUBMIT.value,
            term_cid=term_cid,
            in_reply_to=None if claim else term_cid,
            extra_params={"hold_id": "hold-primary", **fault},
        )
        effect = make_effect_for_draft(draft, terms=terms)
        assert effect is not None
        if not claim:
            shared = ("case_id", "term_cid", "hold_id", "held_amount", "asset_id", "exponent")
            body = {
                "schema": "wwaa-poc/dispute.disposition/1",
                **{key: effect.payload[key] for key in shared},
                "claimant_authority_id": "acct-owner",
                "respondent_authority_id": "acct-provider",
                "awards": [],
                "case_cost": "0",
                "release_amount": effect.payload["held_amount"],
                "basis_digest": terms["dispute_policy_digest"],
                **({} if signed is None else {"fault_authority_id": signed, "max_fault_cost": "7"}),
            }
            effect = ProposedEffect("dispute.disposition", validate("dispute.disposition", body), effect.audience)
        snapshot = make_snapshot(
            keyring, mandate_chain=(keyring.root_mandate_small_zero_val,), pinned_terms=pinned
        )
        return evaluate(draft, snapshot, proposed_effect=effect)

    for same in (None, "acct-provider"):
        assert decide(same, same).decision is Decision.ALLOW
    for drafted, signed in (
        (None, "acct-provider"),
        ("acct-provider", None),
        ("acct-owner", "acct-provider"),
        # Draft and record agree, but only the payee of the pinned terms can be at fault.
        ("acct-owner", "acct-owner"),
    ):
        denied = decide(drafted, signed)
        assert denied.decision is Decision.DENY
        assert denied.reason_codes == (ReasonCode.PRINCIPAL_MISMATCH,)
    assert decide(None, None, claim=True).decision is Decision.ALLOW
    claimed = decide("acct-provider", None, claim=True)
    assert claimed.decision is Decision.DENY
    assert claimed.reason_codes == (ReasonCode.UNTYPED_PROPOSAL,)

    evidence = validate(
        "dispute.evidence",
        {
            "schema": "wwaa-poc/dispute.evidence/1",
            "evidence_id": "evidence-fault",
            "case_id": "case-fault",
            "term_cid": term_cid,
            "hold_id": "hold-primary",
            "submitter_authority_id": "acct-owner",
            "exhibit_digest": terms["dispute_policy_digest"],
            "body": {"note": "fault"},
        },
    )
    for fault, expected in (({}, ()), ({"fault_authority_id": "acct-provider"}, (ReasonCode.UNTYPED_PROPOSAL,))):
        draft = make_draft(
            action_kind=ActionKind.DISPUTE_SUBMIT.value,
            term_cid=term_cid,
            extra_params={"hold_id": "hold-primary", **fault},
        )
        snapshot = make_snapshot(
            keyring, mandate_chain=(keyring.root_mandate_small_zero_val,), pinned_terms=pinned
        )
        sent = evaluate(
            draft,
            snapshot,
            proposed_effect=ProposedEffect("dispute.evidence", evidence, draft["recipient_authority_id"]),
        )
        assert sent.reason_codes == expected
