"""Reproduction tests for TRUST-PATH-REVIEW-1 findings 2, 9, 18, 19, 20, 21, and 30.

Every test uses real SLH-DSA-128s/128f cryptography via session fixtures
(no mocks).
"""

from __future__ import annotations

import copy

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    BudgetKey,
    BudgetLedger,
    PinnedTermsEntry,
    SignerKeyRecord,
    evaluate,
    recheck_stateless,
    reserve,
)
from wwaa_core.canonical import dumps
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import (
    AccountStateSnapshot,
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
    build_root_mandate,
    check_attenuation,
    mandate_digest,
    verify_mandate_chain,
)
from wwaa_core.types import example_for, record_digest, validate
from wwaa_core.types.signing import KeyRole, SignerOp, SignPurpose

from tests.protocol.gate.helpers import (
    EXECUTION_DOMAIN,
    NONCE_1,
    NONCE_2,
    POLICY_ROOT_E1,
    REFUND_RULE,
    WRITER_FENCE_1,
    GateKeyRing,
    make_draft,
    make_snapshot,
    make_terms,
    sign_context_block,
)

pytestmark = [pytest.mark.broker, pytest.mark.crypto, pytest.mark.slow]


@pytest.mark.xfail(
    strict=True,
    reason="Finding 2: evaluate() allows outbound kinds without a proposed record and emits DISPATCH instead of WWAP_ENVELOPE binding the outbound record",
)
def test_finding_02_gate_binds_outbound_record_and_emits_wwap_envelope_context(
    keyring: GateKeyRing,
) -> None:
    """Finding 2 (gate side): outbound record is required input; ALLOW returns WWAP_ENVELOPE context + bindings."""
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap_no_effect = make_snapshot(
        keyring,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=391_598)},
    )
    # A kind that sends an outbound record without a proposed record MUST NOT be ALLOW.
    ev_missing = evaluate(draft, snap_no_effect)
    assert ev_missing.decision is Decision.DENY

    # With ProposedEffect, ALLOW must bind the exact outbound record under WWAP_ENVELOPE + mandate_digest.
    from wwaa_core.broker import ProposedEffect  # type: ignore[attr-defined]

    ev = evaluate(
        draft,
        snap_no_effect,
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    assert ev.decision is Decision.ALLOW
    assert ev.signed_context is not None
    assert ev.signed_context["purpose"] == SignPurpose.WWAP_ENVELOPE.value
    assert ev.signed_context["payload_digest"] == term_cid
    assert ev.signed_context["mandate_digest"] == mandate_digest(keyring.root_mandate_standard.body)
    assert ev.action_intent is not None
    assert ev.action_intent["effect_payload_type"] == "terms"
    assert ev.action_intent["effect_payload_digest"] == term_cid
    assert ev.effect_payload_bytes == dumps(terms)
    assert ev.verified_mandate_chain == (keyring.root_mandate_standard,)


@pytest.mark.xfail(
    strict=True,
    reason="Finding 2/3/19: recheck_gated_send does not exist yet",
)
def test_finding_02_recheck_gated_send_enforces_links_and_closed_table(
    keyring: GateKeyRing,
) -> None:
    """Finding 2/3/19: recheck_gated_send verifies links, chain, leaf key binding, and record value without caller-asserted amount/action/clock."""
    from wwaa_core.broker import ProposedEffect, recheck_gated_send  # type: ignore[attr-defined]

    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        keyring,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=391_598,
                payee_account_id="acct-provider",  # type: ignore[call-arg]
            )
        },
    )
    ev = evaluate(
        draft,
        snap,
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    assert ev.decision is Decision.ALLOW
    assert ev.signed_context_bytes is not None
    assert ev.effect_payload_bytes is not None
    assert ev.action_intent is not None
    assert ev.authorization is not None
    assert ev.verified_mandate_chain is not None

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


@pytest.mark.xfail(
    strict=True,
    reason="Finding 9: PinnedTermsEntry has no payee_account_id and gate never checks pinned terms payee against draft or recipient_rules",
)
def test_finding_09_payee_from_pinned_terms_checked_against_draft_and_mandate(
    keyring: GateKeyRing,
) -> None:
    """Finding 9: value-carrying kinds require attested bond payee matching draft recipient and recipient_rules."""
    terms, term_cid = make_terms()
    draft = make_draft(
        action_kind=ActionKind.PAY_HOLD.value,
        recipient_authority_id="acct-provider",
        term_cid=term_cid,
    )
    # 1. Missing payee_account_id on value-carrying PAY_HOLD -> RECIPIENT_NOT_ALLOWED
    snap_missing = make_snapshot(
        keyring,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=391_598)},
    )
    ev_missing = evaluate(draft, snap_missing)
    assert ev_missing.decision is Decision.DENY
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in ev_missing.reason_codes

    # 2. Bond payee differs from draft recipient and is outside recipient_rules -> RECIPIENT_NOT_ALLOWED
    snap_mismatch = make_snapshot(
        keyring,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=391_598,
                payee_account_id="acct-unlisted-bond-owner",  # type: ignore[call-arg]
            )
        },
    )
    ev_mismatch = evaluate(draft, snap_mismatch)
    assert ev_mismatch.decision is Decision.DENY
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in ev_mismatch.reason_codes


@pytest.mark.xfail(
    strict=True,
    reason="Finding 18: per_action_limits signed inside auth.mandate body are ignored by gate and check_attenuation",
)
def test_finding_18_mandate_body_per_action_limits_enforced_and_attenuated(
    keyring: GateKeyRing,
) -> None:
    """Finding 18: per_action_limits in the mandate body itself are enforced by evaluate() and attenuated by check_attenuation()."""
    parent_body = copy.deepcopy(dict(keyring.root_mandate_standard.body))
    parent_body["mandate_id"] = "mandate-body-action-cap"
    parent_body["per_action_limits"] = [
        {
            "action_kind": ActionKind.PAY_HOLD.value,
            "asset_id": FIXTURE_ASSET_ID,
            "max_amount": "100000000",
        }
    ]
    parent_body = validate("auth.mandate", parent_body)

    # Attenuation check on body per_action_limits without any side map must reject widening (100 -> 600).
    child_wide = build_child_mandate(
        parent_body,
        mandate_id="child-wide-body-cap",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        validate_attenuation=False,
    )
    child_wide["per_action_limits"] = [
        {
            "action_kind": ActionKind.PAY_HOLD.value,
            "asset_id": FIXTURE_ASSET_ID,
            "max_amount": "600000000",
        }
    ]
    child_wide = validate("auth.child_mandate", child_wide)
    assert ReasonCode.DELEGATION_WIDENING in check_attenuation(parent_body, child_wide)

    # Gate evaluate() with NO snapshot.per_action_limits side map must enforce body per_action_limits (100 < 500).
    ctx = build_mandate_signed_context(
        parent_body,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="acct-owner",
        operation_id="op-body-cap",
        nonce=NONCE_1,
        not_before="0",
        expires_at=parent_body["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    sig = sign_context_block(
        ctx=ctx,
        suite_id=SUITE_SLH_DSA_128S,
        key_id=keyring.cold_key_id,
        secret_key=keyring.cold_kp.secret_key,
    )
    signed_parent = SignedMandate(body=parent_body, signature=sig)

    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        keyring,
        mandate_chain=(signed_parent,),
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=391_598)},
    )
    ev = evaluate(draft, snap)
    assert ev.decision is Decision.DENY
    assert ReasonCode.BUDGET_EXCEEDED in ev.reason_codes


@pytest.mark.xfail(
    strict=True,
    reason="Finding 19: recheck_stateless returns [] when SIGN_DISPATCH or SIGN_WWAP_ENVELOPE carries no mandate_chain",
)
def test_finding_19_stateless_recheck_refuses_empty_mandate_chain(
    keyring: GateKeyRing,
) -> None:
    """Finding 19: recheck_stateless refuses SIGN_DISPATCH and SIGN_WWAP_ENVELOPE with no mandate chain."""
    dispatch = example_for("dispatch.envelope")
    dispatch_digest = digest_text(record_digest("dispatch.envelope", dispatch))
    ctx = validate(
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
            "purpose": SignPurpose.DISPATCH.value,
            "audience": "acct-provider",
            "operation_id": "op-no-chain",
            "nonce": NONCE_2,
            "validity_and_fence": {"not_before": "0", "expires_at": "200", "writer_fence": None},
            "keyset_commitment": keyring.keyset_e1_commitment,
            "payload_digest": dispatch_digest,
        },
    )
    req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-no-chain",
        "type": SignerOp.SIGN_DISPATCH.value,
        "account_id": "acct-owner",
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
    }
    reasons = recheck_stateless(
        req,
        SignerKeyRecord(keyring.delegate_record, KeyRole.DELEGATE),
        ledger_epoch=10,
        policy_epoch=1,
        payload_type="dispatch.envelope",
        payload_body=dispatch,
        mandate_chain=None,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
    )
    assert ReasonCode.VERIFICATION_UNAVAILABLE in reasons


@pytest.mark.xfail(
    strict=True,
    reason="Finding 20: verify_mandate_chain skips delegate key binding when delegate_id has no entry in delegate_bindings",
)
def test_finding_20_unbound_delegate_label_refused_at_child_and_leaf(
    keyring: GateKeyRing,
) -> None:
    """Finding 20: an unbound delegate label is refused at the leaf and at every child link."""
    # Remove "delegate-main" from delegate_bindings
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

    # (a) Unbound leaf delegate label -> KEY_NOT_IN_KEYSET
    res_leaf = verify_mandate_chain((keyring.root_mandate_standard,), unbound_snap, ledger_epoch=10)
    assert res_leaf.valid is False
    assert ReasonCode.KEY_NOT_IN_KEYSET in res_leaf.reason_codes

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


@pytest.mark.xfail(
    strict=True,
    reason="Finding 21: zero-value kinds (HOLD_RELEASE, DISPUTE_SUBMIT, QUOTE_ACCEPT) are charged the full pinned terms amount and second PAY_HOLD on same term_cid is allowed",
)
def test_finding_21_zero_value_kinds_charge_nothing_and_pay_hold_reserves_once(
    keyring: GateKeyRing,
) -> None:
    """Finding 21: zero-value kinds citing a term_cid check the term and charge nothing; PAY_HOLD reserves once per term_cid."""
    # Provider mandate with 150 KNC cap, allows HOLD_RELEASE / QUOTE_ACCEPT / DISPUTE_SUBMIT
    small_body = build_root_mandate(
        mandate_id="mandate-small-zero-val",
        principal_id="acct-owner",
        delegate_id="delegate-main",
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[
            ActionKind.QUOTE_ACCEPT,
            ActionKind.HOLD_RELEASE,
            ActionKind.DISPUTE_SUBMIT,
            ActionKind.PAY_HOLD,
        ],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:commerce"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 150_000_000},
        fee_limits={FIXTURE_ASSET_ID: 0},
        budget_authority_id="budget-small-1",
        expires_at=500,
        issuer_key_id=keyring.cold_key_id,
        refund_rule_digest=REFUND_RULE,
    )
    ctx = build_mandate_signed_context(
        small_body,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="acct-owner",
        operation_id="op-small-root",
        nonce=NONCE_1,
        not_before="0",
        expires_at="500",
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    sig = sign_context_block(
        ctx=ctx,
        suite_id=SUITE_SLH_DSA_128S,
        key_id=keyring.cold_key_id,
        secret_key=keyring.cold_kp.secret_key,
    )
    small_mandate = SignedMandate(body=small_body, signature=sig)

    terms, term_cid = make_terms()  # 500 KNC holds > 150 KNC cap
    draft_rel = make_draft(action_kind=ActionKind.HOLD_RELEASE.value, term_cid=term_cid)
    snap_rel = make_snapshot(
        keyring,
        mandate_chain=(small_mandate,),
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=391_598)},
    )
    ev_rel = evaluate(draft_rel, snap_rel)
    assert ev_rel.decision is Decision.ALLOW
    assert ev_rel.budget_reservation is None

    # Second PAY_HOLD for same term_cid after first reserved it must be refused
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
    d1 = make_draft(proposal_id="prop-ph-1", action_kind=ActionKind.PAY_HOLD.value, term_cid=cid_small)
    s1 = make_snapshot(
        keyring,
        mandate_chain=(small_mandate,),
        pinned_terms={cid_small: PinnedTermsEntry(terms=terms_small, expires_at=200)},
    )
    ev1 = evaluate(d1, s1)
    assert ev1.decision is Decision.ALLOW
    assert ev1.budget_reservation is not None
    bkey = BudgetKey("acct-owner", "budget-small-1", FIXTURE_ASSET_ID)
    ledger_after = reserve(BudgetLedger.empty(), ev1.budget_reservation, 150_000_000)
    assert ledger_after.reservations[0][1].key == bkey

    d2 = make_draft(proposal_id="prop-ph-2", action_kind=ActionKind.PAY_HOLD.value, term_cid=cid_small)
    s2 = make_snapshot(
        keyring,
        mandate_chain=(small_mandate,),
        budget_ledger=ledger_after,
        pinned_terms={cid_small: PinnedTermsEntry(terms=terms_small, expires_at=200)},
    )
    ev2 = evaluate(d2, s2)
    assert ev2.decision is Decision.DENY


@pytest.mark.xfail(
    strict=True,
    reason="Finding 30: unchecked proposed_params keys (hold_id, amount, evidence_digest, disposition_digest) pass without check",
)
def test_finding_30_unchecked_proposed_params_keys_refused(
    keyring: GateKeyRing,
) -> None:
    """Finding 30: proposed_params keys the gate does not check for an action kind are refused."""
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    draft["proposed_params"]["amount"] = "999000000000"
    draft["proposed_params"]["hold_id"] = "hold-not-in-terms"
    draft = validate("draft_intent", draft)

    snap = make_snapshot(
        keyring,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=391_598)},
    )
    ev = evaluate(draft, snap)
    assert ev.decision is Decision.DENY
    assert ReasonCode.UNTYPED_PROPOSAL in ev.reason_codes
