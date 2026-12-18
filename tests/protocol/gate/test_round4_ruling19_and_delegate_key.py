"""Regression tests for Round 4: Ruling 19 (OBSERVE ledger audience), stateless ledger_issuer hardening, and CR-MANDATES-01 / Ruling 16 (delegate_key_id).

Every cryptographic test uses real SLH-DSA-128s/128f keys and signatures (no mocks).
"""

from __future__ import annotations

import copy

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    EFFECT_SPECS,
    AudienceRule,
    PinnedTermsEntry,
    ProposedEffect,
    evaluate,
    expected_audience_rule,
    recheck_gated_send,
)
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import (
    AccountStateSnapshot,
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
    build_root_mandate,
    check_attenuation,
    keyset_commitment,
    verify_mandate_chain,
)
from wwaa_core.types import SchemaError, validate

from tests.protocol.gate.helpers import (
    COMPLETION_PRED,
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


def _obs_statement_payload(term_cid: str | None = None) -> dict[str, object]:
    return validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": term_cid or EXECUTION_DOMAIN,
            "role": "poc:observe",
            "kind": "poc:slot-1",
            "observed_at": "10",
            "measurements_digest": COMPLETION_PRED,
            "previous_digest": None,
            "observation_slot": "poc:slot-1",
        },
    )


@pytest.mark.unit
@pytest.mark.broker
def test_ruling_19_observe_effect_table_audience_is_ledger() -> None:
    """Ruling 19: OBSERVE maps both obs.statement and obs.cosigned to AudienceRule.LEDGER with no override."""
    spec = EFFECT_SPECS[ActionKind.OBSERVE]
    assert spec.audience_rule is AudienceRule.LEDGER
    assert spec.payload_audience_overrides == {}
    assert expected_audience_rule(ActionKind.OBSERVE, "obs.statement") is AudienceRule.LEDGER
    assert expected_audience_rule(ActionKind.OBSERVE, "obs.cosigned") is AudienceRule.LEDGER


@pytest.mark.broker
@pytest.mark.crypto
@pytest.mark.slow
def test_ruling_19_observe_obs_statement_audience_enforcement_in_gate(
    keyring: GateKeyRing,
) -> None:
    """Ruling 19: OBSERVE obs.statement must be addressed to the genesis ledger issuer, never the counterparty or another id."""
    terms, term_cid = make_terms()
    pinned = {
        term_cid: PinnedTermsEntry(
            terms=terms,
            expires_at=200,
            payee_account_id="acct-provider",
        )
    }
    draft = make_draft(
        action_kind=ActionKind.OBSERVE.value,
        purpose="poc:observe",
        recipient_authority_id="acct-provider",
        term_cid=term_cid,
    )
    stmt = _obs_statement_payload(term_cid)

    # 1. Counterparty as audience -> DENY RECIPIENT_NOT_ALLOWED
    snap_default = make_snapshot(keyring, pinned_terms=pinned, ledger_issuer="ledger-genesis-1")
    ev_counterparty = evaluate(
        draft,
        snap_default,
        proposed_effect=ProposedEffect(
            payload_type="obs.statement",
            payload=stmt,
            audience="acct-provider",
        ),
    )
    assert ev_counterparty.decision is Decision.DENY
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in ev_counterparty.reason_codes

    # 2. Any id other than the genesis ledger issuer (including generic "ledger") -> DENY RECIPIENT_NOT_ALLOWED
    for bad_audience in ("ledger", "ledger-other", "acct-attacker"):
        ev_wrong = evaluate(
            draft,
            snap_default,
            proposed_effect=ProposedEffect(
                payload_type="obs.statement",
                payload=stmt,
                audience=bad_audience,
            ),
        )
        assert ev_wrong.decision is Decision.DENY, f"expected DENY for audience {bad_audience!r}"
        assert ReasonCode.RECIPIENT_NOT_ALLOWED in ev_wrong.reason_codes

    # 3. Exact genesis ledger issuer -> ALLOW with signed_context and action_intent addressed to ledger_issuer
    ev_ok = evaluate(
        draft,
        snap_default,
        proposed_effect=ProposedEffect(
            payload_type="obs.statement",
            payload=stmt,
            audience="ledger-genesis-1",
        ),
    )
    assert ev_ok.decision is Decision.ALLOW
    assert ev_ok.signed_context is not None
    assert ev_ok.signed_context["audience"] == "ledger-genesis-1"
    assert ev_ok.action_intent is not None
    assert ev_ok.action_intent["audience"] == "ledger-genesis-1"
    assert ev_ok.budget_reservation is None


@pytest.mark.broker
@pytest.mark.crypto
@pytest.mark.slow
def test_ruling_19_recheck_gated_send_compares_ledger_rule_audience_to_ledger_issuer(
    keyring: GateKeyRing,
) -> None:
    """Stateless hardening: recheck_gated_send compares LEDGER-rule audience against supplied ledger_issuer."""
    terms, term_cid = make_terms()
    pinned = {
        term_cid: PinnedTermsEntry(
            terms=terms,
            expires_at=200,
            carry_amount=391_598,
            payee_account_id="acct-provider",
        )
    }

    # Check both OBSERVE (obs.statement) and PAY_HOLD (terms)
    draft_obs = make_draft(
        action_kind=ActionKind.OBSERVE.value,
        purpose="poc:observe",
        recipient_authority_id="acct-provider",
        term_cid=term_cid,
    )
    stmt = _obs_statement_payload(term_cid)
    snap_obs = make_snapshot(
        keyring,
        mandate_chain=(keyring.root_mandate_hex_delegate,),
        pinned_terms=pinned,
        ledger_issuer="ledger-genesis-1",
    )
    ev_obs = evaluate(
        draft_obs,
        snap_obs,
        proposed_effect=ProposedEffect(
            payload_type="obs.statement",
            payload=stmt,
            audience="ledger-genesis-1",
        ),
    )
    assert ev_obs.decision is Decision.ALLOW
    assert ev_obs.signed_context_bytes is not None
    assert ev_obs.effect_payload_bytes is not None
    assert ev_obs.action_intent is not None
    assert ev_obs.authorization is not None

    # Exact genesis ledger_issuer passes
    assert (
        recheck_gated_send(
            signed_context=ev_obs.signed_context_bytes,
            payload_type="obs.statement",
            payload=ev_obs.effect_payload_bytes,
            action_intent=ev_obs.action_intent,
            authorization=ev_obs.authorization,
            mandate_chain=ev_obs.verified_mandate_chain,
            public_keys=keyring.account_state_e1.keys,
            cold_root_key_id=keyring.cold_key_id,
            signer_delegate_key_id=keyring.delegate_key_id,
            signer_policy_epoch=1,
            ledger_issuer="ledger-genesis-1",
        )
        == []
    )

    # Different ledger_issuer -> RECIPIENT_NOT_ALLOWED
    r_mismatch = recheck_gated_send(
        signed_context=ev_obs.signed_context_bytes,
        payload_type="obs.statement",
        payload=ev_obs.effect_payload_bytes,
        action_intent=ev_obs.action_intent,
        authorization=ev_obs.authorization,
        mandate_chain=ev_obs.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
        ledger_issuer="ledger-other",
    )
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in r_mismatch

    # Empty ledger_issuer -> VERIFICATION_UNAVAILABLE
    r_empty = recheck_gated_send(
        signed_context=ev_obs.signed_context_bytes,
        payload_type="obs.statement",
        payload=ev_obs.effect_payload_bytes,
        action_intent=ev_obs.action_intent,
        authorization=ev_obs.authorization,
        mandate_chain=ev_obs.verified_mandate_chain,
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        signer_delegate_key_id=keyring.delegate_key_id,
        signer_policy_epoch=1,
        ledger_issuer="",
    )
    assert ReasonCode.VERIFICATION_UNAVAILABLE in r_empty


@pytest.mark.broker
@pytest.mark.crypto
@pytest.mark.slow
def test_cr_mandates_01_root_and_child_mandate_delegate_key_id(
    keyring: GateKeyRing,
) -> None:
    """CR-MANDATES-01 / Ruling 16: root/child builders accept delegate_key_id; verification binds by it and refuses unbound absence."""
    # 1. Invalid non-digest delegate_key_id rejected by frozen auth.mandate validator
    with pytest.raises(SchemaError):
        build_root_mandate(
            mandate_id="mandate-bad-dkid",
            principal_id="acct-owner",
            delegate_id="delegate-custom",
            delegate_key_id="not-a-digest",
            audience="aud:market",
            policy_digest=POLICY_ROOT_E1,
            allowed_actions=[ActionKind.OBSERVE],
            recipient_rules=["acct-provider"],
            purpose_rules=["poc:observe"],
            data_scope=["poc:summary"],
            per_asset_limits={FIXTURE_ASSET_ID: 100_000_000},
            fee_limits={FIXTURE_ASSET_ID: 0},
            budget_authority_id="budget-dkid",
            expires_at=500,
            issuer_key_id=keyring.cold_key_id,
            depth_remaining=2,
            refund_rule_digest=REFUND_RULE,
        )

    # 2. Presence on root mandate: binds directly via delegate_key_id even when delegate_bindings is empty
    root_body = build_root_mandate(
        mandate_id="mandate-dkid-1",
        principal_id="acct-owner",
        delegate_id="delegate-custom-label",
        delegate_key_id=keyring.delegate_key_id,
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[ActionKind.OBSERVE, ActionKind.DISCOVER],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:observe"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 100_000_000},
        fee_limits={FIXTURE_ASSET_ID: 0},
        budget_authority_id="budget-dkid",
        expires_at=500,
        issuer_key_id=keyring.cold_key_id,
        depth_remaining=2,
        refund_rule_digest=REFUND_RULE,
    )
    assert root_body["delegate_key_id"] == keyring.delegate_key_id

    root_ctx = build_mandate_signed_context(
        root_body,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="acct-owner",
        operation_id="op-root-dkid",
        nonce=NONCE_1,
        not_before="0",
        expires_at=root_body["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    root_sig = sign_context_block(
        ctx=root_ctx,
        suite_id=SUITE_SLH_DSA_128S,
        key_id=keyring.cold_key_id,
        secret_key=keyring.cold_kp.secret_key,
    )
    signed_root = SignedMandate(body=root_body, signature=root_sig)

    no_bindings_acct = AccountStateSnapshot(
        policy_state=keyring.policy_state_e1,
        keyset=keyring.keyset_e1,
        keys=keyring.account_state_e1.keys,
        delegate_bindings={},
        active_writer_fence=WRITER_FENCE_1,
    )
    res_root = verify_mandate_chain((signed_root,), no_bindings_acct, ledger_epoch=10)
    assert res_root.valid is True
    assert res_root.leaf_delegate_key_id == keyring.delegate_key_id

    # 3. After a rebind removes delegate_key_id from keyset.delegate_key_ids, mandate is dead (KEY_NOT_IN_KEYSET)
    #    even if delegate_bindings still maps the label to a new key.
    rebound_ks = copy.deepcopy(keyring.keyset_e1)
    rebound_ks["delegate_key_ids"] = [keyring.sub_key_id]
    rebound_ps = copy.deepcopy(keyring.policy_state_e1)
    rebound_ps["keyset_commitment"] = keyset_commitment(rebound_ks)
    rebound_acct = AccountStateSnapshot(
        policy_state=rebound_ps,
        keyset=rebound_ks,
        keys=keyring.account_state_e1.keys,
        delegate_bindings={"delegate-custom-label": keyring.sub_key_id},
        active_writer_fence=WRITER_FENCE_1,
    )
    res_rebound = verify_mandate_chain((signed_root,), rebound_acct, ledger_epoch=10)
    assert res_rebound.valid is False
    assert ReasonCode.KEY_NOT_IN_KEYSET in res_rebound.reason_codes

    # 4. Absence of delegate_key_id on an unbound label is refused (Ruling 16 / Finding 20)
    unbound_root_body = build_root_mandate(
        mandate_id="mandate-no-dkid",
        principal_id="acct-owner",
        delegate_id="delegate-no-key",
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[ActionKind.OBSERVE],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:observe"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 100_000_000},
        fee_limits={FIXTURE_ASSET_ID: 0},
        budget_authority_id="budget-dkid",
        expires_at=500,
        issuer_key_id=keyring.cold_key_id,
        depth_remaining=1,
        refund_rule_digest=REFUND_RULE,
    )
    assert "delegate_key_id" not in unbound_root_body
    res_unbound = verify_mandate_chain((keyring.root_mandate_standard,), no_bindings_acct, ledger_epoch=10)
    assert res_unbound.valid is False
    assert ReasonCode.KEY_NOT_IN_KEYSET in res_unbound.reason_codes

    # 5. Child mandate: same delegate_id inherits parent's delegate_key_id automatically
    child_same = build_child_mandate(
        root_body,
        mandate_id="child-inherit-dkid",
        delegate_id="delegate-custom-label",
        issuer_key_id=keyring.delegate_key_id,
        allowed_actions=[ActionKind.OBSERVE],
        depth_remaining=1,
    )
    assert child_same["delegate_key_id"] == keyring.delegate_key_id
    assert check_attenuation(root_body, child_same) == ()

    # 6. Child mandate: different delegate_id with explicit delegate_key_id narrows to sub-delegate key
    child_sub = build_child_mandate(
        root_body,
        mandate_id="child-sub-dkid",
        delegate_id="delegate-sub-custom",
        delegate_key_id=keyring.sub_key_id,
        issuer_key_id=keyring.delegate_key_id,
        allowed_actions=[ActionKind.OBSERVE],
        depth_remaining=1,
    )
    assert child_sub["delegate_key_id"] == keyring.sub_key_id
    assert check_attenuation(root_body, child_sub) == ()

    child_ctx = build_mandate_signed_context(
        child_sub,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="delegate-custom-label",
        operation_id="op-child-dkid",
        nonce=NONCE_2,
        not_before="0",
        expires_at=child_sub["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    child_sig = sign_context_block(
        ctx=child_ctx,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=keyring.delegate_key_id,
        secret_key=keyring.delegate_kp.secret_key,
    )
    res_chain = verify_mandate_chain(
        (signed_root, SignedMandate(body=child_sub, signature=child_sig)),
        no_bindings_acct,
        ledger_epoch=10,
    )
    assert res_chain.valid is True
    assert res_chain.leaf_delegate_key_id == keyring.sub_key_id

    # Child signed by a different enrolled key (sub_kp != parent.delegate_key_id) -> KEY_NOT_IN_KEYSET
    child_wrong_signer = build_child_mandate(
        root_body,
        mandate_id="child-wrong-parent-key",
        delegate_id="delegate-sub-custom",
        delegate_key_id=keyring.sub_key_id,
        issuer_key_id=keyring.sub_key_id,
        allowed_actions=[ActionKind.OBSERVE],
        depth_remaining=1,
    )
    wrong_ctx = build_mandate_signed_context(
        child_wrong_signer,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="delegate-custom-label",
        operation_id="op-child-wrong-key",
        nonce=NONCE_2,
        not_before="0",
        expires_at=child_wrong_signer["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    wrong_sig = sign_context_block(
        ctx=wrong_ctx,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=keyring.sub_key_id,
        secret_key=keyring.sub_kp.secret_key,
    )
    res_wrong_parent = verify_mandate_chain(
        (signed_root, SignedMandate(body=child_wrong_signer, signature=wrong_sig)),
        no_bindings_acct,
        ledger_epoch=10,
    )
    assert res_wrong_parent.valid is False
    assert ReasonCode.KEY_NOT_IN_KEYSET in res_wrong_parent.reason_codes

    # 7. Child mandate for different delegate_id with omitted delegate_key_id does NOT copy parent's key
    child_diff_omitted = build_child_mandate(
        root_body,
        mandate_id="child-diff-no-dkid",
        delegate_id="delegate-other-unbound",
        issuer_key_id=keyring.delegate_key_id,
        allowed_actions=[ActionKind.OBSERVE],
        depth_remaining=1,
    )
    assert "delegate_key_id" not in child_diff_omitted
    child_diff_ctx = build_mandate_signed_context(
        child_diff_omitted,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="delegate-custom-label",
        operation_id="op-child-diff-no-dkid",
        nonce=NONCE_2,
        not_before="0",
        expires_at=child_diff_omitted["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    child_diff_sig = sign_context_block(
        ctx=child_diff_ctx,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=keyring.delegate_key_id,
        secret_key=keyring.delegate_kp.secret_key,
    )
    res_diff_unbound = verify_mandate_chain(
        (signed_root, SignedMandate(body=child_diff_omitted, signature=child_diff_sig)),
        no_bindings_acct,
        ledger_epoch=10,
    )
    assert res_diff_unbound.valid is False
    assert ReasonCode.KEY_NOT_IN_KEYSET in res_diff_unbound.reason_codes
