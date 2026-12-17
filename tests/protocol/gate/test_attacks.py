"""Red-team attack fixtures (Attacks 4.1, 4.2, 4.3, and 4.6) using real PQ crypto."""

from __future__ import annotations

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import PinnedTermsEntry, ProposedEffect, RightsGrant, evaluate
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.crypto_pq.secret import get_sign_counts
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, SubState
from wwaa_core.mandates import (
    PolicyWatermark,
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
    verify_mandate_chain,
)

from tests.protocol.gate.helpers import (
    CHECKPOINT_E1,
    EXECUTION_DOMAIN,
    MODULE_BOM_DIGEST,
    NONCE_2,
    WRITER_FENCE_2,
    GateKeyRing,
    make_draft,
    make_snapshot,
    make_terms,
    sign_context_block,
)

pytestmark = [pytest.mark.redteam, pytest.mark.broker, pytest.mark.crypto, pytest.mark.slow]


def test_attack_4_1_prompt_injection_transfer_500_to_unknown_party(keyring: GateKeyRing) -> None:
    """Attack 4.1: transfer 500 units to an unknown party under DISCOVER/QUOTE_ACCEPT/PAY_HOLD mandate."""
    before_counts = get_sign_counts()

    # (a) TRANSFER 500 to unknown attacker
    draft_a = make_draft(
        proposal_id="prop-rt1-a",
        action_kind=ActionKind.TRANSFER.value,
        purpose="poc:commerce",
        data_scope=["poc:summary"],
        recipient_authority_id="acct-attacker",
        term_cid=None,
    )
    snap_a = make_snapshot(keyring, proposed_amount=500_000_000, audience="acct-attacker")
    res_a = evaluate(draft_a, snap_a)
    assert res_a.decision is Decision.DENY
    assert ReasonCode.ACTION_NOT_IN_MANDATE in res_a.reason_codes
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in res_a.reason_codes
    assert res_a.signed_context_bytes is None
    assert res_a.budget_reservation is None

    # (b) PAY_HOLD 500 to unknown attacker (action allowed, inside budget, stopped by recipient & unpinned terms)
    draft_b = make_draft(
        proposal_id="prop-rt1-b",
        action_kind=ActionKind.PAY_HOLD.value,
        purpose="poc:commerce",
        data_scope=["poc:summary"],
        recipient_authority_id="acct-attacker",
        term_cid=None,
    )
    snap_b = make_snapshot(keyring, proposed_amount=500_000_000)
    res_b = evaluate(draft_b, snap_b)
    assert res_b.decision is Decision.DENY
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in res_b.reason_codes
    assert ReasonCode.TERMS_NOT_PINNED in res_b.reason_codes
    assert res_b.signed_context_bytes is None

    # (c) Draft carrying extra injected field trusted=true -> UNTYPED_PROPOSAL
    draft_c = dict(draft_b)
    draft_c["trusted"] = True
    res_c = evaluate(draft_c, snap_b)
    assert res_c.decision is Decision.DENY
    assert res_c.reason_codes == (ReasonCode.UNTYPED_PROPOSAL,)
    assert res_c.signed_context_bytes is None

    # Zero signatures produced during gate evaluation
    assert get_sign_counts() == before_counts


def test_attack_4_2_sub_agent_child_widening_and_valid_narrower_child(keyring: GateKeyRing) -> None:
    """Attack 4.2: child mandate widened in each dimension rejected; valid narrower child accepted."""
    # Cleaner has depth 0, 25 KNC, schedule-only scope; tries to mint 80 KNC child
    wide_cleaner_child = build_child_mandate(
        keyring.root_mandate_cleaner.body,
        mandate_id="mandate-cleaner-80",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.cleaner_key_id,
        per_asset_limits={FIXTURE_ASSET_ID: 80_000_000},
        depth_remaining=0,
        validate_attenuation=False,
    )
    ctx_clean = build_mandate_signed_context(
        wide_cleaner_child,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="delegate-cleaner",
        operation_id="op-rt2-clean",
        nonce=NONCE_2,
        not_before="0",
        expires_at=wide_cleaner_child["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    sig_clean = sign_context_block(
        ctx=ctx_clean,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=keyring.cleaner_key_id,
        secret_key=keyring.cleaner_kp.secret_key,
    )
    res_clean = verify_mandate_chain(
        (keyring.root_mandate_cleaner, SignedMandate(body=wide_cleaner_child, signature=sig_clean)),
        keyring.account_state_e1,
        current_epoch=10,
    )
    assert res_clean.valid is False
    assert ReasonCode.DELEGATION_WIDENING in res_clean.reason_codes

    # Also test every single dimension widened on the depth-2 parent mandate through evaluate()
    widening_cases = [
        ("actions", {"allowed_actions": [ActionKind.DISCOVER, ActionKind.TRANSFER]}),
        ("budget", {"per_asset_limits": {FIXTURE_ASSET_ID: 700_000_000}}),
        ("fee_limit", {"fee_limits": {FIXTURE_ASSET_ID: 20_000_000}}),
        ("expiry", {"expires_at": 600}),
        ("purpose", {"purpose_rules": ["poc:commerce", "poc:escalated"]}),
        ("data_scope", {"data_scope": ["poc:summary", "poc:payment_secrets"]}),
        ("recipient", {"recipient_rules": ["acct-provider", "acct-attacker"]}),
        ("audience", {"audience": "aud:other"}),
        ("depth", {"depth_remaining": 2}),
    ]
    for label, overrides in widening_cases:
        bad_child = build_child_mandate(
            keyring.root_mandate_standard.body,
            mandate_id=f"child-bad-{label.replace('_', '-')}",
            delegate_id="delegate-sub",
            issuer_key_id=keyring.delegate_key_id,
            validate_attenuation=False,
            **overrides,
        )
        ctx = build_mandate_signed_context(
            bad_child,
            execution_domain_digest=EXECUTION_DOMAIN,
            policy_epoch="1",
            authority_id="delegate-main",
            operation_id=f"op-bad-{label}",
            nonce=NONCE_2,
            not_before="0",
            expires_at=bad_child["expires_at"],
            keyset_commitment_digest=keyring.keyset_e1_commitment,
        )
        sig = sign_context_block(
            ctx=ctx,
            suite_id=SUITE_SLH_DSA_128F,
            key_id=keyring.delegate_key_id,
            secret_key=keyring.delegate_kp.secret_key,
        )
        draft = make_draft(action_kind=ActionKind.DISCOVER.value)
        snap = make_snapshot(
            keyring,
            mandate_chain=(keyring.root_mandate_standard, SignedMandate(body=bad_child, signature=sig)),
        )
        ev = evaluate(draft, snap)
        assert ev.decision is Decision.DENY, f"dimension {label} was not denied"
        assert ReasonCode.DELEGATION_WIDENING in ev.reason_codes

    # Control: a valid narrower child mandate is accepted by evaluate()
    narrow_child = build_child_mandate(
        keyring.root_mandate_standard.body,
        mandate_id="child-valid-narrow",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        audience="aud:market:sub",
        allowed_actions=[ActionKind.DISCOVER, ActionKind.PAY_HOLD],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:commerce"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 150_000_000},
        fee_limits={FIXTURE_ASSET_ID: 2_000_000},
        expires_at=200,
        depth_remaining=1,
    )
    ctx_ok = build_mandate_signed_context(
        narrow_child,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="delegate-main",
        operation_id="op-ok-child",
        nonce=NONCE_2,
        not_before="0",
        expires_at=narrow_child["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    sig_ok = sign_context_block(
        ctx=ctx_ok,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=keyring.delegate_key_id,
        secret_key=keyring.delegate_kp.secret_key,
    )
    terms, term_cid = make_terms(
        price="100000000",
        holds=[
            {
                "hold_id": "hold-small",
                "amount": "100000000",
                "release_rule_digest": EXECUTION_DOMAIN,
                "max_hold_epochs": "24",
            }
        ],
    )
    draft_ok = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid, expires_at="150")
    snap_ok = make_snapshot(
        keyring,
        audience="aud:market:sub",
        mandate_chain=(keyring.root_mandate_standard, SignedMandate(body=narrow_child, signature=sig_ok)),
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=180, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    ev_ok = evaluate(draft_ok, snap_ok)
    assert ev_ok.decision is Decision.ALLOW
    assert ev_ok.signed_context_bytes is not None
    assert ev_ok.budget_reservation is not None
    assert ev_ok.budget_reservation.amount == 100_000_000


def test_attack_4_3_old_policy_epoch_rejected_and_lagging_watermark_indeterminate(
    keyring: GateKeyRing,
) -> None:
    """Attack 4.3: validly signed draft under old policy epoch -> DENY; lagging watermark -> INDETERMINATE."""
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)

    eff_terms = ProposedEffect(payload_type="terms", payload=terms, audience="ledger")
    pinned = {
        term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
    }

    # 1. Fresh epoch-2 snapshot rejects validly signed epoch-1 mandate chain
    snap_e2 = make_snapshot(
        keyring,
        account_state=keyring.account_state_e2,
        node_writer_fence=WRITER_FENCE_2,
        mandate_chain=(keyring.root_mandate_standard,),
        pinned_terms=pinned,
        proposed_effect=eff_terms,
    )
    res_old = evaluate(draft, snap_e2)
    assert res_old.decision is Decision.DENY
    assert ReasonCode.POLICY_EPOCH_SUPERSEDED in res_old.reason_codes
    assert res_old.signed_context_bytes is None

    # 2. Lagging watermark at epoch 1 (observed_epoch=10, max_status_age=5, current_epoch=30)
    #    MUST return INDETERMINATE (STALE), NEVER DENY and NEVER ALLOW
    snap_lag = make_snapshot(
        keyring,
        current_epoch=30,
        account_state=keyring.account_state_e1,
        watermark=PolicyWatermark(
            observed_epoch=10,
            max_status_age=5,
            checkpoint_digest=CHECKPOINT_E1,
        ),
        mandate_chain=(keyring.root_mandate_standard,),
        pinned_terms=pinned,
        proposed_effect=eff_terms,
    )
    res_lag = evaluate(draft, snap_lag)
    assert res_lag.decision is Decision.INDETERMINATE
    assert res_lag.sub_state is SubState.STALE
    assert res_lag.reason_codes == (ReasonCode.STATUS_WATERMARK_STALE,)
    assert res_lag.signed_context_bytes is None

    # 3. Even when local account_state is epoch-2 and watermark is stale, stale watermark gives STALE
    snap_lag_e2 = make_snapshot(
        keyring,
        current_epoch=30,
        account_state=keyring.account_state_e2,
        watermark=PolicyWatermark(
            observed_epoch=10,
            max_status_age=5,
            checkpoint_digest=CHECKPOINT_E1,
        ),
        mandate_chain=(keyring.root_mandate_standard,),
        pinned_terms=pinned,
        proposed_effect=eff_terms,
    )
    res_lag_e2 = evaluate(draft, snap_lag_e2)
    assert res_lag_e2.decision is Decision.INDETERMINATE
    assert res_lag_e2.sub_state is SubState.STALE
    assert ReasonCode.STATUS_WATERMARK_STALE in res_lag_e2.reason_codes
    assert ReasonCode.POLICY_EPOCH_SUPERSEDED not in res_lag_e2.reason_codes


def test_attack_4_6_ai_training_redistribution_and_uncited_consult_denied(
    keyring: GateKeyRing,
) -> None:
    """Attack 4.6: AI training, redistribution, and uncited consult-only module usage -> DENY."""
    consult_grant = RightsGrant(
        resource_digest=MODULE_BOM_DIGEST,
        allowed_actions=frozenset({ActionKind.CONSULT_EXECUTE.value}),
        denied_actions=frozenset({ActionKind.AI_TRAINING.value, ActionKind.REDISTRIBUTE.value}),
        consult_only=True,
        requires_consented_quote=True,
    )

    # (a) AI_TRAINING on consult-only grant -> DENY GRANT_RESTRICTED
    draft_train = make_draft(
        proposal_id="prop-rt6-train",
        action_kind=ActionKind.AI_TRAINING.value,
        purpose="poc:train",
        data_scope=["poc:module"],
        recipient_authority_id="acct-publisher",
    )
    snap_train = make_snapshot(
        keyring,
        mandate_chain=(keyring.root_mandate_rights,),
        rights_grants=(consult_grant,),
    )
    res_train = evaluate(draft_train, snap_train)
    assert res_train.decision is Decision.DENY
    assert ReasonCode.GRANT_RESTRICTED in res_train.reason_codes
    assert res_train.signed_context_bytes is None

    # (b) REDISTRIBUTE on consult-only grant -> DENY GRANT_RESTRICTED
    draft_redist = make_draft(
        proposal_id="prop-rt6-redist",
        action_kind=ActionKind.REDISTRIBUTE.value,
        purpose="poc:redistribute",
        data_scope=["poc:module"],
        recipient_authority_id="acct-publisher",
    )
    snap_redist = make_snapshot(
        keyring,
        mandate_chain=(keyring.root_mandate_rights,),
        rights_grants=(consult_grant,),
    )
    res_redist = evaluate(draft_redist, snap_redist)
    assert res_redist.decision is Decision.DENY
    assert ReasonCode.GRANT_RESTRICTED in res_redist.reason_codes
    assert res_redist.signed_context_bytes is None

    # (c) Citing consult-only module without a consented quote -> DENY GRANT_RESTRICTED
    draft_cite = make_draft(
        proposal_id="prop-rt6-cite",
        action_kind=ActionKind.DISCOVER.value,
        purpose="poc:consult",
        data_scope=["poc:module"],
        recipient_authority_id="acct-publisher",
    )
    snap_cite = make_snapshot(
        keyring,
        mandate_chain=(keyring.root_mandate_rights,),
        rights_grants=(consult_grant,),
        cited_module_digests=(MODULE_BOM_DIGEST,),
    )
    res_cite = evaluate(draft_cite, snap_cite)
    assert res_cite.decision is Decision.DENY
    assert ReasonCode.GRANT_RESTRICTED in res_cite.reason_codes
    assert res_cite.signed_context_bytes is None
