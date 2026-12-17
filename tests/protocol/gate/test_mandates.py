"""Unit and cryptographic tests for ``wwaa_core.mandates``."""

from __future__ import annotations

import copy

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.mandates import (
    AccountStateSnapshot,
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
    build_root_mandate,
    canonical_mandate_bytes,
    check_attenuation,
    keyset_commitment,
    mandate_digest,
    verify_mandate_chain,
)

from tests.protocol.gate.helpers import (
    EXECUTION_DOMAIN,
    NONCE_2,
    POLICY_ROOT_E1,
    REFUND_RULE,
    GateKeyRing,
    sign_context_block,
)

pytestmark = [pytest.mark.broker, pytest.mark.crypto, pytest.mark.slow]


def _sign_child(
    keyring: GateKeyRing,
    child_body: dict,
    *,
    authority_id: str = "delegate-main",
    signer_kp=None,
    signer_key_id: str | None = None,
    epoch: str = "1",
    ks_commit: str | None = None,
    op_id: str = "op-child-1",
) -> SignedMandate:
    kp = signer_kp or keyring.delegate_kp
    kid = signer_key_id or keyring.delegate_key_id
    ctx = build_mandate_signed_context(
        child_body,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch=epoch,
        authority_id=authority_id,
        operation_id=op_id,
        nonce=NONCE_2,
        not_before="0",
        expires_at=child_body["expires_at"],
        keyset_commitment_digest=ks_commit or keyring.keyset_e1_commitment,
    )
    sig = sign_context_block(
        ctx=ctx,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=kid,
        secret_key=kp.secret_key,
    )
    return SignedMandate(body=child_body, signature=sig)


def test_root_mandate_canonical_and_default_rights_denied(keyring: GateKeyRing) -> None:
    root = keyring.root_mandate_standard.body
    raw = canonical_mandate_bytes(root)
    assert loads_strict(raw, reject_noncanonical=True) == root
    assert ActionKind.AI_TRAINING.value not in root["allowed_actions"]
    assert ActionKind.REDISTRIBUTE.value not in root["allowed_actions"]

    with pytest.raises(ValueError, match="AI_TRAINING"):
        build_root_mandate(
            mandate_id="m-deny-train",
            principal_id="acct-owner",
            delegate_id="delegate-main",
            audience="aud:market",
            policy_digest=POLICY_ROOT_E1,
            allowed_actions=[ActionKind.AI_TRAINING],
            recipient_rules=["acct-provider"],
            purpose_rules=["poc:train"],
            data_scope=["poc:summary"],
            per_asset_limits={FIXTURE_ASSET_ID: 100},
            fee_limits={FIXTURE_ASSET_ID: 0},
            budget_authority_id="budget-1",
            expires_at=100,
            issuer_key_id=keyring.cold_key_id,
        )

    with pytest.raises(ValueError, match="REDISTRIBUTE"):
        build_root_mandate(
            mandate_id="m-deny-redist",
            principal_id="acct-owner",
            delegate_id="delegate-main",
            audience="aud:market",
            policy_digest=POLICY_ROOT_E1,
            allowed_actions=[ActionKind.REDISTRIBUTE],
            recipient_rules=["acct-provider"],
            purpose_rules=["poc:redist"],
            data_scope=["poc:summary"],
            per_asset_limits={FIXTURE_ASSET_ID: 100},
            fee_limits={FIXTURE_ASSET_ID: 0},
            budget_authority_id="budget-1",
            expires_at=100,
            issuer_key_id=keyring.cold_key_id,
        )


def test_verify_root_mandate_chain_valid(keyring: GateKeyRing) -> None:
    res = verify_mandate_chain(
        (keyring.root_mandate_standard,),
        keyring.account_state_e1,
        current_epoch=10,
    )
    assert res.valid is True
    assert res.reason_codes == ()
    assert res.effective_mandate == keyring.root_mandate_standard.body
    assert res.leaf_delegate_key_id == keyring.delegate_key_id


def test_valid_narrower_child_mandate_accepted(keyring: GateKeyRing) -> None:
    parent = keyring.root_mandate_standard.body
    child_body = build_child_mandate(
        parent,
        mandate_id="mandate-child-ok",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        audience="aud:market:sub",
        allowed_actions=[ActionKind.DISCOVER, ActionKind.PAY_HOLD],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:commerce"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 200_000_000},
        fee_limits={FIXTURE_ASSET_ID: 5_000_000},
        expires_at=250,
        depth_remaining=1,
        window_epochs=72,
    )
    signed_child = _sign_child(keyring, child_body)
    res = verify_mandate_chain(
        (keyring.root_mandate_standard, signed_child),
        keyring.account_state_e1,
        current_epoch=10,
    )
    assert res.valid is True
    assert res.reason_codes == ()
    assert res.effective_mandate == child_body
    assert res.leaf_delegate_key_id == keyring.sub_key_id


def test_grandchild_chain_depth_exhaustion_rejected(keyring: GateKeyRing) -> None:
    parent = keyring.root_mandate_standard.body
    child_body = build_child_mandate(
        parent,
        mandate_id="mandate-child-d0",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        depth_remaining=0,
    )
    signed_child = _sign_child(keyring, child_body)
    # Child has depth_remaining=0, so minting a grandchild must fail
    with pytest.raises(DecisionError) as exc_info:
        build_child_mandate(
            child_body,
            mandate_id="mandate-grandchild-illegal",
            delegate_id="delegate-cleaner",
            issuer_key_id=keyring.sub_key_id,
        )
    assert exc_info.value.decision is Decision.DENY
    assert ReasonCode.DELEGATION_WIDENING in exc_info.value.reason_codes

    unchecked_gc = build_child_mandate(
        child_body,
        mandate_id="mandate-grandchild-illegal",
        delegate_id="delegate-cleaner",
        issuer_key_id=keyring.sub_key_id,
        depth_remaining=0,
        validate_attenuation=False,
    )
    signed_gc = _sign_child(
        keyring,
        unchecked_gc,
        authority_id="delegate-sub",
        signer_kp=keyring.sub_kp,
        signer_key_id=keyring.sub_key_id,
        op_id="op-gc-1",
    )
    res = verify_mandate_chain(
        (keyring.root_mandate_standard, signed_child, signed_gc),
        keyring.account_state_e1,
        current_epoch=10,
    )
    assert res.valid is False
    assert ReasonCode.DELEGATION_WIDENING in res.reason_codes


@pytest.mark.parametrize(
    ("dimension", "overrides"),
    [
        ("actions", {"allowed_actions": [ActionKind.DISCOVER, ActionKind.TRANSFER]}),
        ("per_asset_limits_higher", {"per_asset_limits": {FIXTURE_ASSET_ID: 600_000_001}}),
        (
            "per_asset_limits_new_asset",
            {"per_asset_limits": {FIXTURE_ASSET_ID: 100_000_000, "other:asset": 1}},
        ),
        ("fee_limits_higher", {"fee_limits": {FIXTURE_ASSET_ID: 10_000_001}}),
        ("expiry", {"expires_at": 501}),
        ("purpose_rules", {"purpose_rules": ["poc:commerce", "poc:unlisted"]}),
        ("data_scope", {"data_scope": ["poc:summary", "poc:secret"]}),
        ("recipient_rules", {"recipient_rules": ["acct-provider", "acct-unknown"]}),
        ("audience_different", {"audience": "aud:other"}),
        ("audience_prefix_spoof", {"audience": "aud:market2"}),
        ("depth_equal", {"depth_remaining": 2}),
        ("depth_greater", {"depth_remaining": 3}),
        ("tool_bindings", {"tool_bindings": ["tool:quote", "tool:forbidden"]}),
        ("window_epochs", {"window_epochs": 169}),
        ("budget_authority_id", {"budget_authority_id": "budget-other"}),
        ("policy_digest", {"policy_digest": "s512:" + f"{999:0128x}"}),
        ("refund_rule_digest", {"refund_rule_digest": "s512:" + f"{998:0128x}"}),
    ],
)
def test_child_widening_rejected_in_every_dimension(
    keyring: GateKeyRing,
    dimension: str,
    overrides: dict,
) -> None:
    parent = keyring.root_mandate_standard.body
    child = build_child_mandate(
        parent,
        mandate_id=f"child-wide-{dimension.replace('_', '-')}",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        validate_attenuation=False,
        **overrides,
    )
    reasons = check_attenuation(parent, child)
    assert ReasonCode.DELEGATION_WIDENING in reasons, f"widening in {dimension} was not rejected"


def test_per_action_limit_widening_rejected(keyring: GateKeyRing) -> None:
    parent = keyring.root_mandate_standard.body
    child = build_child_mandate(
        parent,
        mandate_id="child-per-action",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        per_asset_limits={FIXTURE_ASSET_ID: 500_000_000},
    )
    p_caps = {(ActionKind.PAY_HOLD.value, FIXTURE_ASSET_ID): 200_000_000}

    # Narrower per-action limit -> accepted
    assert (
        check_attenuation(
            parent,
            child,
            parent_per_action_limits=p_caps,
            child_per_action_limits={(ActionKind.PAY_HOLD.value, FIXTURE_ASSET_ID): 150_000_000},
        )
        == ()
    )
    # Wider per-action limit -> rejected
    assert ReasonCode.DELEGATION_WIDENING in check_attenuation(
        parent,
        child,
        parent_per_action_limits=p_caps,
        child_per_action_limits={(ActionKind.PAY_HOLD.value, FIXTURE_ASSET_ID): 250_000_000},
    )
    # Dropping parent's per-action limit while keeping higher asset cap -> rejected
    assert ReasonCode.DELEGATION_WIDENING in check_attenuation(
        parent,
        child,
        parent_per_action_limits=p_caps,
        child_per_action_limits={},
    )


def test_tampered_root_signature_fails_verification(keyring: GateKeyRing) -> None:
    tampered_sig = copy.deepcopy(dict(keyring.root_mandate_standard.signature))
    orig_hex = tampered_sig["sig"]
    flipped = ("00" if orig_hex[:2] != "00" else "ff") + orig_hex[2:]
    tampered_sig["sig"] = flipped

    res = verify_mandate_chain(
        (SignedMandate(body=keyring.root_mandate_standard.body, signature=tampered_sig),),
        keyring.account_state_e1,
        current_epoch=10,
    )
    assert res.valid is False
    assert ReasonCode.EVIDENCE_SIGNATURE_INVALID in res.reason_codes


def test_root_mandate_signed_by_rogue_cold_root_rejected(keyring: GateKeyRing) -> None:
    other_ks = copy.deepcopy(keyring.keyset_e1)
    other_ks["cold_root_key_id"] = keyring.other_cold_key_id
    other_ps = copy.deepcopy(keyring.policy_state_e1)
    other_ps["keyset_commitment"] = keyset_commitment(other_ks)
    other_snap = AccountStateSnapshot(
        policy_state=other_ps,
        keyset=other_ks,
        keys=keyring.account_state_e1.keys,
        delegate_bindings=keyring.account_state_e1.delegate_bindings,
        active_writer_fence=keyring.account_state_e1.active_writer_fence,
    )
    res = verify_mandate_chain(
        (keyring.root_mandate_standard,),
        other_snap,
        current_epoch=10,
    )
    assert res.valid is False
    assert ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT in res.reason_codes


def test_root_mandate_signed_by_delegate_128f_rejected(keyring: GateKeyRing) -> None:
    body = build_root_mandate(
        mandate_id="mandate-hot-root",
        principal_id="acct-owner",
        delegate_id="delegate-main",
        audience="aud:market",
        policy_digest=POLICY_ROOT_E1,
        allowed_actions=[ActionKind.PAY_HOLD],
        recipient_rules=["acct-provider"],
        purpose_rules=["poc:commerce"],
        data_scope=["poc:summary"],
        per_asset_limits={FIXTURE_ASSET_ID: 100_000_000},
        fee_limits={FIXTURE_ASSET_ID: 0},
        budget_authority_id="budget-auth-1",
        expires_at=500,
        issuer_key_id=keyring.delegate_key_id,
        refund_rule_digest=REFUND_RULE,
    )
    ctx = build_mandate_signed_context(
        body,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="acct-owner",
        operation_id="op-bad-root",
        nonce=NONCE_2,
        not_before="0",
        expires_at="500",
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    ctx["suite_id"] = SUITE_SLH_DSA_128F
    sig = sign_context_block(
        ctx=ctx,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=keyring.delegate_key_id,
        secret_key=keyring.delegate_kp.secret_key,
    )
    res = verify_mandate_chain(
        (SignedMandate(body=body, signature=sig),),
        keyring.account_state_e1,
        current_epoch=10,
    )
    assert res.valid is False
    assert ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT in res.reason_codes


def test_keys_and_epoch_taken_from_snapshot_not_mandate(keyring: GateKeyRing) -> None:
    # Same valid epoch-1 root mandate evaluated against epoch-2 snapshot -> superseded
    res = verify_mandate_chain(
        (keyring.root_mandate_standard,),
        keyring.account_state_e2,
        current_epoch=10,
    )
    assert res.valid is False
    assert ReasonCode.POLICY_EPOCH_SUPERSEDED in res.reason_codes
    assert mandate_digest(keyring.root_mandate_standard.body) == res.mandate_digests[0]
