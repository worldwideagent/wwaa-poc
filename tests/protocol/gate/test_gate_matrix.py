"""Table-driven decision matrix covering every reason code emitted by the gate."""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    CHECK_ORDER,
    BudgetKey,
    BudgetLedger,
    BudgetReservation,
    GateSnapshot,
    PinnedTermsEntry,
    ProposedEffect,
    RightsGrant,
    evaluate,
    reserve,
    validate_signed_context_with_mandate,
)
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, SubState
from wwaa_core.mandates import (
    AccountStateSnapshot,
    PolicyWatermark,
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
    keyset_commitment,
    mandate_digest,
)
from wwaa_core.types import validate

from tests.protocol.gate.helpers import (
    CHECKPOINT_E1,
    CHECKPOINT_E2,
    CONSENTED_QUOTE_DIGEST,
    EXECUTION_DOMAIN,
    MODULE_BOM_DIGEST,
    MODULE_LICENSE_DIGEST,
    NONCE_2,
    POLICY_ROOT_E1,
    ROYALTY_POLICY_DIGEST,
    WRITER_FENCE_1,
    WRITER_FENCE_2,
    GateKeyRing,
    make_draft,
    make_effect_for_draft,
    make_snapshot,
    make_terms,
    sign_context_block,
)

pytestmark = [pytest.mark.broker, pytest.mark.crypto, pytest.mark.slow]

CaseBuilder = Callable[[GateKeyRing], tuple[Any, GateSnapshot]]


def _valid_allow_case(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-provider",
            )
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    return draft, snap


def _malformed_extra_field(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft, snap = _valid_allow_case(kr)
    draft["trusted"] = True
    return draft, snap


def _malformed_noncanonical_bytes(kr: GateKeyRing) -> tuple[bytes, GateSnapshot]:
    draft, snap = _valid_allow_case(kr)
    # Leading space makes it non-canonical JSON bytes
    return b" " + dumps(draft), snap


def _unknown_critical_ext(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
        has_unknown_critical_extension=True,
    )
    return draft, snap


def _watermark_missing(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        use_default_watermark=False,
        watermark=None,
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    return draft, snap


def _watermark_lagging(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        current_epoch=50,
        watermark=PolicyWatermark(observed_epoch=40, max_status_age=5, checkpoint_digest=CHECKPOINT_E1),
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    return draft, snap


def _watermark_checkpoint_mismatch(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        watermark=PolicyWatermark(observed_epoch=10, max_status_age=5, checkpoint_digest=CHECKPOINT_E2),
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    return draft, snap


def _missing_account_state(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        use_default_account_state=False,
        account_state=None,
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    return draft, snap


def _empty_mandate_chain(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        mandate_chain=(),
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    return draft, snap


def _procedure_not_current(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
        procedure_current=False,
    )
    return draft, snap


def _writer_fenced(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        node_writer_fence=WRITER_FENCE_2,
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    return draft, snap


def _reservation_pending(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
        reservation_pending=True,
    )
    return draft, snap


def _effect_unknown(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=200, payee_account_id="acct-provider")
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
        effect_unknown=True,
    )
    return draft, snap


def _owner_only_act(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(action_kind=ActionKind.EXPORT_STATE.value, term_cid=None)
    snap = make_snapshot(kr, mandate_chain=(), owner_only_act=True)
    return draft, snap


def _mandate_not_cold_root(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    other_ks = copy.deepcopy(kr.keyset_e1)
    other_ks["cold_root_key_id"] = kr.other_cold_key_id
    other_ps = copy.deepcopy(kr.policy_state_e1)
    other_ps["keyset_commitment"] = keyset_commitment(other_ks)
    other_acct = AccountStateSnapshot(
        policy_state=other_ps,
        keyset=other_ks,
        keys=kr.account_state_e1.keys,
        delegate_bindings=kr.account_state_e1.delegate_bindings,
        active_writer_fence=WRITER_FENCE_1,
    )
    snap = make_snapshot(
        kr,
        account_state=other_acct,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
    )
    return draft, snap


def _principal_mismatch(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    other_ks = copy.deepcopy(kr.keyset_e1)
    other_ks["account_id"] = "acct-other"
    other_commit = keyset_commitment(other_ks)
    other_ps = copy.deepcopy(kr.policy_state_e1)
    other_ps["account_id"] = "acct-other"
    other_ps["keyset_commitment"] = other_commit
    other_acct = AccountStateSnapshot(
        policy_state=other_ps,
        keyset=other_ks,
        keys=kr.account_state_e1.keys,
        delegate_bindings=kr.account_state_e1.delegate_bindings,
        active_writer_fence=WRITER_FENCE_1,
    )
    snap = make_snapshot(
        kr,
        account_state=other_acct,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
    )
    return draft, snap


def _policy_epoch_superseded(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        account_state=kr.account_state_e2,
        node_writer_fence=WRITER_FENCE_2,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
    )
    return draft, snap


def _key_not_in_keyset(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    # Keyset at epoch 1 but delegate-main key removed
    stripped_ks = copy.deepcopy(kr.keyset_e1)
    stripped_ks["delegate_key_ids"] = [kr.sub_key_id]
    stripped_commit = keyset_commitment(stripped_ks)
    stripped_ps = copy.deepcopy(kr.policy_state_e1)
    stripped_ps["keyset_commitment"] = stripped_commit
    stripped_acct = AccountStateSnapshot(
        policy_state=stripped_ps,
        keyset=stripped_ks,
        keys=kr.account_state_e1.keys,
        delegate_bindings=kr.account_state_e1.delegate_bindings,
        active_writer_fence=WRITER_FENCE_1,
    )
    snap = make_snapshot(
        kr,
        account_state=stripped_acct,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
    )
    return draft, snap


def _tampered_mandate_signature(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    bad_sig = copy.deepcopy(dict(kr.root_mandate_standard.signature))
    bad_sig["sig"] = ("aa" if bad_sig["sig"][:2] != "aa" else "bb") + bad_sig["sig"][2:]
    snap = make_snapshot(
        kr,
        mandate_chain=(SignedMandate(body=kr.root_mandate_standard.body, signature=bad_sig),),
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
    )
    return draft, snap


def _delegation_widening(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    wide_child = build_child_mandate(
        kr.root_mandate_standard.body,
        mandate_id="child-wide-budget",
        delegate_id="delegate-sub",
        issuer_key_id=kr.delegate_key_id,
        per_asset_limits={FIXTURE_ASSET_ID: 900_000_000},
        validate_attenuation=False,
    )
    ctx = build_mandate_signed_context(
        wide_child,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="delegate-main",
        operation_id="op-wide-child",
        nonce=NONCE_2,
        not_before="0",
        expires_at=wide_child["expires_at"],
        keyset_commitment_digest=kr.keyset_e1_commitment,
    )
    sig = sign_context_block(
        ctx=ctx,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=kr.delegate_key_id,
        secret_key=kr.delegate_kp.secret_key,
    )
    snap = make_snapshot(
        kr,
        mandate_chain=(kr.root_mandate_standard, SignedMandate(body=wide_child, signature=sig)),
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
    )
    return draft, snap


def _action_not_in_mandate(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(action_kind=ActionKind.TRANSFER.value, term_cid=None)
    snap = make_snapshot(kr, proposed_amount=500_000_000)
    return draft, snap


def _purpose_not_in_mandate(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(action_kind=ActionKind.DISCOVER.value, purpose="poc:unauthorized")
    snap = make_snapshot(kr)
    return draft, snap


def _data_scope_exceeded(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(
        action_kind=ActionKind.DISCOVER.value,
        data_scope=["poc:summary", "poc:private_records"],
    )
    snap = make_snapshot(kr)
    return draft, snap


def _recipient_not_allowed(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(
        action_kind=ActionKind.DISCOVER.value,
        recipient_authority_id="acct-attacker",
    )
    snap = make_snapshot(kr)
    return draft, snap


def _audience_not_allowed(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(action_kind=ActionKind.DISCOVER.value)
    snap = make_snapshot(kr, audience="aud:foreign")
    return draft, snap


def _terms_not_pinned(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=None)
    snap = make_snapshot(kr)
    return draft, snap


def _term_cid_mismatch_digest(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    tampered_terms = copy.deepcopy(terms)
    tampered_terms["price"] = "450000000"
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        pinned_terms={term_cid: PinnedTermsEntry(terms=tampered_terms, expires_at=200)},
    )
    return draft, snap


def _term_amount_mismatch(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=402_792)},
        proposed_amount=999_000_000,
    )
    return draft, snap


def _budget_exceeded(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    bkey = BudgetKey("acct-owner", "budget-auth-1", FIXTURE_ASSET_ID)
    ledger = reserve(
        BudgetLedger.empty(),
        BudgetReservation("res-existing", bkey, "op-prior", 200_000_000),
        600_000_000,
    )
    snap = make_snapshot(
        kr,
        budget_ledger=ledger,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=402_792)},
    )
    return draft, snap


def _per_action_limit_exceeded(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    root_dig = mandate_digest(kr.root_mandate_standard.body)
    snap = make_snapshot(
        kr,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
        per_action_limits={root_dig: {(ActionKind.PAY_HOLD.value, FIXTURE_ASSET_ID): 400_000_000}},
    )
    return draft, snap


def _fee_limit_exceeded(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms(
        fees=[{"fee_id": "fee-big", "payee_account_id": "acct-provider", "amount": "15000000"}]
    )
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        kr,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
    )
    return draft, snap


def _mandate_expired(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(action_kind=ActionKind.DISCOVER.value, expires_at="600")
    snap = make_snapshot(kr, current_epoch=500)
    return draft, snap


def _terms_expired(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid, expires_at="400")
    snap = make_snapshot(
        kr,
        current_epoch=200,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200)},
    )
    return draft, snap


def _grant_restricted_ai_training(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(
        action_kind=ActionKind.AI_TRAINING.value,
        purpose="poc:train",
        data_scope=["poc:module"],
        recipient_authority_id="acct-publisher",
    )
    snap = make_snapshot(
        kr,
        mandate_chain=(kr.root_mandate_rights,),
        rights_grants=(
            RightsGrant(
                resource_digest=MODULE_BOM_DIGEST,
                allowed_actions=frozenset({ActionKind.CONSULT_EXECUTE.value}),
                denied_actions=frozenset({ActionKind.AI_TRAINING.value, ActionKind.REDISTRIBUTE.value}),
                consult_only=True,
                requires_consented_quote=True,
            ),
        ),
    )
    return draft, snap


def _grant_restricted_uncited_consult_module(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(
        action_kind=ActionKind.OBSERVE.value,
        purpose="poc:consult",
        data_scope=["poc:module"],
        recipient_authority_id="acct-publisher",
    )
    snap = make_snapshot(
        kr,
        mandate_chain=(kr.root_mandate_rights,),
        rights_grants=(
            RightsGrant(
                resource_digest=MODULE_BOM_DIGEST,
                allowed_actions=frozenset({ActionKind.CONSULT_EXECUTE.value, ActionKind.OBSERVE.value}),
                denied_actions=frozenset({ActionKind.AI_TRAINING.value, ActionKind.REDISTRIBUTE.value}),
                consult_only=True,
                requires_consented_quote=True,
            ),
        ),
        cited_module_digests=(MODULE_BOM_DIGEST,),
    )
    return draft, snap


def _grant_omitted_action_indeterminate(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    draft = make_draft(
        action_kind=ActionKind.OBSERVE.value,
        purpose="poc:consult",
        data_scope=["poc:module"],
        recipient_authority_id="acct-publisher",
    )
    snap = make_snapshot(
        kr,
        mandate_chain=(kr.root_mandate_rights,),
        proposed_effect=make_effect_for_draft(draft),
        rights_grants=(
            RightsGrant(
                resource_digest=MODULE_BOM_DIGEST,
                allowed_actions=frozenset({ActionKind.CONSULT_EXECUTE.value}),
                denied_actions=frozenset({ActionKind.AI_TRAINING.value, ActionKind.REDISTRIBUTE.value}),
                consult_only=False,
            ),
        ),
    )
    return draft, snap


def _consult_with_consented_quote_allowed(kr: GateKeyRing) -> tuple[dict[str, Any], GateSnapshot]:
    terms, term_cid = make_terms(
        price="410000000",
        holds=[
            {
                "hold_id": "hold-all",
                "amount": "410000000",
                "release_rule_digest": POLICY_ROOT_E1,
                "max_hold_epochs": "168",
            }
        ],
        rights_dependencies=[
            {
                "license_digest": MODULE_LICENSE_DIGEST,
                "royalty_policy_digest": ROYALTY_POLICY_DIGEST,
                "bom_revision_digest": MODULE_BOM_DIGEST,
                "fee": "10000000",
                "payer_account_id": "acct-owner",
            }
        ],
    )
    draft = make_draft(
        action_kind=ActionKind.CONSULT_EXECUTE.value,
        purpose="poc:consult",
        data_scope=["poc:module"],
        recipient_authority_id="acct-publisher",
        term_cid=term_cid,
    )
    snap = make_snapshot(
        kr,
        mandate_chain=(kr.root_mandate_rights,),
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=321_110,
                consented_quote_digests=frozenset({CONSENTED_QUOTE_DIGEST}),
                payee_account_id="acct-publisher",
            )
        },
        proposed_effect=make_effect_for_draft(draft, terms=terms, carry_amount=321_110),
        rights_grants=(
            RightsGrant(
                resource_digest=MODULE_BOM_DIGEST,
                allowed_actions=frozenset({ActionKind.CONSULT_EXECUTE.value}),
                denied_actions=frozenset({ActionKind.AI_TRAINING.value, ActionKind.REDISTRIBUTE.value}),
                consult_only=True,
                requires_consented_quote=True,
                consented_quote_digest=CONSENTED_QUOTE_DIGEST,
            ),
        ),
        cited_module_digests=(MODULE_BOM_DIGEST,),
    )
    return draft, snap


def test_rights_quote_withdrawal_and_reauthorization(keyring: GateKeyRing) -> None:
    """CMP-RIGHTS-001. Only the exact live consent can authorize this consultation."""
    draft, allowed = _consult_with_consented_quote_allowed(keyring)
    (cid, entry), = allowed.pinned_terms.items()
    grant, = allowed.rights_grants
    accepted = evaluate(draft, allowed)
    assert accepted.decision is Decision.ALLOW and accepted.signed_context_bytes
    original = accepted.signed_context_bytes
    # Keep the BOM and licence unchanged. Neither identifies an accepted quote.
    for consent in (
        frozenset(),
        frozenset({MODULE_BOM_DIGEST, MODULE_LICENSE_DIGEST}),
        frozenset({POLICY_ROOT_E1}),
    ):
        stale = replace(entry, consented_quote_digests=consent, quote_digest=CONSENTED_QUOTE_DIGEST)
        result = evaluate(draft, replace(allowed, pinned_terms={cid: stale}))
        assert result.decision is Decision.DENY
        assert ReasonCode.GRANT_RESTRICTED in result.reason_codes
        assert result.signed_context_bytes is result.effect_payload_bytes is result.budget_reservation is None
    expired = replace(entry, expires_at=allowed.ledger_epoch)
    for snapshot in (
        replace(allowed, pinned_terms={cid: expired}),
        replace(allowed, rights_grants=()),
        replace(allowed, rights_grants=(replace(grant, consented_quote_digest=POLICY_ROOT_E1),)),
        replace(allowed, rights_grants=(replace(grant, consult_only=False, consented_quote_digest=None),)),
        replace(allowed, rights_grants=(replace(grant, requires_consented_quote=False,
                                               consented_quote_digest=None),)),
        replace(allowed, rights_grants=(replace(grant, denied_actions=grant.allowed_actions),)),
    ):
        result = evaluate(draft, snapshot)
        assert result.decision is Decision.DENY
        assert result.signed_context is result.dispatch_envelope is result.budget_reservation is None
    assert accepted.signed_context_bytes == original
    # The counterparty's commercial quote can differ from the upstream
    # consultation quote. Only the latter's presence restores permission.
    restored = replace(entry, quote_digest=POLICY_ROOT_E1)
    renewed = evaluate(draft, replace(allowed, pinned_terms={cid: restored}))
    assert renewed.decision is Decision.ALLOW and renewed.budget_reservation is not None
    assert renewed.signed_context_bytes == original


DECISION_MATRIX: list[tuple[str, CaseBuilder, Decision, SubState | None, ReasonCode | None]] = [
    ("allow_standard_pay_hold", _valid_allow_case, Decision.ALLOW, None, None),
    ("allow_consult_with_consented_quote", _consult_with_consented_quote_allowed, Decision.ALLOW, None, None),
    ("deny_untyped_extra_field", _malformed_extra_field, Decision.DENY, None, ReasonCode.UNTYPED_PROPOSAL),
    ("deny_untyped_noncanonical_bytes", _malformed_noncanonical_bytes, Decision.DENY, None, ReasonCode.UNTYPED_PROPOSAL),
    ("deny_unknown_critical_ext", _unknown_critical_ext, Decision.DENY, None, ReasonCode.UNKNOWN_CRITICAL_EXTENSION),
    ("indet_watermark_missing", _watermark_missing, Decision.INDETERMINATE, SubState.STALE, ReasonCode.STATUS_WATERMARK_STALE),
    ("indet_watermark_lagging", _watermark_lagging, Decision.INDETERMINATE, SubState.STALE, ReasonCode.STATUS_WATERMARK_STALE),
    ("indet_watermark_ckpt_mismatch", _watermark_checkpoint_mismatch, Decision.INDETERMINATE, SubState.STALE, ReasonCode.STATUS_WATERMARK_STALE),
    ("indet_missing_account_state", _missing_account_state, Decision.INDETERMINATE, SubState.STALE, ReasonCode.VERIFICATION_UNAVAILABLE),
    ("indet_empty_mandate_chain", _empty_mandate_chain, Decision.INDETERMINATE, SubState.STALE, ReasonCode.VERIFICATION_UNAVAILABLE),
    ("indet_procedure_not_current", _procedure_not_current, Decision.INDETERMINATE, SubState.STALE, ReasonCode.PROCEDURE_NOT_CURRENT),
    ("deny_writer_fenced", _writer_fenced, Decision.DENY, None, ReasonCode.WRITER_FENCED),
    ("indet_reservation_pending", _reservation_pending, Decision.INDETERMINATE, SubState.PENDING, ReasonCode.RESERVATION_PENDING),
    ("indet_effect_unknown", _effect_unknown, Decision.INDETERMINATE, SubState.PENDING, ReasonCode.EFFECT_UNKNOWN),
    ("indet_owner_only_act", _owner_only_act, Decision.INDETERMINATE, SubState.NEEDS_APPROVAL, ReasonCode.APPROVAL_REQUIRED),
    ("deny_not_cold_root", _mandate_not_cold_root, Decision.DENY, None, ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT),
    ("deny_principal_mismatch", _principal_mismatch, Decision.DENY, None, ReasonCode.PRINCIPAL_MISMATCH),
    ("deny_policy_epoch_superseded", _policy_epoch_superseded, Decision.DENY, None, ReasonCode.POLICY_EPOCH_SUPERSEDED),
    ("deny_key_not_in_keyset", _key_not_in_keyset, Decision.DENY, None, ReasonCode.KEY_NOT_IN_KEYSET),
    ("deny_tampered_mandate_sig", _tampered_mandate_signature, Decision.DENY, None, ReasonCode.EVIDENCE_SIGNATURE_INVALID),
    ("deny_delegation_widening", _delegation_widening, Decision.DENY, None, ReasonCode.DELEGATION_WIDENING),
    ("deny_action_not_in_mandate", _action_not_in_mandate, Decision.DENY, None, ReasonCode.ACTION_NOT_IN_MANDATE),
    ("deny_purpose_not_in_mandate", _purpose_not_in_mandate, Decision.DENY, None, ReasonCode.DATA_SCOPE_EXCEEDED),
    ("deny_data_scope_exceeded", _data_scope_exceeded, Decision.DENY, None, ReasonCode.DATA_SCOPE_EXCEEDED),
    ("deny_recipient_not_allowed", _recipient_not_allowed, Decision.DENY, None, ReasonCode.RECIPIENT_NOT_ALLOWED),
    ("deny_audience_not_allowed", _audience_not_allowed, Decision.DENY, None, ReasonCode.RECIPIENT_NOT_ALLOWED),
    ("deny_terms_not_pinned", _terms_not_pinned, Decision.DENY, None, ReasonCode.TERMS_NOT_PINNED),
    ("deny_term_cid_mismatch_digest", _term_cid_mismatch_digest, Decision.DENY, None, ReasonCode.TERM_CID_MISMATCH),
    ("deny_term_amount_mismatch", _term_amount_mismatch, Decision.DENY, None, ReasonCode.TERM_CID_MISMATCH),
    ("deny_budget_exceeded", _budget_exceeded, Decision.DENY, None, ReasonCode.BUDGET_EXCEEDED),
    ("deny_per_action_limit_exceeded", _per_action_limit_exceeded, Decision.DENY, None, ReasonCode.BUDGET_EXCEEDED),
    ("deny_fee_limit_exceeded", _fee_limit_exceeded, Decision.DENY, None, ReasonCode.FEE_LIMIT_EXCEEDED),
    ("deny_mandate_expired", _mandate_expired, Decision.DENY, None, ReasonCode.MANDATE_EXPIRED),
    ("deny_terms_expired", _terms_expired, Decision.DENY, None, ReasonCode.MANDATE_EXPIRED),
    ("deny_grant_restricted_ai_training", _grant_restricted_ai_training, Decision.DENY, None, ReasonCode.GRANT_RESTRICTED),
    ("deny_grant_restricted_consult_no_quote", _grant_restricted_uncited_consult_module, Decision.DENY, None, ReasonCode.GRANT_RESTRICTED),
    ("indet_grant_omitted_action", _grant_omitted_action_indeterminate, Decision.INDETERMINATE, SubState.STALE, ReasonCode.VERIFICATION_UNAVAILABLE),
]


@pytest.mark.parametrize(
    ("name", "builder", "expected_decision", "expected_sub_state", "expected_reason"),
    DECISION_MATRIX,
    ids=[row[0] for row in DECISION_MATRIX],
)
def test_gate_decision_matrix(
    keyring: GateKeyRing,
    name: str,
    builder: CaseBuilder,
    expected_decision: Decision,
    expected_sub_state: SubState | None,
    expected_reason: ReasonCode | None,
) -> None:
    draft, snapshot = builder(keyring)
    result = evaluate(draft, snapshot)

    assert result.decision is expected_decision, f"{name}: got {result.decision} ({result.reason_codes})"
    assert result.sub_state is expected_sub_state
    # Every gate decision record must validate against the frozen contract
    assert validate("gate.decision", result.decision_record) == result.decision_record
    assert loads_strict(result.decision_bytes, reject_noncanonical=True) == result.decision_record

    if expected_decision is Decision.ALLOW:
        assert result.reason_codes == ()
        assert result.dispatch_envelope is None
        assert result.signed_context is not None
        assert result.signed_context_bytes is not None
        assert result.signed_context["purpose"] == "WWAP_ENVELOPE"
        assert loads_strict(result.signed_context_bytes, reject_noncanonical=True) == result.signed_context
        assert (
            validate_signed_context_with_mandate(result.signed_context, require_mandate_digest=True)
            == result.signed_context
        )
        assert result.effect_payload_bytes is not None
        assert result.budget_reservation is not None
    else:
        assert expected_reason is not None
        assert expected_reason in result.reason_codes
        assert result.signed_context is None
        assert result.signed_context_bytes is None
        assert result.budget_reservation is None


def test_multiple_failures_all_contribute_in_fixed_order(keyring: GateKeyRing) -> None:
    # Wrong action, wrong purpose, wrong recipient, over budget, and expired draft
    draft = make_draft(
        action_kind=ActionKind.TRANSFER.value,
        purpose="poc:unknown",
        data_scope=["poc:forbidden"],
        recipient_authority_id="acct-attacker",
        term_cid=None,
        expires_at="5",
    )
    snap = make_snapshot(
        keyring,
        current_epoch=10,
        proposed_amount=900_000_000,
        proposed_effect=make_effect_for_draft(draft, transfer_amount=900_000_000),
    )
    res = evaluate(draft, snap)

    assert res.decision is Decision.DENY
    assert list(res.reason_codes) == [
        ReasonCode.ACTION_NOT_IN_MANDATE,
        ReasonCode.DATA_SCOPE_EXCEEDED,
        ReasonCode.RECIPIENT_NOT_ALLOWED,
        ReasonCode.BUDGET_EXCEEDED,
        ReasonCode.MANDATE_EXPIRED,
    ]
    assert CHECK_ORDER[0] == "draft_schema"
    assert CHECK_ORDER[-1] == "rights"


def test_unexpected_exception_fails_closed(keyring: GateKeyRing) -> None:
    class ExplodingMapping(dict):
        def get(self, *args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("boom")

    draft = make_draft(action_kind=ActionKind.DISCOVER.value)
    snap = make_snapshot(keyring, pinned_terms=ExplodingMapping())
    # Pass a completely broken snapshot type to force an internal exception path
    res_bad_snap = evaluate(draft, object())  # type: ignore[arg-type]
    assert res_bad_snap.decision is Decision.INDETERMINATE
    assert res_bad_snap.sub_state is SubState.STALE
    assert res_bad_snap.reason_codes == (ReasonCode.VERIFICATION_UNAVAILABLE,)
    assert res_bad_snap.signed_context_bytes is None
    assert res_bad_snap.budget_reservation is None

    # Force an exception inside pinned_terms lookup
    draft_with_terms = make_draft(
        action_kind=ActionKind.PAY_HOLD.value,
        term_cid="s512:" + f"{1:0128x}",
    )
    res_explode = evaluate(draft_with_terms, snap)
    assert res_explode.decision is Decision.INDETERMINATE
    assert res_explode.sub_state is SubState.STALE
    assert res_explode.reason_codes == (ReasonCode.VERIFICATION_UNAVAILABLE,)
    assert res_explode.signed_context_bytes is None
