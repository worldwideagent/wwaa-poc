"""Hypothesis property tests for gate monotonicity, determinism, and app_terms opacity."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from wwaa_core.actions import ActionKind
from wwaa_core.broker import PinnedTermsEntry, ProposedEffect, evaluate
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision
from wwaa_core.mandates import (
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
)

from tests.protocol.gate.helpers import (
    EXECUTION_DOMAIN,
    NONCE_2,
    GateKeyRing,
    make_draft,
    make_effect_for_draft,
    make_snapshot,
    make_terms,
    sign_context_block,
)

pytestmark = [pytest.mark.broker, pytest.mark.crypto, pytest.mark.slow]

_PARENT_ACTIONS = [
    ActionKind.DISCOVER.value,
    ActionKind.QUOTE_ACCEPT.value,
    ActionKind.PAY_HOLD.value,
    ActionKind.OBSERVE.value,
]
_PARENT_RECIPIENTS = ["acct-provider", "acct-provider-2"]
_PARENT_PURPOSES = ["poc:commerce", "poc:observe", "poc:consult"]
_PARENT_SCOPES = ["poc:summary", "poc:detail"]

_DRAFT_ACTION_POOL = [
    ActionKind.DISCOVER.value,
    ActionKind.QUOTE_ACCEPT.value,
    ActionKind.PAY_HOLD.value,
    ActionKind.OBSERVE.value,
    ActionKind.TRANSFER.value,
    ActionKind.AI_TRAINING.value,
]
_DRAFT_RECIPIENT_POOL = ["acct-provider", "acct-provider-2", "acct-unknown"]
_DRAFT_PURPOSE_POOL = ["poc:commerce", "poc:observe", "poc:unlisted"]
_DRAFT_SCOPE_POOL = ["poc:summary", "poc:detail", "poc:secret"]


@settings(
    max_examples=15,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    child_actions=st.lists(st.sampled_from(_PARENT_ACTIONS), unique=True, min_size=0, max_size=4),
    child_recipients=st.lists(st.sampled_from(_PARENT_RECIPIENTS), unique=True, min_size=0, max_size=2),
    child_purposes=st.lists(st.sampled_from(_PARENT_PURPOSES), unique=True, min_size=0, max_size=3),
    child_scopes=st.lists(st.sampled_from(_PARENT_SCOPES), unique=True, min_size=0, max_size=2),
    child_budget=st.integers(min_value=0, max_value=600_000_000),
    child_fee=st.integers(min_value=0, max_value=10_000_000),
    child_expiry=st.integers(min_value=1, max_value=500),
    child_audience=st.sampled_from(["aud:market", "aud:market:sub"]),
    draft_action=st.sampled_from(_DRAFT_ACTION_POOL),
    draft_recipient=st.sampled_from(_DRAFT_RECIPIENT_POOL),
    draft_purpose=st.sampled_from(_DRAFT_PURPOSE_POOL),
    draft_scope=st.lists(st.sampled_from(_DRAFT_SCOPE_POOL), unique=True, min_size=0, max_size=2),
    draft_price=st.integers(min_value=1, max_value=700_000_000),
    draft_expiry=st.integers(min_value=1, max_value=600),
    current_epoch=st.integers(min_value=0, max_value=520),
    target_audience=st.sampled_from(["aud:market", "aud:market:sub", "aud:foreign"]),
)
def test_narrowing_mandate_never_turns_deny_into_allow(
    keyring: GateKeyRing,
    child_actions: list[str],
    child_recipients: list[str],
    child_purposes: list[str],
    child_scopes: list[str],
    child_budget: int,
    child_fee: int,
    child_expiry: int,
    child_audience: str,
    draft_action: str,
    draft_recipient: str,
    draft_purpose: str,
    draft_scope: list[str],
    draft_price: int,
    draft_expiry: int,
    current_epoch: int,
    target_audience: str,
) -> None:
    """Monotonicity: narrowing a mandate with a real signed child never turns DENY into ALLOW."""
    terms, term_cid = make_terms(
        price=str(draft_price),
        holds=[
            {
                "hold_id": "hold-prop",
                "amount": str(draft_price),
                "release_rule_digest": EXECUTION_DOMAIN,
                "max_hold_epochs": "24",
            }
        ],
    )
    draft = make_draft(
        action_kind=draft_action,
        purpose=draft_purpose,
        data_scope=draft_scope,
        recipient_authority_id=draft_recipient,
        term_cid=term_cid,
        expires_at=str(draft_expiry),
    )
    pinned = {
        term_cid: PinnedTermsEntry(terms=terms, expires_at=550, payee_account_id=draft_recipient)
    }
    effect = make_effect_for_draft(draft, terms=terms, transfer_amount=draft_price)

    parent_snap = make_snapshot(
        keyring,
        current_epoch=current_epoch,
        audience=target_audience,
        mandate_chain=(keyring.root_mandate_standard,),
        pinned_terms=pinned,
        proposed_effect=effect,
    )
    parent_eval = evaluate(draft, parent_snap)

    child_body = build_child_mandate(
        keyring.root_mandate_standard.body,
        mandate_id="child-prop",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        audience=child_audience,
        allowed_actions=child_actions,
        recipient_rules=child_recipients,
        purpose_rules=child_purposes,
        data_scope=child_scopes,
        per_asset_limits={FIXTURE_ASSET_ID: child_budget},
        fee_limits={FIXTURE_ASSET_ID: child_fee},
        expires_at=child_expiry,
        depth_remaining=1,
    )
    ctx = build_mandate_signed_context(
        child_body,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id="delegate-main",
        operation_id="op-prop-child",
        nonce=NONCE_2,
        not_before="0",
        expires_at=child_body["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    sig = sign_context_block(
        ctx=ctx,
        suite_id=SUITE_SLH_DSA_128F,
        key_id=keyring.delegate_key_id,
        secret_key=keyring.delegate_kp.secret_key,
    )
    child_snap = make_snapshot(
        keyring,
        current_epoch=current_epoch,
        audience=target_audience,
        mandate_chain=(keyring.root_mandate_standard, SignedMandate(body=child_body, signature=sig)),
        pinned_terms=pinned,
        proposed_effect=effect,
    )
    child_eval = evaluate(draft, child_snap)

    if parent_eval.decision is Decision.DENY:
        assert child_eval.decision is not Decision.ALLOW


@settings(
    max_examples=20,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    action=st.sampled_from(_DRAFT_ACTION_POOL),
    recipient=st.sampled_from(_DRAFT_RECIPIENT_POOL),
    purpose=st.sampled_from(_DRAFT_PURPOSE_POOL),
    price=st.integers(min_value=1, max_value=700_000_000),
    epoch=st.integers(min_value=0, max_value=520),
)
def test_same_inputs_give_byte_identical_decision_bytes(
    keyring: GateKeyRing,
    action: str,
    recipient: str,
    purpose: str,
    price: int,
    epoch: int,
) -> None:
    """Determinism: calling evaluate twice with identical inputs yields byte-identical decision bytes."""
    terms, term_cid = make_terms(
        price=str(price),
        holds=[
            {
                "hold_id": "hold-det",
                "amount": str(price),
                "release_rule_digest": EXECUTION_DOMAIN,
                "max_hold_epochs": "24",
            }
        ],
    )
    draft = make_draft(
        action_kind=action,
        purpose=purpose,
        recipient_authority_id=recipient,
        term_cid=term_cid,
    )
    snap = make_snapshot(
        keyring,
        current_epoch=epoch,
        pinned_terms={
            term_cid: PinnedTermsEntry(terms=terms, expires_at=450, payee_account_id=recipient)
        },
        proposed_effect=make_effect_for_draft(draft, terms=terms, transfer_amount=price),
    )
    first = evaluate(copy.deepcopy(draft), snap)
    second = evaluate(copy.deepcopy(draft), snap)

    assert first.decision_bytes == second.decision_bytes
    assert first.signed_context_bytes == second.signed_context_bytes
    assert first.budget_reservation == second.budget_reservation


_OPAQUE_LEAF = st.one_of(
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 _-", max_size=24),
    st.integers(min_value=-1000, max_value=1000),
    st.booleans(),
    st.none(),
)
_OPAQUE_BODY = st.dictionaries(
    keys=st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=1, max_size=12),
    values=st.one_of(
        _OPAQUE_LEAF,
        st.lists(_OPAQUE_LEAF, max_size=4),
    ),
    min_size=0,
    max_size=6,
)


@settings(
    max_examples=20,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    mutation_kind=st.sampled_from(["empty", "other_domain", "delete_key", "permute_labels", "random"]),
    random_body=_OPAQUE_BODY,
)
def test_app_terms_mutation_changes_only_term_cid(
    keyring: GateKeyRing,
    mutation_kind: str,
    random_body: dict[str, Any],
) -> None:
    """Boundary rule 6: mutating app_terms changes term_cid and nothing else about the gate decision."""
    base_body = {
        "title": "Primary domain record",
        "labels": ["alpha", "beta", "gamma"],
        "notes": "opaque text ignored by protocol",
        "count": 3,
    }
    base_terms, base_cid = make_terms(app_body=base_body)

    if mutation_kind == "empty":
        mutated_body: dict[str, Any] = {}
    elif mutation_kind == "other_domain":
        mutated_body = {
            "vessel_code": "V-42",
            "berth_labels": ["dock-north", "dock-east"],
            "manifest_note": "completely different domain body",
        }
    elif mutation_kind == "delete_key":
        mutated_body = {k: v for k, v in base_body.items() if k != "notes"}
    elif mutation_kind == "permute_labels":
        mutated_body = dict(base_body)
        mutated_body["labels"] = list(reversed(base_body["labels"]))
    else:
        mutated_body = random_body if random_body != base_body else {"different": True}

    mut_terms, mut_cid = make_terms(app_body=mutated_body)
    assert mut_cid != base_cid

    base_draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=base_cid)
    mut_draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=mut_cid)

    base_snap = make_snapshot(
        keyring,
        pinned_terms={
            base_cid: PinnedTermsEntry(
                terms=base_terms,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-provider",
            )
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=base_terms, audience="ledger"),
    )
    mut_snap = make_snapshot(
        keyring,
        pinned_terms={
            mut_cid: PinnedTermsEntry(
                terms=mut_terms,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-provider",
            )
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=mut_terms, audience="ledger"),
    )

    base_ev = evaluate(base_draft, base_snap)
    mut_ev = evaluate(mut_draft, mut_snap)

    assert base_ev.effective_term_cid != mut_ev.effective_term_cid
    assert base_ev.decision is mut_ev.decision is Decision.ALLOW
    assert base_ev.sub_state is mut_ev.sub_state
    assert base_ev.reason_codes == mut_ev.reason_codes
    assert base_ev.budget_reservation is not None and mut_ev.budget_reservation is not None
    assert base_ev.budget_reservation.key == mut_ev.budget_reservation.key
    assert base_ev.budget_reservation.operation_id == mut_ev.budget_reservation.operation_id
    assert base_ev.budget_reservation.amount == mut_ev.budget_reservation.amount
    assert base_ev.budget_reservation.fee_amount == mut_ev.budget_reservation.fee_amount
    assert base_ev.budget_reservation.term_cid == base_cid
    assert mut_ev.budget_reservation.term_cid == mut_cid
    assert base_ev.decision_record["stage"] == mut_ev.decision_record["stage"]
    assert base_ev.decision_record["operation_id"] == mut_ev.decision_record["operation_id"]

    # Every signed_context field except payload_digest (which commits to term_cid) is identical
    assert base_ev.signed_context is not None and mut_ev.signed_context is not None
    for field_name in base_ev.signed_context:
        if field_name != "payload_digest":
            assert base_ev.signed_context[field_name] == mut_ev.signed_context[field_name]
