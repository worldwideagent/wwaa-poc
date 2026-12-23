"""An admitted fault: the limit speaks for the owner as far as it reaches, beyond it only the owner does."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    BudgetKey,
    BudgetLedger,
    BudgetReservation,
    GateEvaluation,
    OwnerActionApproval,
    PinnedTermsEntry,
    ProposedEffect,
    action_approval_record,
    evaluate,
    recheck_gated_send,
    reserve,
)
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import Decision, ReasonCode, SubState
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose

from tests.protocol.gate.helpers import (
    EXECUTION_DOMAIN,
    GateKeyRing,
    make_draft,
    make_effect_for_draft,
    make_snapshot,
    make_terms,
    sign_context_block,
)

pytestmark = [pytest.mark.broker]

LIMIT = 150_000_000
SELLER, BUYER = "acct-owner", "acct-provider"
TERMS, TERM_CID = make_terms()


def disposition(cost: int, **changes: Any) -> dict[str, Any]:
    return validate("dispute.disposition", {
        "schema": "wwaa-poc/dispute.disposition/1",
        "case_id": "case-fault",
        "term_cid": TERM_CID,
        "hold_id": "hold-secondary",
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": 6,
        "held_amount": "100000000",
        "claimant_authority_id": BUYER,
        "respondent_authority_id": SELLER,
        "awards": [],
        "case_cost": "0",
        "release_amount": "100000000",
        "basis_digest": TERMS["dispute_policy_digest"],
        "fault_authority_id": SELLER,
        "max_fault_cost": str(cost),
        **changes,
    })


def used(amount: int) -> BudgetLedger:
    """Return a budget of which something else has already taken ``amount``."""
    key = BudgetKey(principal_id=SELLER, budget_authority_id="budget-small-1", asset_id=FIXTURE_ASSET_ID)
    taken = BudgetReservation(
        reservation_id="res:other", key=key, operation_id="op-other", amount=amount, fee_amount=0, term_cid=None
    )
    return reserve(BudgetLedger.empty(), taken, LIMIT) if amount else BudgetLedger.empty()


@pytest.fixture()
def decide(keyring: GateKeyRing) -> Callable[..., GateEvaluation]:
    def run(cost: int, *, seller: str = SELLER, proposal_id: str = "admit", **snapshot: Any) -> GateEvaluation:
        payer = seller == BUYER
        parties = {"claimant_authority_id": SELLER, "respondent_authority_id": BUYER, "fault_authority_id": BUYER}
        record = disposition(cost, **(parties if payer else {}))
        draft = make_draft(
            action_kind=ActionKind.DISPUTE_SUBMIT.value,
            term_cid=TERM_CID,
            in_reply_to=TERM_CID,
            extra_params={"hold_id": "hold-secondary", "fault_authority_id": seller},
            proposal_id=proposal_id,
        )
        pinned = {
            TERM_CID: PinnedTermsEntry(
                terms=TERMS, expires_at=None, carry_amount=402_792, payee_account_id=seller
            )
        }
        settings: dict[str, Any] = {"counterparty_expires_at": 40, "endpoint_binding": "node-1", **snapshot}
        return evaluate(
            draft,
            make_snapshot(
                keyring,
                mandate_chain=(keyring.root_mandate_small_zero_val,),
                pinned_terms=pinned,
                **settings,
            ),
            proposed_effect=ProposedEffect("dispute.disposition", record, "ledger"),
        )

    return run


def approve(keyring: GateKeyRing, intent: dict[str, Any], *, key: str = "cold", **changes: Any) -> OwnerActionApproval:
    """Sign the approval of ``intent`` as the owner's console does; ``changes`` spoil one part of it."""
    record = validate("spine.owner_approval", {
        **action_approval_record(intent), **{k: v for k, v in changes.items() if k in action_approval_record(intent)}
    })
    suite = SUITE_SLH_DSA_128F if key == "delegate" else SUITE_SLH_DSA_128S
    pair, key_id = {
        "cold": (keyring.cold_kp, keyring.cold_key_id),
        "other": (keyring.other_cold_kp, keyring.other_cold_key_id),
        "delegate": (keyring.delegate_kp, keyring.delegate_key_id),
    }[key]
    ctx = {
        "schema": "wwaa-poc/signed.context/1",
        "protocol_id": "wwaa-poc",
        "profile_version": "1",
        "suite_id": suite,
        "execution_domain_digest": changes.get("domain", EXECUTION_DOMAIN),
        "account_id": changes.get("ctx_account", record["account_id"]),
        "policy_epoch": changes.get("policy_epoch", "1"),
        "authority_id": record["account_id"],
        "purpose": changes.get("purpose", SignPurpose.APPROVAL.value),
        "audience": changes.get("ctx_audience", record["node_id"]),
        "operation_id": "approval-1",
        "nonce": "ab" * 32,
        "validity_and_fence": {
            "not_before": "10", "expires_at": changes.get("ctx_expires", record["expires_at"]), "writer_fence": None,
        },
        "keyset_commitment": keyring.keyset_e1_commitment,
        "payload_digest": digest_text(record_digest("spine.owner_approval", record)),
    }
    return OwnerActionApproval(
        record, sign_context_block(ctx=ctx, suite_id=suite, key_id=key_id, secret_key=pair.secret_key)
    )


def recheck(keyring: GateKeyRing, given: GateEvaluation, **changes: Any) -> list[ReasonCode]:
    """Run the isolated signer's check of what the gate allowed."""
    approval = given.owner_approval
    request: dict[str, Any] = {
        "signed_context": given.signed_context,
        "payload_type": given.effect_payload_type,
        "payload": given.effect_payload,
        "action_intent": given.action_intent,
        "authorization": given.authorization,
        "mandate_chain": given.verified_mandate_chain,
        "public_keys": keyring.account_state_e1.keys,
        "cold_root_key_id": keyring.cold_key_id,
        "signer_delegate_key_id": keyring.delegate_key_id,
        "signer_policy_epoch": 1,
        "delegate_bindings": keyring.account_state_e1.delegate_bindings,
        "ledger_issuer": "ledger",
        "owner_approval": None if approval is None else approval.record,
        "owner_approval_signature": None if approval is None else approval.signature,
    }
    return recheck_gated_send(**{**request, **changes})


@pytest.mark.parametrize(("taken", "cost"), [(0, 0), (0, LIMIT), (50, LIMIT - 50), (LIMIT, 0)])
def test_a_cost_within_the_limit_needs_no_owner(
    keyring: GateKeyRing, decide: Callable[..., GateEvaluation], taken: int, cost: int
) -> None:
    allowed = decide(cost, budget_ledger=used(taken))
    assert allowed.decision is Decision.ALLOW, allowed.reason_codes
    assert allowed.action_intent["all_in_asset_limits"] == [{"asset_id": FIXTURE_ASSET_ID, "max_amount": str(cost)}]
    assert allowed.authorization["binding_kind"] == "MANDATE"
    # The most it can cost is taken from the limit at once, so nothing else can use it meanwhile.
    assert (allowed.budget_reservation.amount if allowed.budget_reservation else 0) == cost
    # The intent ends with the other party's signature, although the draft would last longer.
    assert allowed.action_intent["expires_at"] == "40"
    assert recheck(keyring, allowed) == []


@pytest.mark.parametrize(("taken", "cost"), [(0, LIMIT + 1), (50, LIMIT - 49), (LIMIT, 1)])
def test_one_unit_beyond_the_limit_asks_the_owner(
    keyring: GateKeyRing, decide: Callable[..., GateEvaluation], taken: int, cost: int
) -> None:
    asked = decide(cost, budget_ledger=used(taken))
    assert (asked.decision, asked.sub_state) == (Decision.INDETERMINATE, SubState.NEEDS_APPROVAL)
    assert asked.reason_codes == (ReasonCode.APPROVAL_REQUIRED,)
    assert (asked.signed_context, asked.authorization, asked.budget_reservation) == (None, None, None)
    assert asked.approval_payload == disposition(cost)
    # Asking again gives the same question.
    assert decide(cost, budget_ledger=used(taken), current_epoch=12).approval_intent == asked.approval_intent

    approval = approve(keyring, asked.approval_intent)
    # What else happens to the limit between the owner's answer and the booking does not matter,
    # not even if the limit would be enough by then: one action has one basis.
    for later in (0, LIMIT // 2, LIMIT):
        allowed = decide(cost, budget_ledger=used(later), owner_approvals=(approval,))
        assert allowed.decision is Decision.ALLOW, allowed.reason_codes
        assert allowed.authorization["binding_kind"] == "APPROVAL"
        assert allowed.budget_reservation is None
        assert recheck(keyring, allowed) == []


def test_the_party_that_is_not_at_fault_is_charged_nothing(
    keyring: GateKeyRing, decide: Callable[..., GateEvaluation]
) -> None:
    allowed = decide(LIMIT * 9, seller=BUYER, budget_ledger=used(LIMIT))
    assert allowed.decision is Decision.ALLOW, allowed.reason_codes
    assert allowed.action_intent["all_in_asset_limits"] == [] and allowed.budget_reservation is None
    assert recheck(keyring, allowed) == []


def test_the_owners_no_is_final_and_ends_the_agents_own_say(
    keyring: GateKeyRing, decide: Callable[..., GateEvaluation]
) -> None:
    refused = decide(1, owner_refused=True)
    assert (refused.decision, refused.reason_codes) == (Decision.DENY, (ReasonCode.GRANT_RESTRICTED,))
    # Another finding on the same hold goes to the owner even when the limit would cover it.
    asked = decide(1, owner_decides=True)
    assert asked.reason_codes == (ReasonCode.APPROVAL_REQUIRED,)
    allowed = decide(1, owner_decides=True, owner_approvals=(approve(keyring, asked.approval_intent),))
    assert allowed.decision is Decision.ALLOW and allowed.authorization["binding_kind"] == "APPROVAL"


def test_no_approval_lifts_a_refusal(keyring: GateKeyRing, decide: Callable[..., GateEvaluation]) -> None:
    """A slice above the action cap, or a counterparty signature that has run out, is refused and not asked."""
    cap = {"per_action_limits": {
        keyring_digest(keyring): {(ActionKind.DISPUTE_SUBMIT.value, FIXTURE_ASSET_ID): 99_999_999}
    }}
    for settings, reason in (
        (cap, ReasonCode.BUDGET_EXCEEDED),
        ({"counterparty_expires_at": 10}, ReasonCode.VALIDITY_EXPIRED),
    ):
        denied = decide(LIMIT + 1, **settings)
        assert (denied.decision, denied.approval_intent) == (Decision.DENY, None)
        assert denied.reason_codes == (reason,)
    assert decide(LIMIT + 1, counterparty_expires_at=11).sub_state is SubState.NEEDS_APPROVAL


def keyring_digest(keyring: GateKeyRing) -> str:
    return digest_text(record_digest("auth.mandate", keyring.root_mandate_small_zero_val.body))


SPOILED: dict[str, dict[str, Any]] = {
    "another intent": {"subject_digest": "s512:" + "0" * 128},
    "another kind": {"kind": "PROMOTION_APPROVAL"},
    "another account": {"account_id": BUYER},
    "another node": {"node_id": "node-2"},
    "a longer life": {"expires_at": "41"},
    "another cold root": {"key": "other"},
    "the agent's own key": {"key": "delegate"},
    "a former policy epoch": {"policy_epoch": "0"},
    "another chain": {"domain": "s512:" + "1" * 128},
    "another purpose": {"purpose": SignPurpose.POLICY_ACK.value},
    "a context for another node": {"ctx_audience": "node-2"},
    "a context for another account": {"ctx_account": BUYER},
    "a context that lasts longer": {"ctx_expires": "41"},
}


@pytest.mark.parametrize("name", SPOILED)
def test_only_the_owners_approval_of_exactly_this_action_counts(
    keyring: GateKeyRing, decide: Callable[..., GateEvaluation], name: str
) -> None:
    """The gate asks again, and the signer refuses even if a gate had let it pass."""
    asked = decide(LIMIT + 1)
    good = approve(keyring, asked.approval_intent)
    bad = approve(keyring, asked.approval_intent, **SPOILED[name])
    assert decide(LIMIT + 1, owner_approvals=(bad,)).reason_codes == (ReasonCode.APPROVAL_REQUIRED,)
    # Beside the right one it does no harm, whichever comes first.
    for given in ((good,), (bad, good), (good, bad)):
        allowed = decide(LIMIT + 1, owner_approvals=given)
        assert allowed.owner_approval is good
        assert recheck(keyring, allowed) == []
    assert recheck(
        keyring, allowed, owner_approval=bad.record, owner_approval_signature=bad.signature,
        authorization={**allowed.authorization, "binding_digest": bad.digest},
    )


def test_the_signer_takes_nothing_on_trust(keyring: GateKeyRing, decide: Callable[..., GateEvaluation]) -> None:
    asked = decide(LIMIT + 1)
    approval = approve(keyring, asked.approval_intent)
    allowed = decide(LIMIT + 1, owner_approvals=(approval,))
    mandate = {
        "authorization": {
            **allowed.authorization, "binding_kind": "MANDATE", "binding_digest": keyring_digest(keyring)
        },
    }
    none = {"owner_approval": None, "owner_approval_signature": None}
    # Above the limit without an approval, an approval left out, one given beside a mandate, a wrong binding.
    assert ReasonCode.APPROVAL_REQUIRED in recheck(keyring, allowed, **mandate, **none)
    assert ReasonCode.APPROVAL_REQUIRED in recheck(keyring, allowed, **none)
    assert ReasonCode.UNTYPED_PROPOSAL in recheck(keyring, allowed, **mandate)
    assert recheck(
        keyring, allowed, authorization={**allowed.authorization, "binding_digest": keyring_digest(keyring)}
    )
    # Another draft for the same finding needs its own approval.
    other = decide(LIMIT + 1, proposal_id="admit-again", owner_approvals=(approval,))
    assert other.reason_codes == (ReasonCode.APPROVAL_REQUIRED,)

    # An intent that tells the owner less than the record costs is not signed, on either way.
    for cost, given in ((LIMIT + 1, {"owner_approvals": (approval,)}), (LIMIT, {})):
        good = decide(cost, **given)
        for told in ([], [{"asset_id": FIXTURE_ASSET_ID, "max_amount": str(cost - 1)}]):
            intent = {**good.action_intent, "all_in_asset_limits": told}
            assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in recheck(keyring, good, action_intent=intent)


def test_the_signer_signs_no_breach_refund(keyring: GateKeyRing) -> None:
    """It admits the seller's fault as well, without a highest cost that an owner could read."""
    draft = make_draft(
        action_kind=ActionKind.HOLD_RELEASE.value, term_cid=TERM_CID, extra_params={"hold_id": "hold-secondary"}
    )
    pinned = PinnedTermsEntry(terms=TERMS, expires_at=None, carry_amount=402_792, payee_account_id=BUYER)
    released = evaluate(
        draft,
        make_snapshot(
            keyring, mandate_chain=(keyring.root_mandate_small_zero_val,), pinned_terms={TERM_CID: pinned}
        ),
        proposed_effect=make_effect_for_draft(draft, terms=TERMS, carry_amount=402_792),
    )
    assert released.decision is Decision.ALLOW, released.reason_codes
    assert recheck(keyring, released) == []
    refund = {**released.effect_payload, "op": "HOLD_REFUND_BREACH"}
    assert ReasonCode.ACTION_NOT_IN_MANDATE in recheck(keyring, released, payload=refund)
