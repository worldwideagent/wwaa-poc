"""Both nodes must name the seller's fault. Ledger: a fresh InProcessLedger with three validators."""

from __future__ import annotations

from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import parse_amount
from wwaa_core.demurrage_q64 import value_at
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.types import record_digest, validate
from wwaa_core.vouch.holds import dispose_slice, freeze_slice, open_hold
from wwaa_services.agent_node.api_contract import (
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
)
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.runtime import disputes

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster
from tests.protocol.node.test_r5_ruling19_events_spine import (
    _setup_open_act1_holds,
    _sign_real_envelope_with_delegate,
)

HOLD, PRINCIPAL, FROZEN = "hold-act1-secondary", 100_000_000, 40_000_000


def _allow_disputes(cluster: NodeTestCluster) -> None:
    for node, other in ((cluster.sam, "alex"), (cluster.alex, "sam")):
        request = node.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.DISPUTE_SUBMIT],
                recipient_rules=[other],
                purpose_rules=["poc:dispute"],
                data_scope=["poc:dispute"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount=str(PRINCIPAL))],
                fee_limits=[],
                window_epochs="240",
                expires_at="240",
            ),
            idempotency_key=f"dispute-mandate-{node.account_id}",
        )
        cluster.approve_via_owner_console(node, request.approval.approval_request_digest)


def test_the_payers_loss_is_restored_only_when_both_sides_name_the_fault(
    fresh_real_cluster: NodeTestCluster,
) -> None:
    cluster = fresh_real_cluster
    pinned = _setup_open_act1_holds(cluster, suffix="fault")
    _allow_disputes(cluster)

    def draft(node: Any, name: str, *, reply: bool = True, **fault: str) -> Any:
        return node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=name,
                action_kind=ActionKind.DISPUTE_SUBMIT,
                recipient_authority_id="alex" if node is cluster.sam else "sam",
                purpose="poc:dispute",
                data_scope=["poc:dispute"],
                proposed_params=DraftProposedParams(
                    term_cid=pinned.term_cid,
                    in_reply_to=pinned.term_cid if reply else None,
                    hold_id=HOLD,
                    amount=str(FROZEN),
                    **fault,
                ),
                expires_at="200",
            ),
            idempotency_key=name,
        )

    def hold() -> Any:
        return cluster.sam.engine.ledger.get_ledger_hold(HOLD)

    def refuse(node: Any, name: str, **fields: Any) -> None:
        """The node builds no record for such a draft, so the gate has nothing to compare."""
        denied = draft(node, name, **fields)
        assert denied.decision is Decision.DENY and denied.signer_invoked is False
        assert denied.reason_codes == [ReasonCode.UNTYPED_PROPOSAL]

    # A claim alone proves nothing: the first message of a dispute cannot name a fault.
    refuse(cluster.sam, "claim-with-fault", reply=False, fault_authority_id="alex")
    assert draft(cluster.sam, "claim", reply=False).stage is Stage.CONFIRMED
    assert [frozen.amount for frozen in hold().frozen_slices] == [str(FROZEN)]

    cluster.advance_clock(72)
    # Nobody signs a fault of the payer, whoever asks for it.
    refuse(cluster.sam, "own-fault", fault_authority_id="sam")

    proposal = draft(cluster.sam, "propose", fault_authority_id="alex")
    assert (proposal.decision, proposal.signer_invoked) == (Decision.ALLOW, True)
    told = [ev.payload for ev in cluster.alex.app_client.get_events(limit=200).events]
    named = {"disposition_digest": told[-1]["disposition_digest"]}
    refuse(cluster.alex, "blame-payer", fault_authority_id="sam", **named)
    # Alex does not agree to a fault by accepting something else than what Sam signed.
    refuse(cluster.alex, "accept-without-fault", **named)
    assert hold().frozen_slices

    assert draft(cluster.alex, "accept", fault_authority_id="alex", **named).stage is Stage.CONFIRMED
    opened = open_hold(PRINCIPAL, 0, 168, claim_window=24).hold
    expected = dispose_slice(
        freeze_slice(opened, FROZEN), 72, payer_principal=FROZEN, payee_principal=0, payee_at_fault=True
    )
    left = hold()
    assert expected.restitution > 0 and (left.state, left.frozen_slices) == ("OPEN", [])
    assert parse_amount(left.booked) == expected.hold.account.booked
    entries = cluster.sam.engine.ledger.get_ledger_journal(limit=200).entries
    (disposed,) = [row.transaction for row in entries if row.transaction["op"] == "HOLD_DISPOSE"]
    paid = {(p["account_ref"], p["direction"]): parse_amount(p["amount"]) for p in disposed["postings"]}
    assert paid["spendable:sam", "CREDIT"] == FROZEN + expected.restitution

    # The rest goes back at the limit. The node adds up both payouts, with what the lien restored.
    cluster.advance_clock(96)
    cluster.sam.app_client.list_holds()
    told = [ev.payload for ev in cluster.sam.app_client.get_events(limit=200).events if ev.kind == "hold.updated"]
    closed = next(payload for payload in reversed(told) if payload["hold_id"] == HOLD)
    rest = value_at(expected.hold.account, 168)
    assert closed["state"] == "RELEASED"
    assert parse_amount(closed["returned"]) == FROZEN + expected.restitution + rest
    assert parse_amount(closed["demurrage"]) == opened.account.booked - FROZEN - expected.restitution - rest


def test_a_node_does_not_keep_a_proposal_that_names_the_payer(
    cluster: NodeTestCluster, crypto_cluster: SessionCryptoCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ledger: FakeLedgerSequencer. The payee's node refuses it at the border and takes the right one."""
    # This ledger freezes nothing, so there is no amount to check. test_ask_the_owner.py does that.
    monkeypatch.setattr(disputes, "_right_cost", lambda *_: True)
    pinned = _setup_open_act1_holds(cluster, suffix="fault-border")
    body = {
        "schema": "wwaa-poc/dispute.disposition/1",
        "case_id": "case-fault",
        "term_cid": pinned.term_cid,
        "hold_id": HOLD,
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": 6,
        "held_amount": str(FROZEN),
        "claimant_authority_id": "sam",
        "respondent_authority_id": "alex",
        "awards": [],
        "case_cost": "0",
        "release_amount": str(FROZEN),
        "basis_digest": pinned.protocol_terms.dispute_policy_digest,
    }

    def send(fault: str) -> str:
        payload = validate("dispute.disposition", {**body, "fault_authority_id": fault, "max_fault_cost": "7"})
        cluster.alex.border_client.post_consultations(
            _sign_real_envelope_with_delegate(
                cluster,
                signer_handle=crypto_cluster.signers["sam-signer"],
                account_id="sam",
                env_type="dispute.disposition",
                payload=payload,
                audience=cluster.genesis.ledger_issuer(),
            )
        )
        return digest_text(record_digest("dispute.disposition", payload))

    def kept() -> list[str]:
        rows = cluster.alex.engine.store._conn.execute("SELECT key FROM node_meta WHERE key LIKE 'disposition:%'")
        return [row[0] for row in rows]

    with pytest.raises(ServiceClientError) as refused:
        send("sam")
    assert ReasonCode.PRINCIPAL_MISMATCH in refused.value.reason_codes
    assert kept() == []
    name = send("alex")
    assert kept() == [f"disposition:{pinned.term_cid}:{name}"]
