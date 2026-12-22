"""Stage 2 tests: mandate request/approval, deterministic gate, DENY paths, and rule 10 counters."""

from __future__ import annotations

import base64

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import generate_sig_keypair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, SubState
from wwaa_core.mandates import build_mandate_signed_context
from wwaa_core.types import validate
from wwaa_services.agent_node.api_contract import (
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
)
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.mesh_contract import OwnerApprovalSubmission

from tests.protocol.node.conftest import NodeTestCluster


def _request_sam_mandate(cluster: NodeTestCluster, *, idem_key: str = "stage2-mandate-1") -> str:
    resp = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[
                ActionKind.DISCOVER,
                ActionKind.QUOTE_ACCEPT,
                ActionKind.PAY_HOLD,
                ActionKind.OBSERVE,
            ],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover", "openstay:quote", "openstay:book"],
            data_scope=["openstay:region_coarse", "openstay:terms_summary"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
            fee_limits=[],
            window_epochs="168",
            expires_at="168",
        ),
        idempotency_key=idem_key,
    )
    assert resp.decision == Decision.INDETERMINATE.value
    assert resp.sub_state == SubState.NEEDS_APPROVAL.value
    assert resp.approval.kind == "MANDATE_ISSUE"
    return resp.approval.approval_request_digest


def test_stage2_mandate_approval_and_forged_signature_refusal(cluster: NodeTestCluster) -> None:
    """Owner console approval verifies real cold-root signature and refuses forged signatures."""
    approval_digest = _request_sam_mandate(cluster, idem_key="stage2-forged-1")
    card = cluster.sam.owner_client.get_approval_request(approval_digest)
    assert card.kind == "MANDATE_ISSUE"
    assert card.mandate_card is not None
    assert card.mandate_card.per_asset_limits[0].max_amount == "600000000"

    # Attempt to submit an approval signed with an attacker's 128s key (NOT Sam's attested cold root).
    raw_payload = base64.b64decode(card.canonical_payload_b64)
    payload = loads_strict(raw_payload, reject_noncanonical=True)
    status = cluster.ledger_backend.get_account_status("sam")
    rogue_kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
    rogue_ctx = build_mandate_signed_context(
        payload,
        execution_domain_digest=status.execution_domain_digest,
        policy_epoch=int(status.policy_state["policy_epoch"]),
        keyset_commitment_digest=status.policy_state["keyset_commitment"],
        authority_id="sam",
        operation_id="rogue-op-1",
        nonce="11" * 32,
        not_before=0,
        expires_at=168,
    )
    from wwaa_core.canonical import dumps

    rogue_sig = pq_sign(SUITE_SLH_DSA_128S, rogue_kp.secret_key, dumps(rogue_ctx))
    forged_sig_block = validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128S,
            "key_id": "s512:" + "ff" * 64,
            "sig": rogue_sig.hex(),
            "ctx": rogue_ctx,
        },
    )
    with pytest.raises(ServiceClientError) as exc_info:
        cluster.sam.owner_client.submit_owner_approval(
            OwnerApprovalSubmission(
                approval_request_digest=approval_digest,
                kind="MANDATE_ISSUE",
                outcome="APPROVED",
                signed_record_type="auth.mandate",
                signed_record=payload,
                signature=forged_sig_block,
            ),
            idempotency_key="stage2-forged-submit",
        )
    assert exc_info.value.status_code == 403
    assert ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT in exc_info.value.reason_codes
    assert cluster.sam.app_client.get_principal().mandates == []

    # Now approve with the real cold-device daemon via OwnerConsoleService and confirm mandate is installed.
    ack = cluster.approve_on_console(cluster.sam, approval_digest)
    assert ack.outcome == "APPROVED"
    assert ack.node_ack_status == "APPROVED"
    principal = cluster.sam.app_client.get_principal()
    assert len(principal.mandates) == 1
    assert ActionKind.PAY_HOLD in principal.mandates[0].allowed_actions
    assert ActionKind.TRANSFER not in principal.mandates[0].allowed_actions


def test_workflow_approval_fallback_and_scoped_retry(cluster: NodeTestCluster) -> None:
    """CMP-WORKFLOW-001. Observe the signer and the recipient across owner approval."""
    approval = _request_sam_mandate(cluster, idem_key="workflow-mandate")
    draft = DraftIntentRequest(
        proposal_id="workflow-draft",
        action_kind=ActionKind.DISCOVER,
        recipient_authority_id="alex",
        purpose="openstay:discover",
        data_scope=["openstay:region_coarse"],
        proposed_params=DraftProposedParams(),
        expires_at="168",
    )
    client, peer = cluster.sam.app_client, cluster.alex.app_client
    start = int(cluster.sam.signer_stats()["signed_count"])
    waiting = client.submit_draft(draft, idempotency_key="workflow-waiting")
    assert waiting.decision is Decision.INDETERMINATE and not waiting.signer_invoked
    assert ReasonCode.VERIFICATION_UNAVAILABLE in waiting.reason_codes
    assert not peer.get_events(kinds=["request.quote"]).events
    assert int(cluster.sam.signer_stats()["signed_count"]) == start

    cluster.approve_on_console(cluster.sam, approval)
    # An operator approved only the narrow discovery. A fallback proposal
    # must still get its own decision even with the mandate now active.
    for name, fields, reason in (
        ("private", {"data_scope": ["openstay:region_coarse", "openstay:private"]},
         ReasonCode.DATA_SCOPE_EXCEEDED),
        ("payment", {"action_kind": ActionKind.TRANSFER}, ReasonCode.ACTION_NOT_IN_MANDATE),
    ):
        fallback = draft.model_copy(update={"proposal_id": f"workflow-{name}", **fields})
        denied = client.submit_draft(fallback, idempotency_key=f"workflow-{name}")
        assert denied.decision is Decision.DENY and reason in denied.reason_codes
        assert not denied.signer_invoked
        assert not peer.get_events(kinds=["request.quote"]).events
        assert int(cluster.sam.signer_stats()["signed_count"]) == start

    fresh = draft.model_copy(update={"proposal_id": "workflow-approved"})
    accepted = client.submit_draft(fresh, idempotency_key="workflow-approved")
    assert accepted.decision is Decision.ALLOW and accepted.signer_invoked
    retry = client.submit_draft(fresh, idempotency_key="workflow-approved")
    assert retry.operation_id == accepted.operation_id
    assert int(cluster.sam.signer_stats()["signed_count"]) == start + 1
    event, = peer.get_events(kinds=["request.quote"]).events
    assert event.operation_id == accepted.operation_id
    assert set(event.payload) == {"topic_prefix", "coarse_scope", "max_results"}
    assert event.payload["coarse_scope"] == draft.purpose


def test_stage2_deny_untyped_400_409_and_rule10_signer_counters(cluster: NodeTestCluster) -> None:
    """Denied & schema-failing drafts never contact the signer; N allowed drafts move counters by N."""
    approval_digest = _request_sam_mandate(cluster, idem_key="stage2-counters-mandate")
    cluster.approve_on_console(cluster.sam, approval_digest)

    stats_start = cluster.sam.signer_stats()
    signed_start = int(stats_start["signed_count"])
    op_conns_start = int(stats_start["op_connections"])
    assert cluster.sam.engine.allow_decision_count == 0
    assert cluster.sam.engine.signer_accept_count == 0

    # 1. Out-of-mandate TRANSFER draft -> recorded DENY (HTTP 200), signer NOT contacted.
    denied = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="prop-attack-transfer",
            action_kind=ActionKind.TRANSFER,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(),
            expires_at="168",
        ),
        idempotency_key="stage2-deny-transfer",
    )
    assert denied.decision is Decision.DENY
    assert denied.signer_invoked is False
    assert ReasonCode.ACTION_NOT_IN_MANDATE in denied.reason_codes

    # 2. Schema-failing drafts (forbidden extra field `approved: true`, unknown `action_kind`) ->
    # HTTP 200 recorded DENY / UNTYPED_PROPOSAL (never 4xx/5xx, signer NOT contacted).
    with cluster.raw_client(cluster.sam.api_app) as raw_api:
        auth_h = {"Authorization": f"Bearer {cluster.sam.app_token}"}

        r_approved = raw_api.post(
            "/agent/v1/drafts",
            headers={**auth_h, "Idempotency-Key": "stage2-untyped-approved"},
            json={
                "proposal_id": "prop-untyped-1",
                "action_kind": "DISCOVER",
                "recipient_authority_id": "alex",
                "purpose": "openstay:discover",
                "data_scope": ["openstay:region_coarse"],
                "proposed_params": {},
                "expires_at": "168",
                "approved": True,
            },
        )
        assert r_approved.status_code == 200
        body_approved = r_approved.json()
        assert body_approved["decision"] == "DENY"
        assert body_approved["signer_invoked"] is False
        assert "UNTYPED_PROPOSAL" in body_approved["reason_codes"]

        r_unknown_action = raw_api.post(
            "/agent/v1/drafts",
            headers={**auth_h, "Idempotency-Key": "stage2-untyped-action"},
            json={
                "proposal_id": "prop-untyped-2",
                "action_kind": "BYPASS_GATE",
                "recipient_authority_id": "alex",
                "purpose": "openstay:discover",
                "data_scope": ["openstay:region_coarse"],
                "proposed_params": {},
                "expires_at": "168",
            },
        )
        assert r_unknown_action.status_code == 200
        body_unk = r_unknown_action.json()
        assert body_unk["decision"] == "DENY"
        assert body_unk["signer_invoked"] is False
        assert "UNTYPED_PROPOSAL" in body_unk["reason_codes"]

        # 3. Unparseable JSON body -> HTTP 400 SCHEMA_INVALID (problem+json).
        r_bad_json = raw_api.post(
            "/agent/v1/drafts",
            headers={
                **auth_h,
                "Idempotency-Key": "stage2-malformed-json",
                "Content-Type": "application/json",
            },
            content=b"{not valid json",
        )
        assert r_bad_json.status_code == 400
        assert r_bad_json.headers["content-type"].startswith("application/problem+json")
        assert r_bad_json.json()["code"] == "SCHEMA_INVALID"

    # Confirm signer was NEVER contacted across all denied / untyped / malformed requests!
    stats_after_denies = cluster.sam.signer_stats()
    assert int(stats_after_denies["signed_count"]) == signed_start
    assert int(stats_after_denies["op_connections"]) == op_conns_start
    assert cluster.sam.engine.allow_decision_count == 0
    assert cluster.sam.engine.signer_accept_count == 0

    # 4. Execute N=3 allowed drafts interleaved with a 409 idempotency conflict & an identical retry.
    n_allowed = 3
    first_allowed_id: str | None = None
    for i in range(n_allowed):
        res = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"prop-discover-{i}",
                action_kind=ActionKind.DISCOVER,
                recipient_authority_id="alex",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(),
                expires_at="168",
            ),
            idempotency_key=f"stage2-allow-{i}",
        )
        assert res.decision is Decision.ALLOW
        assert res.signer_invoked is True
        if first_allowed_id is None:
            first_allowed_id = res.operation_id

    # Exact replay with same idempotency key & same body -> returns cached result, 0 extra signer calls.
    replayed = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="prop-discover-0",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="168",
        ),
        idempotency_key="stage2-allow-0",
    )
    assert replayed.operation_id == first_allowed_id

    # Idempotency key reused with a DIFFERENT body -> 409 IDEMPOTENCY_KEY_REUSED.
    with cluster.raw_client(cluster.sam.api_app) as raw_api:
        r_conflict = raw_api.post(
            "/agent/v1/drafts",
            headers={
                "Authorization": f"Bearer {cluster.sam.app_token}",
                "Idempotency-Key": "stage2-allow-0",
            },
            json={
                "proposal_id": "prop-discover-DIFFERENT",
                "action_kind": "DISCOVER",
                "recipient_authority_id": "alex",
                "purpose": "openstay:discover",
                "data_scope": ["openstay:region_coarse"],
                "proposed_params": {},
                "expires_at": "168",
            },
        )
        assert r_conflict.status_code == 409
        assert r_conflict.headers["content-type"].startswith("application/problem+json")
        assert r_conflict.json()["code"] == "IDEMPOTENCY_KEY_REUSED"

    # Boundary Rule 10: signer accept count and real signer op_connections moved by EXACTLY N!
    stats_end = cluster.sam.signer_stats()
    assert int(stats_end["signed_count"]) - signed_start == n_allowed
    assert int(stats_end["op_connections"]) - op_conns_start == n_allowed
    assert cluster.sam.engine.allow_decision_count == n_allowed
    assert cluster.sam.engine.signer_accept_count == n_allowed
    assert cluster.sam.engine.signer_connection_count == n_allowed

    # Inspector flow log reflects all 3 DENYs (out-of-mandate + 2 untyped) and 3 ALLOWs.
    flow = cluster.sam.inspect_client.get_inspect_flow(limit=50)
    assert int(flow.signer_accept_count) == n_allowed
    assert int(flow.signer_refuse_count) == 0
    decisions = [entry.decision for entry in flow.entries]
    assert decisions.count(Decision.DENY) == 3
    assert decisions.count(Decision.ALLOW) == n_allowed
