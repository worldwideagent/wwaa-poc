"""An action that the owner approves on the console is approved on the node, and only that action.

The console signs a ``spine.owner_approval`` that names the digest of the intent. The
node kept the intent's own digest and compared the two, so it refused every approval
of an action. Nothing here is signed by hand: the owner's console, the cold device and
the node are the real ones.
"""

from __future__ import annotations

import base64

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import action_intent_digest_with_effect
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import ReasonCode
from wwaa_core.types import validate
from wwaa_services.agent_node.border_contract import ServiceProblemError
from wwaa_services.agent_node.mesh_contract import OwnerApprovalSubmission

from tests.protocol.node.conftest import NodeTestCluster


def ask(cluster: NodeTestCluster, name: str, amount: str) -> str:
    """Put one action before Sam's owner. Return the digest of the request."""
    digest = "s512:" + "a4" * 64
    intent = validate("action_intent", {
        "schema": "wwaa-poc/action_intent/1",
        "client_profile": "WWAAA-CLIENT/1.0",
        "original_operation_id": name,
        "principal_id": "sam",
        "delegate_id": "delegate-sam",
        "recipient_authority_id": "alex",
        "endpoint_binding": "sam-node",
        "action_kind": ActionKind.PAY_HOLD.value,
        "purpose": "poc:commerce",
        "data_scope_digest": digest,
        "payload_digest": digest,
        "procedure_digest": None,
        "runtime_profile_digest": None,
        "execution_params_digest": digest,
        "term_cid": digest,
        "prior_binding_digest": None,
        "all_in_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": amount}],
        "source_manifest_digest": digest,
        "audience": "alex",
        "nonce": "ab" * 16,
        "expires_at": "100",
    })
    request = action_intent_digest_with_effect(intent)
    cluster.sam.engine.store.save_approval_request(
        approval_request_digest=request,
        kind="ACTION_APPROVAL",
        subject_digest=request,
        status="PENDING",
        expires_at="100",
        card={
            "operation_id": name,
            "policy_epoch": "0",
            "action": {
                "action_kind": "PAY_HOLD",
                "recipient_authority_id": "alex",
                "term_cid": digest,
                "all_in_asset_limits": [{**row, "exponent": 6} for row in intent["all_in_asset_limits"]],
                "expires_at": "100",
            },
        },
        canonical_payload_b64=base64.b64encode(dumps(intent)).decode("ascii"),
        canonical_payload_digest=request,
        epoch=0,
    )
    return request


def test_what_the_owner_signs_on_the_console_counts_on_the_node(cluster: NodeTestCluster) -> None:
    store = cluster.sam.engine.store
    cheap, dear = ask(cluster, "op-cheap", "7"), ask(cluster, "op-dear", "700")
    signatures = cluster.cold_root_signatures("sam")
    cluster.approve_via_owner_console(cluster.sam, cheap)
    signed = store.get_approval(cheap)
    assert signed["status"] == "APPROVED" and cluster.cold_root_signatures("sam") == signatures + 1
    assert signed["signed_record"]["subject_digest"] == cheap

    # The owner's signature is genuine, but it is one for the cheap action.
    for record in (signed["signed_record"], {**signed["signed_record"], "subject_digest": dear}):
        with pytest.raises(ServiceProblemError) as refused:
            cluster.sam.engine.approvals.submit_owner_approval(
                OwnerApprovalSubmission(
                    approval_request_digest=dear,
                    kind="ACTION_APPROVAL",
                    outcome="APPROVED",
                    signed_record_type="spine.owner_approval",
                    signed_record=record,
                    signature=signed["signature"],
                ),
                idempotency_key="take-over-" + record["subject_digest"][5:15],
            )
        assert refused.value.reason_codes[0] in {
            ReasonCode.APPROVAL_REQUIRED, ReasonCode.PAYLOAD_DIGEST_MISMATCH, ReasonCode.EVIDENCE_SIGNATURE_INVALID
        }
        assert store.get_approval(dear)["status"] == "PENDING"
    cluster.approve_via_owner_console(cluster.sam, dear)
    assert store.get_approval(dear)["status"] == "APPROVED"
