"""Real publication, owner console, isolated signers and SPINE promotion."""

from __future__ import annotations

import secrets

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, Stage
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    EpisodeIngestRequest,
    MandateRequestInput,
    PromotionProposalRequest,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.agent_node.mesh_contract import OwnerApprovalSubmission
from wwaa_services.agent_node.runtime.rights import lookup_publication

from tests.protocol.node.conftest import LocalApiError, NodeTestCluster


def _publish(cluster: NodeTestCluster) -> str:
    publisher = cluster._build_node(
        account_id="maya", node_id="maya-node", runtime_id="maya",
        signer=cluster.crypto.signers["maya-signer"], demo_hooks=False,
    )
    console = cluster.build_owner_console()
    try:
        publisher.engine.register_peer(
            account_id="alex", node_id="alex-node",
            base_url="http://alex-node:7000", transport=cluster.alex.mesh_transport,
        )
        console._owner_clients["maya-node"].close()
        console._owner_clients["maya-node"] = publisher.owner_client
        client = publisher.app_client
        request = client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.PUBLISH, ActionKind.ATTEST],
                recipient_rules=["alex"],
                purpose_rules=["rights:publish", "rights:attest"],
                data_scope=["app:opaque_terms"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="0")],
                window_epochs="168", expires_at="168",
            ),
            idempotency_key="publisher-mandate",
        )
        approval = request.approval.approval_request_digest
        console.approve_request(
            approval_request_digest=approval,
            approval_code=f"APPROVE-{secrets.token_hex(8)}",
            verified_card=console.fetch_verified_card(approval, expected_owner="maya"),
        )
        seed = client.query_memory(memory_class="PROCEDURES").revisions[0]
        schema = client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object"}), idempotency_key="pub-schema"
        )
        dispute = client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "dispute_policy", "id": "module-offer-v1"}),
            idempotency_key="pub-dispute",
        )
        terms = client.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput(
                    asset_id=FIXTURE_ASSET_ID, exponent=6, price="10000000",
                    completion_predicate_digest=seed.payload["procedure_digest"],
                    dispute_policy_digest=dispute.app_schema_cid,
                ),
                app_terms=AppTermsObject(app_schema_cid=schema.app_schema_cid, body={"title": "opaque"}),
            ),
            idempotency_key="pub-terms",
        )
        preview = client._req("GET", "/agent/v1/royalty-policies/" + seed.payload["procedure_digest"])
        assert preview["bom_revision_digest"] == seed.payload["procedure"]["bom_revision_digest"]
        assert [row["per_use_amount"] for row in preview["fee_split"]] == ["7000000", "2800000", "200000"]
        for kind in ("rights.grant", "rights.license", "royalty_policy"):
            draft = DraftIntentRequest(
                proposal_id="publish-" + kind, action_kind=ActionKind.PUBLISH,
                recipient_authority_id="alex", purpose="rights:publish", data_scope=["app:opaque_terms"],
                proposed_params=DraftProposedParams(term_cid=terms.term_cid, registration=kind), expires_at="168",
            )
            registered = client.submit_draft(draft, idempotency_key=draft.proposal_id)
            assert registered.stage is Stage.CONFIRMED, (kind, registered.reason_codes, registered.signer_invoked)
            assert registered.signer_invoked
            assert client.submit_draft(draft, idempotency_key=draft.proposal_id) == registered
        record = cluster.ledger_client.get_rights_record(preview["royalty_policy_digest"])
        assert record.account_id == "maya"
        assert record.body["license_digest"] == preview["license_digest"]
        sent = client.submit_draft(
            DraftIntentRequest(
                proposal_id="pub-proposal", action_kind=ActionKind.PUBLISH,
                recipient_authority_id="alex", purpose="rights:publish", data_scope=["app:opaque_terms"],
                proposed_params=DraftProposedParams(term_cid=terms.term_cid), expires_at="168",
            ),
            idempotency_key="pub-draft",
        )
        assert sent.decision is Decision.ALLOW
        return next(
            rev.revision_digest
            for rev in cluster.alex.app_client.query_memory(memory_class="EPISODES").revisions
            if rev.purpose == "rights:publish" and rev.compartment == "MESH"
        )
    finally:
        console.close()
        publisher.close()


def test_published_procedure_needs_validation_and_cold_approval(real_cluster: NodeTestCluster) -> None:
    """A real signed advert selects the seed. The provider can propose but never commit."""
    publication = _publish(real_cluster)
    seed = real_cluster.genesis.seeded_procedures_for_account("maya")[0]
    alex = real_cluster.alex
    client = alex.app_client
    schema = client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}), idempotency_key="provider-schema"
    )
    catalogue = lookup_publication(real_cluster.genesis, seed.procedure_digest)
    assert catalogue is not None
    protocol = client.registered_act1_terms()
    protocol["bond_ref"] = None
    policy = catalogue.policy
    dependency = {
        "license_digest": policy["license_digest"], "royalty_policy_digest": catalogue.policy_digest,
        "bom_revision_digest": seed.bom_revision_digest, "fee": catalogue.fee, "payer_account_id": "sam",
    }

    def offer(**fields):
        return client.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput.model_validate({**protocol, **fields}),
                app_terms=AppTermsObject(app_schema_cid=schema.app_schema_cid, body={"title": "opaque"}),
            ),
            idempotency_key="procedure-offer",
        )

    def refuse(**fields):
        with pytest.raises(LocalApiError) as exc:
            offer(**fields)
        assert exc.value.body["code"] == "SCHEMA_INVALID"

    # The provider cannot use the publisher's hold-free exception or attach
    # a known catalogue dependency to an ordinary locally registered predicate.
    refuse(completion_predicate_digest=seed.procedure_digest, price=catalogue.fee, holds=[])
    refuse(completion_predicate_digest=catalogue.policy_digest, rights_dependencies=[dependency])
    unrecognized = {key: "s512:" + ("ee" * 64) for key in ("license_digest", "royalty_policy_digest", "bom_revision_digest")}
    for key, known in (
        ("license_digest", policy["license_digest"]),
        ("license_digest", catalogue.catalogue["rights.license"]["grant_digest"]),
        ("royalty_policy_digest", catalogue.policy_digest),
        ("bom_revision_digest", seed.bom_revision_digest),
    ):
        refuse(rights_dependencies=[{**dependency, **unrecognized, key: known}])
    refuse(completion_predicate_digest=seed.procedure_digest, rights_dependencies=[dependency])
    before = alex.adjudicator_sign_count()

    def ingest(procedure_digest: str) -> str:
        return client._req(
            "POST", "/agent/v1/spine/episodes",
            json_body=EpisodeIngestRequest(
                object_id=seed.procedure_id, purpose="rights:module-procedure",
                app_schema_cid=schema.app_schema_cid,
                payload={"publication_episode_digest": publication, "procedure_digest": procedure_digest},
            ).model_dump(mode="json"),
            idempotency_key="ingest-procedure",
        )["revision_digest"]

    with pytest.raises(LocalApiError):
        ingest(seed.code_digest)
    source = ingest(seed.procedure_digest)
    assert ingest(seed.procedure_digest) == source
    assert not client.query_memory(memory_class="PROCEDURES").revisions
    proposal = PromotionProposalRequest(
        source_revision_digest=source, target_object_id=seed.procedure_id,
        target_spine_class="PROCEDURES", bom_revision_digest=seed.bom_revision_digest,
    )
    with pytest.raises(LocalApiError):
        client.propose_promotion(
            proposal.model_copy(update={"bom_revision_digest": None}), idempotency_key="omitted-manifest"
        )
    with pytest.raises(LocalApiError):
        client.propose_promotion(
            proposal.model_copy(update={"expected_head_digest": seed.revision_id}), idempotency_key="stale"
        )
    pending = client.propose_promotion(proposal, idempotency_key="evaluate")
    assert pending.status == "NEEDS_APPROVAL" and pending.approval is not None
    selector = {"procedure_digest": seed.procedure_digest, "bom_revision_digest": seed.bom_revision_digest}
    assert not alex.engine.memory.has_validated_procedure(**selector)
    receipts = [
        rev for rev in client.query_memory(memory_class="EPISODES").revisions
        if rev.purpose == "rights:procedure-validation"
    ]
    assert len(receipts) == 1 and receipts[0].payload["source_revision_digest"] == source
    assert alex.adjudicator_sign_count() == before
    approval_digest = pending.approval.approval_request_digest
    result = real_cluster.approve_on_console(alex, approval_digest)
    assert result.node_ack_status == "APPROVED"
    assert alex.adjudicator_sign_count() == before + 1
    committed = alex.engine.memory.get_promotion_proposal(pending.proposal_id)
    assert committed.status == "COMMITTED" and not committed.reason_codes
    head = client.query_memory(memory_class="PROCEDURES").revisions[0]
    assert head.status == "PROMOTED" and head.payload["bom"] == seed.bom
    assert alex.engine.store.get_approval(approval_digest)["subject_digest"] == head.revision_digest
    assert alex.engine.memory.has_validated_procedure(**selector)
    assert not alex.engine.memory.has_validated_procedure(
        procedure_digest=seed.procedure_digest, bom_revision_digest=seed.code_digest
    )
    refuse(completion_predicate_digest=seed.procedure_digest, rights_dependencies=[{**dependency, "fee": "1"}])
    authorized = offer(completion_predicate_digest=seed.procedure_digest, rights_dependencies=[dependency])
    assert authorized.protocol_terms.completion_predicate_digest == seed.procedure_digest
    assert real_cluster.restart_node("alex").engine.memory.has_validated_procedure(**selector)


def test_rejected_promotion_cannot_appear_pending(cluster: NodeTestCluster) -> None:
    node = cluster.alex
    schema = node.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}), idempotency_key="schema"
    )
    source = node.app_client._req(
        "POST", "/agent/v1/spine/episodes",
        json_body=EpisodeIngestRequest(
            object_id="doc", purpose="example:note", app_schema_cid=schema.app_schema_cid, payload={"x": 1}
        ).model_dump(mode="json"), idempotency_key="capture",
    )
    before = node.adjudicator_sign_count()
    pending = node.app_client.propose_promotion(
        PromotionProposalRequest(
            source_revision_digest=source["revision_digest"], target_object_id="doc",
            target_spine_class="PROCEDURES",
        ), idempotency_key="request",
    )
    assert pending.approval is not None
    node.owner_client.submit_owner_approval(
        OwnerApprovalSubmission(
            approval_request_digest=pending.approval.approval_request_digest,
            kind="PROMOTION_APPROVAL", outcome="REJECTED",
        ), idempotency_key="decline",
    )
    result = node.engine.memory.get_promotion_proposal(pending.proposal_id)
    assert result.status == "REJECTED" and result.reason_codes == []
    assert node.adjudicator_sign_count() == before
    assert not node.app_client.query_memory(memory_class="PROCEDURES").revisions
