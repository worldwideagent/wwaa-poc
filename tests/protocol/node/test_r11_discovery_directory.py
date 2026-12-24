"""Round 11 real-node tests: peer directory, advert audience enforcement, and local-only region."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, Stage
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    DraftIntentRequest,
    DraftProposedParams,
    ProtocolTermsInput,
    TermsDraftRequest,
    TermsHoldLine,
)

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster


def _author_lakes_terms(cluster: NodeTestCluster) -> Any:
    app_schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object", "title": "openstay.listing.v1"}),
        idempotency_key="r11-disc-app-schema",
    )
    release_primary = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"kind": "release_rule", "id": "primary-v1"}),
        idempotency_key="r11-disc-rel-primary",
    )
    release_secondary = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"kind": "release_rule", "id": "secondary-v1"}),
        idempotency_key="r11-disc-rel-secondary",
    )
    predicate = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"kind": "completion_predicate", "slot": "openstay:checkout_v1"}),
        idempotency_key="r11-disc-predicate",
    )
    dispute = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"kind": "dispute_policy", "id": "openstay-v1"}),
        idempotency_key="r11-disc-dispute",
    )
    return cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput(
                asset_id=FIXTURE_ASSET_ID,
                exponent=FIXTURE_ASSET_EXPONENT,
                price="400000000",
                holds=[
                    TermsHoldLine(
                        hold_id="h1",
                        amount="400000000",
                        release_rule_digest=release_primary.app_schema_cid,
                        max_hold_epochs="168",
                        default_action="settle",
                        settle_slot="openstay:checkout_v1",
                    ),
                    TermsHoldLine(
                        hold_id="h2",
                        amount="100000000",
                        release_rule_digest=release_secondary.app_schema_cid,
                        max_hold_epochs="168",
                        default_action="release",
                        claim_window_epochs="24",
                    ),
                ],
                completion_predicate_digest=predicate.app_schema_cid,
                dispute_policy_digest=dispute.app_schema_cid,
                observation_slots=["openstay:checkout_v1"],
                bond_ref=None,
            ),
            app_terms=AppTermsObject(
                app_schema_cid=app_schema.app_schema_cid,
                body={
                    "listing_id": "listing-lakes-1",
                    "title": "Lakeside Cabin",
                    "region_coarse": "lakes",
                    "nights": 3,
                },
            ),
        ),
        idempotency_key="r11-disc-terms",
    )


def test_r11_peer_directory_and_discovery_audience_and_local_region(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: InProcessLedger. Verify GET /agent/v1/peers, self-PUBLISH refusal, positive PUBLISH, and local region."""
    cluster = NodeTestCluster(
        tmp_path=tmp_path,
        crypto=crypto_cluster,
        use_real_ledger=True,
    )
    try:
        # 1. Peer directory: Sam sees ['alex', 'maya'], exact keys {account_id, node_id}, no endpoints, no 'sam'.
        sam_peers = cluster.sam.app_client.list_peers()
        assert sam_peers.account_id == "sam"
        assert [p.account_id for p in sam_peers.peers] == ["alex", "maya"]
        assert "sam" not in {p.account_id for p in sam_peers.peers}

        with cluster.raw_client(cluster.sam.api_app) as raw:
            raw_resp = raw.get(
                "/agent/v1/peers",
                headers={"Authorization": f"Bearer {cluster.sam.app_token}"},
            )
        assert raw_resp.status_code == 200
        raw_body = raw_resp.json()
        assert raw_body["account_id"] == "sam"
        assert [entry["account_id"] for entry in raw_body["peers"]] == ["alex", "maya"]
        for entry in raw_body["peers"]:
            assert set(entry.keys()) == {"account_id", "node_id"}

        alex_peers = cluster.alex.app_client.list_peers()
        assert alex_peers.account_id == "alex"
        assert [p.account_id for p in alex_peers.peers] == ["maya", "sam"]

        # Provision mandates via the real OwnerConsoleService and author terms on Alex.
        cluster.ensure_alex_provider_mandate()
        cluster.ensure_sam_buyer_mandate()
        pinned = _author_lakes_terms(cluster)

        # Wire Alex's self-peer transport to mirror compose where alex-node can reach its own mesh port.
        cluster.alex.engine.register_peer(
            account_id="alex",
            node_id="alex-node",
            base_url="http://alex-node:7000",
            transport=cluster.alex.mesh_transport,
        )

        # 2. Negative leg: Alex PUBLISHes with recipient 'alex' (audience='alex').
        self_pub = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-self-pub",
                action_kind=ActionKind.PUBLISH,
                recipient_authority_id="alex",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="r11-self-pub",
        )
        assert self_pub.decision is Decision.ALLOW
        assert self_pub.stage is Stage.CONFIRMED

        alex_ep_before = {
            rev.revision_digest
            for rev in cluster.alex.app_client.query_memory(memory_class="EPISODES", limit=200).revisions
        }
        alex_events_before = {
            ev.event_id for ev in cluster.alex.app_client.get_events(limit=200).events
        }

        # Sam's DISCOVER is ALLOW, but Sam's EPISODES hold no advert from alex because audience 'alex' is refused.
        disc = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-sam-disc",
                action_kind=ActionKind.DISCOVER,
                recipient_authority_id="alex",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(),
                expires_at="168",
            ),
            idempotency_key="r11-sam-disc",
        )
        assert disc.decision is Decision.ALLOW
        assert disc.stage is Stage.CONFIRMED

        sam_episodes_after_neg = cluster.sam.app_client.query_memory(
            memory_class="EPISODES", limit=200
        ).revisions
        alex_adverts_on_sam = [
            rev
            for rev in sam_episodes_after_neg
            if rev.object_id.startswith("advert-") or rev.author_principal == "alex"
        ]
        assert alex_adverts_on_sam == []
        assert cluster.sam.engine.store.list_adverts() == []

        # 3. Region stays local: 'lakes' appears in no alex-node Episode or event caused by Sam's DISCOVER.
        alex_new_eps = [
            rev
            for rev in cluster.alex.app_client.query_memory(memory_class="EPISODES", limit=200).revisions
            if rev.revision_digest not in alex_ep_before
        ]
        alex_new_events = [
            ev
            for ev in cluster.alex.app_client.get_events(limit=200).events
            if ev.event_id not in alex_events_before
        ]
        assert alex_new_eps, "Sam's DISCOVER should record an interest Episode on alex-node"
        assert alex_new_events, "Sam's DISCOVER should emit an event on alex-node"
        for rev in alex_new_eps:
            assert "lakes" not in repr(rev.model_dump(mode="json")).lower()
        for ev in alex_new_events:
            assert "lakes" not in repr(ev.model_dump(mode="json")).lower()

        # 4. Positive leg: Alex PUBLISHes to 'sam' -> Sam gets episode.captured event and unpinned terms preview.
        pub_sam = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-pub-sam",
                action_kind=ActionKind.PUBLISH,
                recipient_authority_id="sam",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="r11-pub-sam",
        )
        assert pub_sam.decision is Decision.ALLOW
        assert pub_sam.stage is Stage.CONFIRMED

        sam_events = cluster.sam.app_client.get_events(limit=200).events
        captured = [
            ev
            for ev in sam_events
            if ev.kind == "episode.captured"
            and ev.term_cid == pinned.term_cid
            and ev.verification.sender_authority_id == "alex"
        ]
        assert captured, "expected episode.captured event on Sam with Alex's term_cid and sender 'alex'"

        sam_terms = cluster.sam.app_client.get_terms(pinned.term_cid)
        assert sam_terms.signed is False
        assert sam_terms.app_terms.body["region_coarse"] == "lakes"
        assert sam_terms.all_in_total.amount == "500402792"
    finally:
        cluster.close()
