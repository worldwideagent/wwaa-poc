"""Stage 3 tests: border verification, Episode-only capture, event long-poll, stale watermark, Attack 4.3."""

from __future__ import annotations

import copy
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.types import validate
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest

from tests.protocol.node.conftest import (
    NodeTestCluster,
    SessionCryptoCluster,
    _stop_proc,
)
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS, ACT1_DEFAULT_PROTOCOL_TERMS


def _setup_sam_mandate(cluster: NodeTestCluster, *, idem_key: str) -> None:
    req = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[
                ActionKind.DISCOVER,
                ActionKind.QUOTE_ACCEPT,
                ActionKind.PAY_HOLD,
                ActionKind.OBSERVE,
            ],
            recipient_rules=["alex"],
            purpose_rules=[
                "openstay:discover",
                "openstay:quote",
                "openstay:book",
                "openstay:checkout",
                "openstay:checkin_code",
            ],
            data_scope=["openstay:region_coarse", "openstay:terms_summary"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
            fee_limits=[],
            window_epochs="240",
            expires_at="240",
        ),
        idempotency_key=idem_key,
    )
    cluster.approve_on_console(cluster.sam, req.approval.approval_request_digest)


def _pin_terms_on_alex(cluster: NodeTestCluster, *, suffix: str) -> Any:
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"s3-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto_terms = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto_terms["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    return cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto_terms),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"s3-terms-{suffix}",
    )


def test_stage3_border_capture_replay_tamper_and_long_poll(cluster: NodeTestCluster) -> None:
    """Border verifies PQ signatures, captures Episodes only, blocks replay/tamper, wakes long-poll."""
    cluster.ensure_alex_provider_mandate()
    _setup_sam_mandate(cluster, idem_key="s3-mandate-1")
    pinned = _pin_terms_on_alex(cluster, suffix="border")

    # 1. Alex publishes advert to Sam -> captured as Episode ONLY on Sam.
    pub = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="s3-pub-1",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="168",
        ),
        idempotency_key="s3-pub-1",
    )
    assert pub.decision is Decision.ALLOW
    sam_mem = cluster.sam.app_client.query_memory(memory_class="EPISODES")
    assert any(r.purpose == "openstay:discover" and r.status == "CAPTURED" for r in sam_mem.revisions)
    sam_state = cluster.sam.app_client.query_memory(memory_class="STATE")
    assert not any(r.purpose == "openstay:discover" for r in sam_state.revisions)

    # 2. Sam sends DISCOVER to Alex -> Alex emits request.quote event (never auto-quotes).
    disc = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="s3-disc-1",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="168",
        ),
        idempotency_key="s3-disc-1",
    )
    assert disc.decision is Decision.ALLOW
    alex_events = cluster.alex.app_client.get_events(kinds=["request.quote"])
    assert any(ev.kind == "request.quote" for ev in alex_events.events)

    # 3. Real threaded long-poll on Sam waiting for Alex's QUOTE_OFFER episode.captured event.
    before_feed = cluster.sam.app_client.get_events(limit=200)
    cursor = before_feed.next_cursor
    poll_result: dict[str, Any] = {}

    def _long_poll() -> None:
        poll_result["feed"] = cluster.sam.app_client.get_events(
            cursor=cursor,
            wait_ms=4000,
            kinds=["episode.captured"],
        )

    t = threading.Thread(target=_long_poll, daemon=True)
    t.start()

    # Dispatch QUOTE_OFFER from Alex to Sam to wake the long-poll thread.
    quote_res = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="s3-quote-1",
            action_kind=ActionKind.QUOTE_OFFER,
            recipient_authority_id="sam",
            purpose="openstay:quote",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="168",
        ),
        idempotency_key="s3-quote-1",
    )
    assert quote_res.decision is Decision.ALLOW
    t.join(timeout=6.0)
    assert not t.is_alive(), "long-poll thread did not wake up"
    woke_feed = poll_result["feed"]
    assert len(woke_feed.events) == 1
    assert woke_feed.events[0].kind == "episode.captured"
    assert woke_feed.events[0].term_cid == pinned.term_cid

    # 4. Replay the exact dispatched signed envelope at Sam's border -> 403 NONCE_REPLAY.
    alex_op = cluster.alex.engine.store.get_operation(quote_res.operation_id)
    assert alex_op is not None and alex_op["dispatched_envelope"] is not None
    signed_quote_env = alex_op["dispatched_envelope"]
    with pytest.raises(ServiceClientError) as replay_exc:
        cluster.sam.border_client.post_quotes(signed_quote_env)
    assert replay_exc.value.status_code == 403
    assert ReasonCode.NONCE_REPLAY in replay_exc.value.reason_codes

    # 5. Tamper with a schema-valid payload field (expires_at) -> border rejects cryptographically (403).
    tampered = copy.deepcopy(signed_quote_env)
    tampered["payload"]["expires_at"] = "999"
    with pytest.raises(ServiceClientError) as tamper_exc:
        cluster.sam.border_client.post_quotes(tampered)
    assert tamper_exc.value.status_code == 403


def test_stage3_stale_watermark_returns_indeterminate(cluster: NodeTestCluster) -> None:
    """Stale status watermark fails closed with INDETERMINATE at both gate and border."""
    cluster.ensure_alex_provider_mandate()
    _setup_sam_mandate(cluster, idem_key="s3-stale-mandate")
    pinned = _pin_terms_on_alex(cluster, suffix="stale")

    # Prime Sam's cached ledger status at epoch 0, then pause its status follower.
    cluster.sam.app_client.get_balances()
    fault = cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="pause_status_follower", active=True),
        idempotency_key="s3-pause-1",
    )
    assert fault.active is True

    # Advance the ledger clock past max_status_age (24h -> advance 26h) WITHOUT letting Sam refresh.
    cluster.ledger_backend.advance_clock(26)

    stats_before = cluster.sam.signer_stats()
    stale_draft = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="s3-stale-discover",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="168",
        ),
        idempotency_key="s3-stale-discover",
    )
    assert stale_draft.decision is Decision.INDETERMINATE
    assert stale_draft.signer_invoked is False
    assert ReasonCode.STATUS_WATERMARK_STALE in stale_draft.reason_codes
    assert int(cluster.sam.signer_stats()["signed_count"]) == int(stats_before["signed_count"])

    # Inbound border envelope while watermark is stale -> 503 INDETERMINATE / STATUS_WATERMARK_STALE.
    cluster.alex.engine.status.sync_holds_and_clock()
    # Alex dispatches a fresh valid signed QUOTE_OFFER addressed to Sam;
    # Sam's border rejects it with 503 STATUS_WATERMARK_STALE so Alex records Stage.UNKNOWN (Finding #16),
    # and probing Sam's border directly returns HTTP 503 STATUS_WATERMARK_STALE.
    quote_while_stale = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="s3-stale-quote",
            action_kind=ActionKind.QUOTE_OFFER,
            recipient_authority_id="sam",
            purpose="openstay:quote",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="168",
        ),
        idempotency_key="s3-stale-quote",
    )
    assert quote_while_stale.stage is Stage.UNKNOWN
    assert quote_while_stale.decision is Decision.INDETERMINATE
    alex_op = cluster.alex.engine.store.get_operation(quote_while_stale.operation_id)
    assert alex_op is not None and alex_op["dispatched_envelope"] is not None
    with pytest.raises(ServiceClientError) as border_stale:
        cluster.sam.border_client.post_quotes(alex_op["dispatched_envelope"])
    assert border_stale.value.status_code == 503
    assert ReasonCode.STATUS_WATERMARK_STALE in border_stale.value.reason_codes

    # Resume status follower -> Sam refreshes attested watermark -> next DISCOVER is ALLOW.
    cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="pause_status_follower", active=False),
        idempotency_key="s3-pause-2",
    )
    resumed = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="s3-resumed-discover",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="168",
        ),
        idempotency_key="s3-resumed-discover",
    )
    assert resumed.decision is Decision.ALLOW
    assert resumed.signer_invoked is True


@pytest.mark.xfail(
    strict=True,
    reason="CR-GATE-01 / CR-WWAP-01 & Round 4 LedgerOpRequest.evidence: obs.statement uses AudienceRule.RECIPIENT while verify_cosigned enforces single verifier_id; Round 3 keeps hold open on co-signed observation",
)
def test_stage3_attack43_policy_epoch_bump_rejects_old_envelope_and_settles_prior_hold(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Attack 4.3: old-epoch envelope is refused after epoch bump while an earlier hold still settles."""
    # Clone sam-signer so bumping policy_epoch 1 -> 2 never mutates the shared session signer.
    sam_clone = crypto_cluster.spawn_signer_clone("sam-signer", tmp_path / "sam_clone")
    cluster = NodeTestCluster(
        tmp_path=tmp_path / "cluster",
        crypto=crypto_cluster,
        sam_signer_override=sam_clone,
    )
    try:
        cluster.ensure_alex_provider_mandate()
        _setup_sam_mandate(cluster, idem_key="a43-sam-mandate")
        pinned = _pin_terms_on_alex(cluster, suffix="a43")

        # 1. Publish, quote, accept, and open holds at policy_epoch = 1.
        assert (
            cluster.alex.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id="a43-pub",
                    action_kind=ActionKind.PUBLISH,
                    recipient_authority_id="sam",
                    purpose="openstay:discover",
                    data_scope=["openstay:region_coarse"],
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at="168",
                ),
                idempotency_key="a43-pub",
            ).decision
            is Decision.ALLOW
        )
        assert (
            cluster.alex.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id="a43-quote",
                    action_kind=ActionKind.QUOTE_OFFER,
                    recipient_authority_id="sam",
                    purpose="openstay:quote",
                    data_scope=["openstay:terms_summary"],
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at="168",
                ),
                idempotency_key="a43-quote",
            ).decision
            is Decision.ALLOW
        )
        assert (
            cluster.sam.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id="a43-accept",
                    action_kind=ActionKind.QUOTE_ACCEPT,
                    recipient_authority_id="alex",
                    purpose="openstay:book",
                    data_scope=["openstay:terms_summary"],
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at="168",
                ),
                idempotency_key="a43-accept",
            ).decision
            is Decision.ALLOW
        )
        pay = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="a43-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="a43-pay",
        )
        assert pay.decision is Decision.ALLOW

        # 2. Capture a validly signed epoch-1 envelope addressed to Alex (before bumping epoch)
        # using a dropping transport so its nonce is NOT spent at Alex's border yet.
        class _DropTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                raise httpx.ConnectError("simulated offline peer", request=request)

        saved_peer_transport = cluster.sam.engine._peer_transports["alex"]
        cluster.sam.engine.register_peer(
            account_id="alex",
            node_id="alex-node",
            base_url="http://alex-node:7000",
            transport=_DropTransport(),
        )
        old_epoch_op = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="a43-held-epoch1",
                action_kind=ActionKind.DISCOVER,
                recipient_authority_id="alex",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(),
                expires_at="168",
            ),
            idempotency_key="a43-held-epoch1",
        )
        assert old_epoch_op.stage is Stage.UNKNOWN
        stored_old = cluster.sam.engine.store.get_operation(old_epoch_op.operation_id)
        assert stored_old is not None and stored_old["dispatched_envelope"] is not None
        old_epoch_env = stored_old["dispatched_envelope"]
        assert old_epoch_env["att"][0]["ctx"]["policy_epoch"] == "1"
        cluster.sam.engine.register_peer(
            account_id="alex",
            node_id="alex-node",
            base_url="http://alex-node:7000",
            transport=saved_peer_transport,
        )

        # 3. Bump Sam's policy epoch from 1 -> 2 via cold-root approval!
        sam_status = cluster.ledger_backend.get_account_status("sam")
        new_keyset = copy.deepcopy(sam_status.keyset)
        new_keyset["policy_epoch"] = "2"
        from wwaa_core.types import record_digest

        new_kset_commit = digest_text(record_digest("keyset", new_keyset))
        new_policy_root = digest_text(
            digest("wwaa-poc/v1/genesis.policy_root", dumps({"account_id": "sam", "policy_epoch": "2"}))
        )
        pol_update_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": "sam",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "keyset_commitment": new_kset_commit,
                "active_policy_root": new_policy_root,
                "predecessor_update_digest": sam_status.policy_state["predecessor_update_digest"],
            },
        )
        handoff = cluster.sam.engine.approvals.create_policy_update_request(
            kind="EPOCH_BUMP",
            policy_update_body=pol_update_body,
            expires_at="168",
        )
        ack = cluster.approve_on_console(cluster.sam, handoff.approval_request_digest)
        assert ack.outcome == "APPROVED"
        assert cluster.ledger_backend.get_account_status("sam").policy_state["policy_epoch"] == "2"

        # 4. Deliver the validly signed epoch-1 envelope to Alex's border -> REFUSED!
        with pytest.raises(ServiceClientError) as superseded_exc:
            cluster.alex.border_client.post_route_interest(old_epoch_env)
        assert superseded_exc.value.status_code == 403
        assert ReasonCode.POLICY_EPOCH_SUPERSEDED in superseded_exc.value.reason_codes

        # 5. Re-authorize Sam with an epoch-2 mandate, advance to +72h, and co-sign OBSERVE ->
        # the earlier epoch-1 hold STILL settles cleanly!
        _setup_sam_mandate(cluster, idem_key="a43-sam-mandate-epoch2")
        cluster.advance_clock(72)
        obs_sam = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="a43-obs-sam",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="alex",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="240",
            ),
            idempotency_key="a43-obs-sam",
        )
        assert obs_sam.decision is Decision.ALLOW
        obs_sam_row = cluster.sam.engine.store.get_operation(obs_sam.operation_id)
        assert obs_sam_row is not None
        assert obs_sam_row["dispatched_envelope"]["att"][0]["ctx"]["policy_epoch"] == "2"

        obs_alex = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="a43-obs-alex",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="240",
            ),
            idempotency_key="a43-obs-alex",
        )
        assert obs_alex.decision is Decision.ALLOW

        holds_after = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert holds_after["hold-act1-primary"].state == "SETTLED"
        assert holds_after["hold-act1-secondary"].state == "OPEN"
    finally:
        cluster.close()
        _stop_proc(sam_clone.proc)
