"""Round 2 reproduction tests: promotions [4, 20, 30], border [8, 9, 11, 26, 29], owner [7, 24, 25], attestation [31], housekeeping [12, 27, 28, 32], new routes & lazy imports."""

from __future__ import annotations

import asyncio
import copy
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.spine import PromotionError
from wwaa_core.types import record_digest, validate
from wwaa_core.wwap import attach_signature, prepare_signed_context, seal_to_recipient
from wwaa_core.wwap.envelope import unsigned_envelope
from wwaa_core.wwap.messages import acceptance as build_acceptance_env
from wwaa_core.wwap.messages import discovery_request
from wwaa_core.wwap.messages import sealed_delivery as build_sealed_env
from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    CallerAuth,
    DraftIntentRequest,
    DraftProposedParams,
    EpisodeIngestRequest,
    MandateRequestInput,
    PromotionProposalRequest,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.config import AgentNodeConfig, ConfigError, parse_bind
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest
from wwaa_services.agent_node.mesh_contract import OwnerApprovalSubmission
from wwaa_services.owner_console.security import ConsoleProblemError

from tests.protocol.node.conftest import (
    LocalApiError,
    NodeTestCluster,
    SessionCryptoCluster,
    _stop_proc,
)
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS


def _pin_terms_on_alex(cluster: NodeTestCluster, *, suffix: str) -> Any:
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"r2m-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = cluster.alex.app_client.registered_act1_terms()
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    return cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"r2m-terms-{suffix}",
    )


def _sign_envelope_as(
    cluster: NodeTestCluster,
    sender_node: Any,
    *,
    audience: str,
    payload_type: str,
    payload: dict[str, Any],
    operation_id: str,
    domain: str | None = None,
    fence: str | None = None,
) -> dict[str, Any]:
    """Sign a real adversarial peer WWAP envelope using the peer's real delegate key (no mocked crypto)."""
    from wwaa_core.canonical import loads_strict
    from wwaa_core.crypto_pq.secret import sign as pq_sign

    status = cluster.ledger_client.get_account_status(sender_node.account_id)
    now_epoch = int(cluster.ledger_client.get_healthz().current_epoch)
    dkid = status.keyset["delegate_key_ids"][0]
    suite_id = status.keys[dkid]["suite_id"]
    unsigned_env = unsigned_envelope(payload_type, payload)
    material = prepare_signed_context(
        suite_id=suite_id,
        execution_domain_digest=domain or status.execution_domain_digest,
        account_id=sender_node.account_id,
        policy_epoch=status.policy_state["policy_epoch"],
        authority_id=dkid.removeprefix("s512:"),
        audience=audience,
        operation_id=operation_id,
        nonce=digest("wwaa-poc/v1/test.nonce", operation_id.encode("utf-8"))[:32],
        not_before=now_epoch,
        expires_at=now_epoch + 100,
        keyset_commitment=status.policy_state["keyset_commitment"],
        payload_type=payload_type,
        payload=payload,
        writer_fence=fence or status.active_writer_fence,
    )
    signer_handle = cluster.crypto.signers[f"{sender_node.account_id}-signer"]
    key_doc = loads_strict(
        (signer_handle.keys_dir / "delegate.key").read_bytes(),
        reject_noncanonical=True,
    )
    sig_bytes = pq_sign(suite_id, bytes.fromhex(key_doc["secret_key"]), material.canonical_bytes)
    return attach_signature(unsigned_env, material, key_id=dkid, signature=sig_bytes)


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("domain", ReasonCode.EVIDENCE_SIGNATURE_INVALID),
        ("writer", ReasonCode.WRITER_FENCED),
        ("missing-writer", ReasonCode.WRITER_FENCED),
        ("channel", ReasonCode.GRANT_RESTRICTED),
    ],
)
def test_peer_admission_requires_current_scope(
    cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, case: str, reason: ReasonCode
) -> None:
    """A genuine signature alone grants no authority, even without an SDK."""
    sender, receiver = cluster.sam, cluster.alex
    store = receiver.engine.store
    status = receiver.engine.status
    current = "s512:" + "23" * 64
    other = "s512:" + "45" * 64
    # Simulate the receiving node learning the current writer from its ledger.
    fetch = status._fetch_and_cache_status

    def snapshot(account_id: str) -> Any:
        observed = fetch(account_id)
        return observed.model_copy(update={"active_writer_fence": current})

    monkeypatch.setattr(status, "_fetch_and_cache_status", snapshot)
    op = f"peer-admission-{case}"
    payload = discovery_request(topic_prefix="offer", coarse_scope="poc:read", max_results=1)["payload"]

    def signed(*, domain: str | None = None, fence: str | None = current) -> dict[str, Any]:
        return _sign_envelope_as(
            cluster, sender, audience=receiver.account_id, payload_type="route.interest",
            payload=payload, operation_id=op, domain=domain, fence=fence,
        )

    request = signed(domain=other) if case == "domain" else signed()
    if case in {"writer", "missing-writer"}:
        request = signed(fence=other if case == "writer" else None)
    client = receiver.border_client
    post = client.post_quotes if case == "channel" else client.post_route_interest
    block = request["att"][0]
    with pytest.raises(ServiceClientError) as rejected:
        post(request)
    assert reason in rejected.value.reason_codes
    assert store.get_inbound_border_op(op) is None
    assert not store.nonce_seen(block["key_id"], block["ctx"]["nonce"])

    # A correct retry can still progress. A second delivery cannot repeat it.
    valid = signed()
    assert client.post_route_interest(valid).accepted
    assert store.get_inbound_border_op(op)["stage"] == Stage.CONFIRMED.value
    with pytest.raises(ServiceClientError) as replay:
        client.post_route_interest(valid)
    assert ReasonCode.NONCE_REPLAY in replay.value.reason_codes


# --- Step 5: An application proposes; it does not promote [4, 20, 30] ---


def test_r2_f04_app_promotion_never_commits_without_owner_approval(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. App promotion into STATE/INVARIANTS/NOTES waits for owner approval (0 adjudicator calls)."""
    schema = real_cluster.sam.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="f04-schema",
    )
    adj_before = real_cluster.sam.adjudicator_sign_count()
    for idx, target_cls in enumerate(("STATE", "INVARIANTS", "NOTES", "PROCEDURES")):
        ep = real_cluster.sam.app_client._req(
            "POST",
            "/agent/v1/spine/episodes",
            json_body=EpisodeIngestRequest(
                object_id=f"f04-obj-{idx}",
                purpose="openstay:note",
                app_schema_cid=schema.app_schema_cid,
                payload={"note": f"item-{idx}"},
            ).model_dump(mode="json"),
            idempotency_key=f"f04-ep-{idx}",
        )
        prop = real_cluster.sam.app_client.propose_promotion(
            PromotionProposalRequest(
                source_revision_digest=ep["revision_digest"],
                target_object_id=f"f04-obj-{idx}",
                target_spine_class=target_cls,  # type: ignore[arg-type]
            ),
            idempotency_key=f"f04-prop-{idx}",
        )
        assert prop.status == "NEEDS_APPROVAL"
        assert prop.approval is not None
        assert real_cluster.sam.app_client.query_memory(memory_class=target_cls).revisions == []
    assert real_cluster.sam.adjudicator_sign_count() == adj_before


def test_r2_f20_promotion_checks_caps_object_id_and_bom(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. request_promotion enforces caller caps, target_object_id == source, and existing bom."""
    schema = real_cluster.sam.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="f20-schema",
    )
    ep = real_cluster.sam.app_client._req(
        "POST",
        "/agent/v1/spine/episodes",
        json_body=EpisodeIngestRequest(
            object_id="f20-real-obj",
            purpose="openstay:note",
            app_schema_cid=schema.app_schema_cid,
            payload={"k": "v"},
        ).model_dump(mode="json"),
        idempotency_key="f20-ep",
    )
    # 1. Mismatched target_object_id must be rejected (400/422 SCHEMA_INVALID).
    with pytest.raises(LocalApiError) as exc_obj:
        real_cluster.sam.app_client.propose_promotion(
            PromotionProposalRequest(
                source_revision_digest=ep["revision_digest"],
                target_object_id="f20-wrong-obj",
                target_spine_class="PROCEDURES",
            ),
            idempotency_key="f20-wrong-obj",
        )
    assert exc_obj.value.status_code in {400, 422}

    # 2. Non-existent bom_revision_digest must be rejected.
    with pytest.raises(LocalApiError) as exc_bom:
        real_cluster.sam.app_client.propose_promotion(
            PromotionProposalRequest(
                source_revision_digest=ep["revision_digest"],
                target_object_id="f20-real-obj",
                target_spine_class="PROCEDURES",
                bom_revision_digest="s512:" + ("cd" * 64),
            ),
            idempotency_key="f20-bad-bom",
        )
    assert exc_bom.value.status_code in {400, 404, 422}

    # 3. Caller without 'ingest' capability (only 'read' + 'draft') must be refused!
    limited_caller = CallerAuth(
        account_id="sam", node_id="sam-node", app_id="limited-app", capabilities=["read", "draft"]
    )
    with pytest.raises((ApiProblemError, PromotionError)):
        real_cluster.sam.engine.request_promotion(
            limited_caller,
            PromotionProposalRequest(
                source_revision_digest=ep["revision_digest"],
                target_object_id="f20-real-obj",
                target_spine_class="PROCEDURES",
            ),
            idempotency_key="f20-no-ingest",
        )


def test_r2_f30_no_app_route_alone_reaches_adjudicator(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. No Local Agent API route alone reaches adjudicator.sock."""
    real_cluster.ensure_alex_provider_mandate()
    adj_before = real_cluster.alex.adjudicator_sign_count()

    schema = real_cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="f30-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = real_cluster.alex.app_client.registered_act1_terms()
    if real_cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(real_cluster.genesis.initial_bond_terms))
    pinned = real_cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="f30-terms",
    )
    ep = real_cluster.alex.app_client._req(
        "POST",
        "/agent/v1/spine/episodes",
        json_body=EpisodeIngestRequest(
            object_id="f30-ep-obj",
            purpose="openstay:note",
            app_schema_cid=schema.app_schema_cid,
            payload={"x": 1},
        ).model_dump(mode="json"),
        idempotency_key="f30-ep",
    )
    real_cluster.alex.app_client.propose_promotion(
        PromotionProposalRequest(
            source_revision_digest=ep["revision_digest"],
            target_object_id="f30-ep-obj",
            target_spine_class="STATE",
        ),
        idempotency_key="f30-promo",
    )
    real_cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f30-pub",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f30-pub",
    )
    real_cluster.alex.app_client.get_principal()
    real_cluster.alex.app_client.get_balances()
    real_cluster.alex.app_client.list_holds()
    real_cluster.alex.app_client.get_terms(pinned.term_cid)
    real_cluster.alex.app_client.query_memory()
    real_cluster.alex.app_client.get_events()

    assert real_cluster.alex.adjudicator_sign_count() == adj_before


# --- Step 6: A peer's message is an Episode [8, 9, 11, 26, 29] ---


def test_r2_f11_peer_advert_episode_only_not_pinned_terms(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Inbound route.advert captures Episode only; does not pin terms with signed=True."""
    real_cluster.ensure_alex_provider_mandate()
    pinned = _pin_terms_on_alex(real_cluster, suffix="f11")

    pub = real_cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f11-pub",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f11-pub",
    )
    assert pub.decision is Decision.ALLOW
    # Captured as an Episode on Sam, NOT pinned in Sam's pinned_terms table!
    eps = real_cluster.sam.app_client.query_memory(memory_class="EPISODES").revisions
    assert any(r.purpose == "openstay:discover" for r in eps)
    assert real_cluster.sam.engine.store.get_pinned_terms(pinned.term_cid) is None


def test_r2_f08_peer_cannot_overwrite_holds_or_observations(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Peer cannot overwrite known_holds payer or clobber an existing observation."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_terms_on_alex(cluster, suffix="f08")
    cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f08-pub",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f08-pub",
    )
    q_res = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f08-quote",
            action_kind=ActionKind.QUOTE_OFFER,
            recipient_authority_id="sam",
            purpose="openstay:quote",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f08-quote",
    )
    assert q_res.decision is Decision.ALLOW
    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f08-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f08-acc",
    )
    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f08-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f08-pay",
    )

    # 1. Sam sends a legitimate OBSERVE so Alex stores Sam's statement + Alex signs it or stores own obs.
    cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f08-obs-alex",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f08-obs-alex",
    )
    slot = pinned.protocol_terms.observation_slots[0]
    obs_before = cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert obs_before is not None
    orig_digest = obs_before["statement_digest"]

    # 2. Sam sends a DIFFERENT obs.statement with tampered measurements_digest for the same slot ->
    # Alex MUST NOT clobber its existing signed observation row!
    tampered_stmt = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": pinned.term_cid,
            "role": "openstay:checkout",
            "kind": slot,
            "observed_at": "0",
            "measurements_digest": "s512:" + ("99" * 64),
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    tampered_env = _sign_envelope_as(
        cluster,
        cluster.sam,
        audience=cluster.genesis.ledger_issuer(),
        payload_type="obs.statement",
        payload=tampered_stmt,
        operation_id="f08-tampered-obs-op",
    )
    cluster.alex.border_client.post_consultations(tampered_env)
    obs_after = cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert obs_after is not None
    assert obs_after["statement_digest"] == orig_digest

    # 3. A spoofed commerce.acceptance from an unrelated third party (maya) must NOT overwrite known_holds!
    from wwaa_core.canonical import loads_strict
    from wwaa_core.crypto_pq.secret import sign as pq_sign

    maya_signer = cluster.crypto.signers["maya-signer"]
    q_row = cluster.alex.engine.store.get_quote_for_terms(pinned.term_cid)
    assert q_row is not None
    acc_env_unsigned = build_acceptance_env(
        term_cid=pinned.term_cid,
        quote_payload=q_row["quote"],
        max_total=pinned.all_in_total.amount,
        asset_id=FIXTURE_ASSET_ID,
        exponent=6,
    )
    maya_status = cluster.ledger_client.get_account_status("maya")
    maya_dkid = maya_status.keyset["delegate_key_ids"][0]
    maya_suite = maya_status.keys[maya_dkid]["suite_id"]
    mat = prepare_signed_context(
        suite_id=maya_suite,
        execution_domain_digest=maya_status.execution_domain_digest,
        account_id="maya",
        policy_epoch=maya_status.policy_state["policy_epoch"],
        authority_id=maya_dkid.removeprefix("s512:"),
        audience="alex",
        operation_id="f08-maya-spoof-acc",
        nonce=digest("wwaa-poc/v1/test.nonce", b"f08-maya")[:32],
        not_before=0,
        expires_at=200,
        keyset_commitment=maya_status.policy_state["keyset_commitment"],
        payload_type="commerce.acceptance",
        payload=acc_env_unsigned["payload"],
    )
    maya_key_doc = loads_strict(
        (maya_signer.keys_dir / "delegate.key").read_bytes(),
        reject_noncanonical=True,
    )
    maya_sig = pq_sign(maya_suite, bytes.fromhex(maya_key_doc["secret_key"]), mat.canonical_bytes)
    maya_acc_env = attach_signature(acc_env_unsigned, mat, key_id=maya_dkid, signature=maya_sig)
    cluster.alex.border_client.post_quotes(maya_acc_env)
    holds_on_alex = cluster.alex.engine.store.list_known_holds(term_cid=pinned.term_cid)
    assert all(h["payer_account_id"] == "sam" for h in holds_on_alex)


def test_r2_f09_cosign_settlement_binds_slot_and_never_settles_secondary(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Co-signed observation settles only primary hold; second obs never settles secondary."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_terms_on_alex(cluster, suffix="f09")
    cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f09-pub",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f09-pub",
    )
    cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f09-quote",
            action_kind=ActionKind.QUOTE_OFFER,
            recipient_authority_id="sam",
            purpose="openstay:quote",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f09-quote",
    )
    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f09-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f09-acc",
    )
    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f09-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f09-pay",
    )

    cluster.advance_clock(72)
    # First co-signed observation settles primary hold.
    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f09-obs-sam-1",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f09-obs-sam-1",
    )
    cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f09-obs-alex-1",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f09-obs-alex-1",
    )
    holds_1 = {h.hold_id: h.state for h in cluster.sam.app_client.list_holds().holds}
    assert holds_1["hold-act1-primary"] == "SETTLED"
    assert holds_1["hold-act1-secondary"] == "OPEN"

    # Now an undeclared slot observation signed by both parties arrives on Alex ->
    # MUST NOT fall through to payee_holds[0] and settle hold-act1-secondary!
    undeclared_stmt = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": pinned.term_cid,
            "role": "openstay:checkout",
            "kind": "openstay:undeclared",
            "observed_at": "72",
            "measurements_digest": "s512:" + ("44" * 64),
            "previous_digest": None,
            "observation_slot": "openstay:undeclared",
        },
    )
    env_sam = _sign_envelope_as(
        cluster,
        cluster.sam,
        audience=cluster.genesis.ledger_issuer(),
        payload_type="obs.statement",
        payload=undeclared_stmt,
        operation_id="f09-undecl-sam",
    )
    env_alex = _sign_envelope_as(
        cluster,
        cluster.alex,
        audience=cluster.genesis.ledger_issuer(),
        payload_type="obs.statement",
        payload=undeclared_stmt,
        operation_id="f09-undecl-alex",
    )
    # Ruling 19: undeclared slot is refused at the border with PRINCIPAL_MISMATCH before any Episode capture.
    with pytest.raises(ServiceClientError) as exc_undecl:
        cluster.alex.border_client.post_consultations(env_sam)
    assert ReasonCode.PRINCIPAL_MISMATCH in exc_undecl.value.reason_codes
    cluster.alex.engine.border.record_observation_signature(
        term_cid=pinned.term_cid,
        slot="openstay:undeclared",
        statement=undeclared_stmt,
        statement_digest=digest_text(record_digest("obs.statement", undeclared_stmt)),
        signature_block=env_alex["att"][0],
        epoch=72,
    )
    holds_2 = {h.hold_id: h.state for h in cluster.sam.app_client.list_holds().holds}
    assert holds_2["hold-act1-secondary"] == "OPEN"


def test_r2_f26_access_release_checks_sender_recipient_and_counterparty(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Inbound access.release rejects spoofed sender_authority_id or wrong recipient."""
    sam_status = real_cluster.ledger_client.get_account_status("sam")
    kem_kid = sam_status.keyset["kem_key_id"]
    kem_pk = bytes.fromhex(sam_status.keys[kem_kid]["public_key"])
    fake_term_cid = "s512:" + ("55" * 64)
    box = seal_to_recipient(
        recipient_kem_public_key=kem_pk,
        plaintext=b'{"code":"1234"}',
        term_cid=fake_term_cid,
        operation_id="f26-spoof-op",
        recipient_key_id=kem_kid,
    )
    spoof_env = build_sealed_env(
        order_ref=fake_term_cid,
        sender_authority_id="maya",  # Spoofed! Actual envelope signer is alex!
        recipient_authority_id="sam",
        resource_ref=fake_term_cid,
        not_before="0",
        expires_at="200",
        revocation_rule_digest=fake_term_cid,
        box=box,
    )
    signed = _sign_envelope_as(
        real_cluster,
        real_cluster.alex,
        audience="sam",
        payload_type="access.release",
        payload=spoof_env["payload"],
        operation_id="f26-spoof-op",
    )
    with pytest.raises(ServiceClientError) as exc:
        real_cluster.sam.border_client.post_spine_episode(signed)
    assert exc.value.status_code == 403
    assert ReasonCode.PRINCIPAL_MISMATCH in exc.value.reason_codes


def test_r2_f29_observe_verifies_statement_matches_terms_before_cosign(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. OBSERVE refuses to blindly co-sign a peer-injected statement with wrong measurements_digest."""
    real_cluster.ensure_alex_provider_mandate()
    real_cluster.ensure_sam_buyer_mandate()
    pinned = _pin_terms_on_alex(real_cluster, suffix="f29")
    real_cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f29-pub",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f29-pub",
    )
    real_cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f29-quote",
            action_kind=ActionKind.QUOTE_OFFER,
            recipient_authority_id="sam",
            purpose="openstay:quote",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f29-quote",
    )
    real_cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f29-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f29-acc",
    )

    # Peer (Alex) sends a tampered obs.statement with wrong measurements_digest for the declared slot!
    slot = pinned.protocol_terms.observation_slots[0]
    bad_meas = "s512:" + ("77" * 64)
    tampered_stmt = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": pinned.term_cid,
            "role": "openstay:checkout",
            "kind": slot,
            "observed_at": "0",
            "measurements_digest": bad_meas,
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    tampered_env = _sign_envelope_as(
        real_cluster,
        real_cluster.alex,
        audience=real_cluster.genesis.ledger_issuer(),
        payload_type="obs.statement",
        payload=tampered_stmt,
        operation_id="f29-tampered-obs",
    )
    real_cluster.sam.border_client.post_consultations(tampered_env)

    # Sam submits OBSERVE -> Sam MUST sign terms.completion_predicate_digest, NOT bad_meas!
    obs_sam = real_cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f29-obs-sam",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f29-obs-sam",
    )
    assert obs_sam.decision is Decision.ALLOW
    op_row = real_cluster.sam.engine.store.get_operation(obs_sam.operation_id)
    assert op_row is not None and op_row["dispatched_envelope"] is not None
    assert op_row["dispatched_envelope"]["payload"]["measurements_digest"] == (
        pinned.protocol_terms.completion_predicate_digest
    )


# --- Step 7: Owner acts [7, 24, 25], attested state [31], housekeeping [12, 27, 28, 32] ---


def test_r2_f07_policy_update_ledger_first_and_idempotent(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: FakeLedgerSequencer (503 on first policy update). Ledger-first ordering never strands signer."""
    sam_clone = crypto_cluster.spawn_signer_clone("sam-signer", tmp_path / "f07_sam_clone")
    cluster = NodeTestCluster(
        tmp_path=tmp_path / "f07_cluster",
        crypto=crypto_cluster,
        sam_signer_override=sam_clone,
        use_real_ledger=False,
    )
    try:
        sam_status = cluster.ledger_client.get_account_status("sam")
        new_ks = copy.deepcopy(sam_status.keyset)
        new_ks["policy_epoch"] = "2"
        new_kset_commit = digest_text(record_digest("keyset", new_ks))
        new_policy_root = digest_text(
            digest("wwaa-poc/v1/genesis.policy_root", dumps({"account_id": "sam", "policy_epoch": "2"}))
        )
        pol_body = validate(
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
            policy_update_body=pol_body,
            expires_at="200",
        )
        # First attempt: ledger fails with 503 during node's submission (console without sequencer).
        cluster.ledger_backend.fail_next_policy_update = True
        with pytest.raises((ConsoleProblemError, ServiceClientError)):
            cluster.approve_via_owner_console(
                cluster.sam,
                handoff.approval_request_digest,
                with_sequencer=False,
            )
        # Signer MUST still be at policy_epoch 1 (NOT stranded at 2)!
        assert str(cluster.sam.signer_stats()["policy_epoch"]) == "1"

        # Second attempt through full OwnerConsoleService (which submits to ledger first, then node) SUCCEEDS!
        res = cluster.approve_via_owner_console(
            cluster.sam,
            handoff.approval_request_digest,
            with_sequencer=True,
        )
        assert res.outcome == "APPROVED"
        assert str(cluster.sam.signer_stats()["policy_epoch"]) == "2"
        assert cluster.ledger_client.get_account_status("sam").policy_state["policy_epoch"] == "2"
    finally:
        cluster.close()
        _stop_proc(sam_clone.proc)


def test_r2_f24_resolved_approval_immutable_and_single_use(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Once APPROVED, a REJECTED submission returns 409 and preserves cold-root evidence."""
    req = real_cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover"],
            data_scope=["openstay:region_coarse"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
            fee_limits=[],
            window_epochs="200",
            expires_at="200",
        ),
        idempotency_key="f24-mandate",
    )
    dig = req.approval.approval_request_digest
    real_cluster.approve_via_owner_console(real_cluster.sam, dig)
    before = real_cluster.sam.engine.store.get_approval(dig)
    assert before is not None and before["status"] == "APPROVED"
    assert before["signature"] is not None

    with pytest.raises(ServiceClientError) as exc:
        real_cluster.sam.owner_client.submit_owner_approval(
            OwnerApprovalSubmission(
                approval_request_digest=dig,
                kind="MANDATE_ISSUE",
                outcome="REJECTED",
                rejection_note="attempting overwrite",
            ),
            idempotency_key="f24-reject-after-approve",
        )
    assert exc.value.status_code == 409

    after = real_cluster.sam.engine.store.get_approval(dig)
    assert after is not None
    assert after["status"] == "APPROVED"
    assert after["signature"] == before["signature"]
    assert after["verified_cold_root_key_id"] == before["verified_cold_root_key_id"]


def test_r2_f25_approval_checks_kind_status_and_expiry(fresh_real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Approval submission rejects mismatched kind and expired requests."""
    req = fresh_real_cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover"],
            data_scope=["openstay:region_coarse"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
            fee_limits=[],
            window_epochs="2",
            expires_at="2",
        ),
        idempotency_key="f25-mandate",
    )
    dig = req.approval.approval_request_digest

    # 1. Wrong kind must be refused (400 or 409).
    with pytest.raises(ServiceClientError) as exc_kind:
        fresh_real_cluster.sam.owner_client.submit_owner_approval(
            OwnerApprovalSubmission(
                approval_request_digest=dig,
                kind="EPOCH_BUMP",
                outcome="REJECTED",
            ),
            idempotency_key="f25-wrong-kind",
        )
    assert exc_kind.value.status_code in {400, 409}

    # 2. Advance clock past expires_at (2 -> 5): approving or rejecting an expired request fails closed!
    fresh_real_cluster.advance_clock(5)
    with pytest.raises(ServiceClientError) as exc_exp:
        fresh_real_cluster.sam.owner_client.submit_owner_approval(
            OwnerApprovalSubmission(
                approval_request_digest=dig,
                kind="MANDATE_ISSUE",
                outcome="REJECTED",
            ),
            idempotency_key="f25-expired",
        )
    assert exc_exp.value.status_code in {403, 409}


def test_r2_f31_attested_status_verifies_checkpoint_and_monotonicity(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer (forged/mismatched/regressed checkpoints). Node fails closed with INDETERMINATE."""
    cluster.ensure_sam_buyer_mandate()
    # Warm up valid checkpoint at seq 0, then seal seq 1.
    cluster.sam.app_client.get_principal()
    cluster.ledger_backend.seal_checkpoint()
    cluster.sam.app_client.get_principal()

    for idx, fault_mode in enumerate(("bad_sig", "wrong_digest", "regress_seq", "wrong_domain")):
        cluster.ledger_backend.checkpoint_fault = fault_mode
        resp = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"f31-fault-{idx}",
                action_kind=ActionKind.DISCOVER,
                recipient_authority_id="alex",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(),
                expires_at="200",
            ),
            idempotency_key=f"f31-fault-{idx}",
        )
        assert resp.decision is Decision.INDETERMINATE, f"fault {fault_mode!r} did not fail closed!"
        assert resp.signer_invoked is False
    cluster.ledger_backend.checkpoint_fault = None


def test_r2_f12_async_events_long_poll_does_not_block_loop(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Async long-poll on GET /agent/v1/events does not block other requests on the same event loop."""

    async def _run() -> None:
        transport = httpx.ASGITransport(app=real_cluster.sam.api_app)
        headers = {"Authorization": f"Bearer {real_cluster.sam.app_token}"}
        async with httpx.AsyncClient(base_url="http://sam-node:7100", transport=transport, headers=headers) as ac:
            feed0 = (await ac.get("/agent/v1/events")).json()
            cursor = feed0["next_cursor"]

            async def _wait_events() -> dict[str, Any]:
                r = await ac.get("/agent/v1/events", params={"cursor": cursor, "wait_ms": 5000})
                assert r.status_code == 200
                return r.json()

            poll_task = asyncio.create_task(_wait_events())
            # Yield to let poll_task enter wait.
            await asyncio.sleep(0.05)

            # While poll_task is waiting, a concurrent /health request on the SAME loop must complete immediately!
            health_resp = await asyncio.wait_for(ac.get("/agent/v1/health"), timeout=1.0)
            assert health_resp.status_code == 200

            # Emitting an event on the same loop must wake poll_task immediately!
            real_cluster.sam.engine.emit_event(
                kind="episode.captured",
                verification={
                    "verified": False,
                    "sender_authority_id": "sam-app",
                    "policy_epoch": "1",
                    "checkpoint_seq": None,
                },
                payload={"wake": True},
            )
            woke = await asyncio.wait_for(poll_task, timeout=1.0)
            assert len(woke["events"]) == 1

    asyncio.run(_run())


def test_r2_f27_border_operation_receipts_and_peer_reconcile(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. GET /wwap/v1/operations/{op_id} answers for inbound peer ops and peer reconcile works."""
    real_cluster.ensure_alex_provider_mandate()
    real_cluster.ensure_sam_buyer_mandate()

    real_cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="drop_ack_once", active=True),
        idempotency_key="f27-drop",
    )
    disc = real_cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f27-disc",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="200",
        ),
        idempotency_key="f27-disc",
    )
    assert disc.stage is Stage.UNKNOWN

    # Alex's border MUST answer GET /wwap/v1/operations/{op_id} for Sam's inbound operation!
    border_op = real_cluster.alex.border_client.get_border_operation(disc.operation_id)
    assert border_op.operation_id == disc.operation_id
    assert border_op.stage is Stage.CONFIRMED

    # Sam reconciles via Alex's border with 0 extra signatures!
    signer_before = int(real_cluster.sam.signer_stats()["signed_count"])
    rec = real_cluster.sam.app_client.reconcile_operation(disc.operation_id, idempotency_key="f27-rec")
    assert rec.stage is Stage.CONFIRMED
    assert rec.reconciled is True
    assert int(real_cluster.sam.signer_stats()["signed_count"]) == signer_before


def test_r2_f28_untyped_draft_sanitization_and_non_ascii_token(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Malformed proposal_id/term_cid in untyped draft does not poison /operations or /flow; non-ASCII token gives 401."""
    with real_cluster.raw_client(real_cluster.sam.api_app) as client:
        # 1. Malformed proposal_id (contains spaces/!) and invalid term_cid.
        r = client.post(
            "/agent/v1/drafts",
            headers={
                "Authorization": f"Bearer {real_cluster.sam.app_token}",
                "Idempotency-Key": "f28-bad-fields",
            },
            json={
                "proposal_id": "bad proposal id with spaces!!",
                "action_kind": "UNKNOWN_ACTION",
                "proposed_params": {"term_cid": "not-a-valid-digest"},
            },
        )
        assert r.status_code == 200
        assert r.json()["decision"] == "DENY"

        # GET /agent/v1/operations and GET /inspect/v1/flow must still return 200!
        ops_r = client.get(
            "/agent/v1/operations",
            headers={"Authorization": f"Bearer {real_cluster.sam.app_token}"},
        )
        assert ops_r.status_code == 200
        flow = real_cluster.sam.inspect_client.get_inspect_flow(limit=50)
        assert flow.entries

        # 2. Non-ASCII bearer token returns 401 (never 500 TypeError from compare_digest).
        assert real_cluster.sam.engine.authenticate_app("non-ascii-tok-\u00e9") is None
        assert real_cluster.sam.engine.authenticate_hooks("non-ascii-tok-\u00e9") is False


def test_r2_f32_parse_bind_ipaddress_and_distinct_listeners() -> None:
    """Ledger: none (unit test). parse_bind validates via ipaddress and rejects unspecified/hostnames/duplicate binds."""
    for bad in ("0:7100", "0.0.0:7100", "000.000.000.000:7100", "[::ffff:0.0.0.0]:7100", "localhost:7100"):
        with pytest.raises(ConfigError):
            parse_bind(bad, field_name="WWAA_API_BIND")

    # Duplicate listener coordinates across api/border/hooks must fail closed!
    with pytest.raises(ConfigError):
        AgentNodeConfig.from_env_and_args(
            argv=[],
            env={
                "WWAA_RUNTIME": "sam",
                "WWAA_API_BIND": "127.0.0.1:7100",
                "WWAA_BORDER_BIND": "127.0.0.1:7100",
                "WWAA_HOOKS_BIND": "127.0.0.1:7900",
            },
        )


def test_r2_new_contract_routes_implemented(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Four newly added route-contract methods answer from store/empty, never 501."""
    # 1. GET /agent/v1/bundles/imports -> empty list
    imports = real_cluster.sam.app_client._req("GET", "/agent/v1/bundles/imports")
    assert imports == {"imports": []}

    # 2. GET /agent/v1/royalty-policies/{digest} -> 404 NOT_FOUND (not 501)
    sample_dig = "s512:" + ("12" * 64)
    with pytest.raises(LocalApiError) as exc_rp:
        real_cluster.sam.app_client._req("GET", f"/agent/v1/royalty-policies/{sample_dig}")
    assert exc_rp.value.status_code == 404

    # 3. GET /agent/v1/allocations/{digest} -> 404 NOT_FOUND (not 501)
    with pytest.raises(LocalApiError) as exc_al:
        real_cluster.sam.app_client._req("GET", f"/agent/v1/allocations/{sample_dig}")
    assert exc_al.value.status_code == 404

    # 4. GET /owner/v1/approval-requests -> lists pending requests from store
    req = real_cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover"],
            data_scope=["openstay:region_coarse"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
            fee_limits=[],
            window_epochs="200",
            expires_at="200",
        ),
        idempotency_key="r2-new-routes-mandate",
    )
    listed = real_cluster.sam.owner_client.list_approval_requests(status="PENDING")
    assert any(
        item.approval_request_digest == req.approval.approval_request_digest for item in listed.requests
    )


def test_r2_lazy_exports_do_not_load_crypto_or_runtime() -> None:
    """Ledger: none (subprocess). Importing agent_node & route contracts must not load crypto_pq, oqs, runtime, or store."""
    code = (
        "import sys\n"
        "import wwaa_services.agent_node\n"
        "import wwaa_services.agent_node.api_contract\n"
        "import wwaa_services.agent_node.border_contract\n"
        "import wwaa_services.agent_node.mesh_contract\n"
        "import wwaa_services.agent_node.hooks_contract\n"
        "forbidden = ('wwaa_core.crypto_pq', 'oqs', 'wwaa_services.agent_node.runtime', 'wwaa_services.agent_node.store')\n"
        "loaded = [m for m in sys.modules if any(m == f or m.startswith(f + '.') for f in forbidden)]\n"
        "assert not loaded, f'eagerly loaded forbidden modules: {loaded}'\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"lazy import check failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"
