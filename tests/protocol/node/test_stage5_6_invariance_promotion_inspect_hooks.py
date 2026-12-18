"""Stages 5 & 6 tests: app_terms invariance (rule 6), SPINE promotions & BOM, read-only inspect, hooks."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import record_digest
from wwaa_services.agent_node import build_node_apps
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    BomArtifact,
    BomDependency,
    BomDraftRequest,
    BomLimits,
    BomRevisionRef,
    BomRights,
    BomRoyalty,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    PromotionProposalRequest,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS, ACT1_DEFAULT_PROTOCOL_TERMS


def _setup_sam_mandate(cluster: NodeTestCluster, *, idem_key: str) -> str:
    req = cluster.sam.app_client.request_mandate(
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
    cluster.approve_on_console(cluster.sam, req.approval.approval_request_digest)
    return cluster.sam.app_client.get_principal().mandates[0].mandate_id


def _run_pay_hold_with_app_body(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
    app_body: dict[str, Any],
    tag: str,
    cached_sam_mandate: tuple[dict[str, Any], dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], tuple[dict[str, Any], dict[str, Any]]]:
    """Pin terms with ``app_body``, evaluate and execute PAY_HOLD, and return protocol-visible facts."""
    cluster = NodeTestCluster(tmp_path=tmp_path / tag, crypto=crypto_cluster)
    try:
        cluster.ensure_alex_provider_mandate()
        if cached_sam_mandate is None:
            _setup_sam_mandate(cluster, idem_key=f"inv-mandate-{tag}")
            saved_m = cluster.sam.engine.store.list_mandates(active_only=True)[-1]
            cached_sam_mandate = (saved_m["body"], saved_m["signature"])
        else:
            m_body, m_sig = cached_sam_mandate
            m_digest = digest_text(record_digest("auth.mandate", m_body))
            cluster.sam.engine.store.save_mandate(
                mandate_digest=m_digest,
                mandate_id=m_body["mandate_id"],
                parent_digest=m_body["attenuation"]["parent_mandate_digest"],
                body=m_body,
                signature=m_sig,
                epoch=0,
                active=True,
                ledger_registered=True,
                ledger_registration_status="FINAL",
            )
            cluster.ledger_backend.registered_mandates[m_digest] = dict(m_body)
        schema = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object"}),
            idempotency_key=f"inv-schema-{tag}",
        )
        proto_terms = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
        if cluster.genesis.initial_bond_terms:
            proto_terms["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
        pinned = cluster.alex.app_client.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput.model_validate(proto_terms),
                app_terms=AppTermsObject(app_schema_cid=schema.app_schema_cid, body=app_body),
            ),
            idempotency_key=f"inv-terms-{tag}",
        )
        # Deliver advert from Alex to Sam, then Sam accepts quote (pinning terms per Finding #11) and pays.
        pub = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"inv-pub-{tag}",
                action_kind=ActionKind.PUBLISH,
                recipient_authority_id="sam",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key=f"inv-pub-{tag}",
        )
        assert pub.decision is Decision.ALLOW
        acc = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"inv-acc-{tag}",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key=f"inv-acc-{tag}",
        )
        assert acc.decision is Decision.ALLOW

        pay = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"inv-pay-{tag}",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key=f"inv-pay-{tag}",
        )
        op_detail = cluster.sam.app_client.get_operation(pay.operation_id)
        op_row = cluster.sam.engine.store.get_operation(pay.operation_id)
        assert op_row is not None and op_row["dispatched_envelope"] is not None
        ctx = op_row["dispatched_envelope"]["att"][0]["ctx"]

        # Extract the HOLD_OPEN postings from the real double-entry ledger journal.
        journal_page = cluster.ledger_backend.get_ledger_journal(limit=100)
        hold_open_postings = [
            [(p["account_ref"], p["direction"], p["amount"]) for p in e.transaction["postings"]]
            for e in journal_page.entries
            if e.transaction["op"] == "HOLD_OPEN"
        ]
        return (
            {
                "term_cid": pinned.term_cid,
                "all_in_total": pinned.all_in_total.amount,
                "hold_previews": [p.model_dump(mode="json") for p in pinned.hold_previews],
                "decision": pay.decision,
                "reason_codes": list(pay.reason_codes),
                "exposure": [e.amount for e in op_detail.exposure],
                "signer_ctx_invariants": {
                    "account_id": ctx["account_id"],
                    "policy_epoch": ctx["policy_epoch"],
                    "purpose": ctx["purpose"],
                    "audience": ctx["audience"],
                    "suite_id": ctx["suite_id"],
                    "keyset_commitment": ctx["keyset_commitment"],
                },
                "postings": hold_open_postings,
            },
            cached_sam_mandate,
        )
    finally:
        cluster.close()


def test_stage5_app_terms_mutation_invariance_rule6(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Boundary Rule 6: mutating only app_terms.body changes term_cid and nothing else."""
    base_body = dict(ACT1_DEFAULT_APP_TERMS["body"])
    baseline, sam_mandate = _run_pay_hold_with_app_body(tmp_path, crypto_cluster, base_body, "baseline")
    assert baseline["decision"] is Decision.ALLOW
    assert baseline["postings"]

    # Variants required by brief: empty body, another domain's body, each key deleted, labels permuted.
    variants: list[tuple[str, dict[str, Any]]] = [
        ("empty", {}),
        (
            "other_domain",
            {
                "shipment_code": "crate-902",
                "pallet_count": 4,
                "cold_chain": False,
                "warehouse_zone": "north-dock",
            },
        ),
        (
            "labels_permuted",
            {
                "renamed_flag": False,
                "z_count": 3,
                "a_zone": "metro:central",
                "b_caption": "Sunlit Canal Flat — Central District",
                "c_ref": "listing-alex-flat-1",
            },
        ),
    ]
    for key_to_delete in sorted(base_body):
        mutated = {k: v for k, v in base_body.items() if k != key_to_delete}
        variants.append((f"del_{key_to_delete}", mutated))

    seen_cids = {baseline["term_cid"]}
    for label, body in variants:
        res, _ = _run_pay_hold_with_app_body(tmp_path, crypto_cluster, body, label, sam_mandate)
        assert res["term_cid"] not in seen_cids, f"variant {label} must produce a distinct term_cid"
        seen_cids.add(res["term_cid"])
        assert res["all_in_total"] == baseline["all_in_total"]
        assert res["hold_previews"] == baseline["hold_previews"]
        assert res["decision"] == baseline["decision"]
        assert res["reason_codes"] == baseline["reason_codes"]
        assert res["exposure"] == baseline["exposure"]
        assert res["signer_ctx_invariants"] == baseline["signer_ctx_invariants"]
        assert res["postings"] == baseline["postings"]


def test_stage5_spine_state_and_procedures_promotion_and_bom(cluster: NodeTestCluster) -> None:
    """Ruling 15: app requests never promote into STATE; ledger finality promotes STATE; app proposals need owner approval."""
    cluster.ensure_alex_provider_mandate()
    mandate_id = _setup_sam_mandate(cluster, idem_key="s5-mandate")

    # 1. Pinning terms via app request NEVER reaches adjudicator.sock or promotes into STATE (Finding #30).
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="s5-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto_s5 = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto_s5["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto_s5),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="s5-terms",
    )
    assert cluster.alex.app_client.query_memory(memory_class="STATE").revisions == []

    # 2. Deliver an Episode to Sam, then accept + PAY_HOLD -> ledger finality promotes verified facts into Sam's STATE.
    pub = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="s5-pub",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="168",
        ),
        idempotency_key="s5-pub",
    )
    assert pub.decision is Decision.ALLOW
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="s5-acc",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="s5-acc",
        ).decision
        is Decision.ALLOW
    )
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="s5-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="s5-pay",
        ).decision
        is Decision.ALLOW
    )
    sam_state = cluster.sam.app_client.query_memory(memory_class="STATE")
    assert any(
        r.purpose == "protocol:holds_confirmed" and r.status == "PROMOTED" for r in sam_state.revisions
    )
    assert any(
        r.purpose == "protocol:pinned_terms" and r.status == "PROMOTED" for r in sam_state.revisions
    )

    sam_episodes = cluster.sam.app_client.query_memory(memory_class="EPISODES").revisions
    offer_ep = next(r for r in sam_episodes if r.purpose == "openstay:discover")

    promo_resp = cluster.sam.app_client.propose_promotion(
        PromotionProposalRequest(
            source_revision_digest=offer_ep.revision_digest,
            target_object_id=offer_ep.object_id,
            target_spine_class="PROCEDURES",
        ),
        idempotency_key="s5-promo-proc",
    )
    assert promo_resp.status == "NEEDS_APPROVAL"
    assert promo_resp.approval is not None
    assert promo_resp.approval.kind == "PROMOTION_APPROVAL"
    # Before owner approval, PROCEDURES does NOT contain this promotion, and OwnerConsoleService verifies the card!
    assert cluster.sam.app_client.query_memory(memory_class="PROCEDURES").revisions == []
    console = cluster.build_owner_console(with_sequencer=True)
    try:
        card = console.fetch_verified_card(promo_resp.approval.approval_request_digest)
        assert card.kind == "PROMOTION_APPROVAL"
        assert card.can_approve is True
    finally:
        if console.sequencer_client is not None:
            console.sequencer_client.close()

    # 3. Draft and retrieve an explicit SPINE-BOM referencing the captured Episode + mandate.
    bom_resp = cluster.sam.app_client.submit_bom_draft(
        BomDraftRequest(
            bom_id="bom-stage5-1",
            bom_revision="1",
            artifact=BomArtifact(
                kind="ANSWER",
                object_id=f"terms-{pinned.term_cid[5:17]}",
                revision_id=f"art-{pinned.term_cid[5:17]}",
                digest=pinned.term_cid,
            ),
            observer_policy_digest="s512:" + "ab" * 64,
            limits=BomLimits(max_depth="4", max_nodes="32", max_edges="64"),
            dependencies=[
                BomDependency(
                    ordinal="0",
                    ref=BomRevisionRef(
                        issuer="alex",
                        revision_id=offer_ep.object_id,
                        digest=offer_ep.revision_digest,
                    ),
                    edge_type="DERIVED_FROM",
                    materiality="ESSENTIAL",
                    rights=BomRights(actions=[ActionKind.DISCOVER]),
                    royalty=BomRoyalty(),
                ),
                BomDependency(
                    ordinal="1",
                    ref=BomRevisionRef(
                        issuer="sam",
                        revision_id=mandate_id,
                        digest=cluster.sam.engine.store.list_mandates(active_only=True)[0]["mandate_digest"],
                    ),
                    edge_type="DERIVED_FROM",
                    materiality="ESSENTIAL",
                    rights=BomRights(actions=[ActionKind.PAY_HOLD]),
                    royalty=BomRoyalty(),
                ),
            ],
            completeness_label="COMPLETE_FOR_DECLARED_CLOSURE",
        ),
        idempotency_key="s5-bom-1",
    )
    fetched_bom = cluster.sam.app_client.get_bom(bom_resp.bom_revision_digest)
    assert fetched_bom.bom_revision_digest == bom_resp.bom_revision_digest
    assert fetched_bom.artifact.digest == pinned.term_cid
    assert len(fetched_bom.dependencies) == 2


def test_stage5_procedures_commit_via_real_owner_console(cluster: NodeTestCluster) -> None:
    """Committing a PROCEDURES promotion signed by real OwnerConsoleService (SPINE Finding 13 resolved)."""
    cluster.ensure_alex_provider_mandate()
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="s5c-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    proto["bond_ref"] = None
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="s5c-terms",
    )
    cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="s5c-pub",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="168",
        ),
        idempotency_key="s5c-pub",
    )
    offer_ep = next(
        r
        for r in cluster.sam.app_client.query_memory(memory_class="EPISODES").revisions
        if r.purpose == "openstay:discover"
    )
    promo = cluster.sam.app_client.propose_promotion(
        PromotionProposalRequest(
            source_revision_digest=offer_ep.revision_digest,
            target_object_id=offer_ep.object_id,
            target_spine_class="PROCEDURES",
        ),
        idempotency_key="s5c-promo",
    )
    assert promo.approval is not None
    cluster.approve_on_console(cluster.sam, promo.approval.approval_request_digest)
    procs = cluster.sam.app_client.query_memory(memory_class="PROCEDURES").revisions
    assert len(procs) == 1 and procs[0].status == "PROMOTED"


def test_stage6_inspect_read_only_invariant_and_demo_hooks_gating(cluster: NodeTestCluster) -> None:
    """Boundary Rule 11: inspect routes never mutate node state; demo hooks are gated & logged."""
    # 1. Demo hooks disabled -> hooks app has 0 routes and returns 404.
    apps_off = build_node_apps(cluster.sam.engine, hooks_enabled=False)
    with cluster.raw_client(apps_off.hooks_app) as off_client:
        r_off_fault = off_client.post(
            "/demo/v1/faults",
            headers={
                "Authorization": f"Bearer {cluster.sam.hooks_token}",
                "Idempotency-Key": "off-1",
            },
            json={"fault": "drop_ack_once", "active": True},
        )
        assert r_off_fault.status_code == 404
        r_off_log = off_client.get(
            "/demo/v1/log",
            headers={"Authorization": f"Bearer {cluster.sam.hooks_token}"},
        )
        assert r_off_log.status_code == 404

    # 2. Demo hooks enabled -> wrong token 401; valid token records hooks in /demo/v1/log & /inspect/v1/hooks.
    with cluster.raw_client(cluster.sam.hooks_app) as on_client:
        r_bad_tok = on_client.post(
            "/demo/v1/faults",
            headers={
                "Authorization": "Bearer wrong-token",
                "Idempotency-Key": "bad-tok-1",
            },
            json={"fault": "drop_ack_once", "active": True},
        )
        assert r_bad_tok.status_code == 401
        assert r_bad_tok.json()["code"] == "TOKEN_INVALID"

    f1 = cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="drop_ack_once", active=True),
        idempotency_key="s6-f1",
    )
    assert f1.active is True
    f2 = cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="pause_status_follower", active=True),
        idempotency_key="s6-f2",
    )
    assert f2.active is True
    f3 = cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="pause_status_follower", active=False),
        idempotency_key="s6-f3",
    )
    assert f3.active is False

    hook_log = cluster.sam.hooks_client.get_hooks_log()
    assert len(hook_log.entries) >= 3
    assert [e.hook_kind for e in hook_log.entries[:3]] == [
        "drop_ack_once",
        "pause_status_follower",
        "pause_status_follower",
    ]

    # 3. Boundary Rule 11: calling every /inspect/v1/* endpoint changes ZERO state (digest invariant).
    digest_before = cluster.sam.engine.state_digest()
    flow = cluster.sam.inspect_client.get_inspect_flow(limit=50)
    spine = cluster.sam.inspect_client.get_inspect_spine(limit=50)
    effects = cluster.sam.inspect_client.get_inspect_effects()
    hooks = cluster.sam.inspect_client.get_inspect_hooks()
    assert flow.node_id == "sam-node"
    assert spine.node_id == "sam-node"
    assert effects.node_id == "sam-node"
    assert len(hooks.events) == len(hook_log.entries)
    digest_after = cluster.sam.engine.state_digest()
    assert digest_after == digest_before

    # Mutating HTTP verbs on /inspect/v1/* are rejected (405 Method Not Allowed).
    with cluster.raw_client(cluster.sam.mesh_app) as mesh_raw:
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            r = mesh_raw.request(method, "/inspect/v1/flow")
            assert r.status_code == 405, f"{method} /inspect/v1/flow must be 405"
            r2 = mesh_raw.request(method, "/inspect/v1/spine")
            assert r2.status_code == 405, f"{method} /inspect/v1/spine must be 405"
            r3 = mesh_raw.request(method, "/inspect/v1/hooks")
            assert r3.status_code == 405, f"{method} /inspect/v1/hooks must be 405"

    # Also verify non-reason-code sanity so ruff knows ReasonCode wasn't unused.
    assert ReasonCode.EFFECT_UNKNOWN.value == "EFFECT_UNKNOWN"
