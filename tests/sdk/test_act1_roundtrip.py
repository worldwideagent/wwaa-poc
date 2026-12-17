"""End-to-end SDK client round-trip tests against the recorded Act 1 stub node.

Runs inside ``wwaa-poc/app-test:local`` with ONLY ``sdk/``, ``tests/sdk/``,
``tests/stubnode/``, and ``protocol/schemas/openapi/`` mounted (zero protocol code).
"""

from __future__ import annotations

import base64

import pytest
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    BomArtifact,
    BomDraftRequest,
    BomLimits,
    BundleExportRequest,
    BundleImportRequest,
    Decision,
    DraftIntentRequest,
    DraftProposedParams,
    EpisodeIngestRequest,
    IdempotencyKeyReusedError,
    MandateRequestInput,
    PromotionProposalRequest,
    ProtocolTermsInput,
    ReasonCode,
    SealedCreateRequest,
    Stage,
    SubState,
    TermsDraftRequest,
    TermsHoldLine,
)

from tests.stubnode import act1, build_act1_stub_node


def _make_client(stub) -> AgentClient:
    return AgentClient(
        base_url="http://sam-node:7100",
        token=stub.token,
        transport=stub.transport(),
    )


@pytest.mark.unit
def test_act1_full_flow_with_lost_ack_reconcile_sealed_and_bom() -> None:
    stub = build_act1_stub_node(simulate_lost_ack=True)
    with _make_client(stub) as client:
        # 0. Health, meta, initial principal / balances / holds.
        health = client.get_health()
        assert health.status == "ok"
        assert health.account_id == act1.ACT1_SAM_ACCOUNT

        meta = client.get_meta()
        assert meta.api_version == "v1"
        assert ActionKind.PAY_HOLD in meta.action_kinds
        assert "read" in meta.capabilities

        principal0 = client.get_principal()
        assert len(principal0.mandates) == 1
        assert principal0.budgets[0].limit_amount == act1.ACT1_MANDATE_LIMIT
        assert principal0.budgets[0].remaining_amount == act1.ACT1_MANDATE_LIMIT

        # 1. Mandate hand-off link to owner console.
        mandate_req = client.request_mandate(
            MandateRequestInput(
                allowed_actions=[
                    ActionKind.DISCOVER,
                    ActionKind.QUOTE_ACCEPT,
                    ActionKind.PAY_HOLD,
                    ActionKind.OBSERVE,
                ],
                recipient_rules=[act1.ACT1_ALEX_ACCOUNT],
                purpose_rules=["openstay:discover", "openstay:quote", "openstay:book"],
                data_scope=["openstay:region_coarse"],
                per_asset_limits=[
                    AssetLimitView(asset_id=act1.FIXTURE_ASSET_ID, max_amount=act1.ACT1_MANDATE_LIMIT)
                ],
                window_epochs="168",
                expires_at="168",
            ),
            idempotency_key="act1-mandate-1",
        )
        assert mandate_req.decision == "INDETERMINATE"
        assert mandate_req.sub_state == "NEEDS_APPROVAL"
        assert mandate_req.approval.url.startswith("http://owner.localhost:8088/approve/")
        handoff = client.get_approval(mandate_req.approval.approval_request_digest)
        assert handoff.url == mandate_req.approval.url

        # 2. Register app schema and run discovery draft.
        reg = client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object", "title": "OpenStayV1"}),
            idempotency_key="act1-schema-1",
        )
        assert reg.app_schema_cid == act1.ACT1_APP_SCHEMA_CID

        discover = client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-discover-1",
                action_kind=ActionKind.DISCOVER,
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                proposed_params=DraftProposedParams(),
                expires_at="168",
            ),
            idempotency_key="act1-discover-1",
        )
        assert discover.decision is Decision.ALLOW
        assert discover.stage is Stage.CONFIRMED
        assert discover.signer_invoked is True

        poller = client.poller(wait_ms=0)
        page1 = poller.poll_once()
        assert any(ev.kind == "episode.captured" for ev in page1.events)
        cursor = page1.next_cursor

        # 3. Submit unsigned terms draft (node canonicalises/hashes) and read pinned terms.
        pinned = client.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput(
                    asset_id=act1.FIXTURE_ASSET_ID,
                    exponent=act1.FIXTURE_ASSET_EXPONENT,
                    price=act1.ACT1_PRIMARY_PRINCIPAL,
                    holds=[
                        TermsHoldLine(
                            hold_id=act1.ACT1_HOLD_PRIMARY_ID,
                            amount=act1.ACT1_PRIMARY_PRINCIPAL,
                            release_rule_digest=act1.ACT1_RELEASE_RULE_PRIMARY,
                            max_hold_epochs="168",
                        ),
                        TermsHoldLine(
                            hold_id=act1.ACT1_HOLD_SECONDARY_ID,
                            amount=act1.ACT1_SECONDARY_PRINCIPAL,
                            release_rule_digest=act1.ACT1_RELEASE_RULE_SECONDARY,
                            max_hold_epochs="168",
                        ),
                    ],
                    completion_predicate_digest=act1.ACT1_COMPLETION_PREDICATE,
                    dispute_policy_digest=act1.ACT1_DISPUTE_POLICY,
                    observation_slots=["openstay:checkout_v1"],
                    bond_ref=act1.ACT1_BOND_REF,
                ),
                app_terms=AppTermsObject(
                    app_schema_cid=act1.ACT1_APP_SCHEMA_CID,
                    body=act1.ACT1_DEFAULT_APP_TERMS["body"],
                ),
            ),
            idempotency_key="act1-terms-1",
        )
        assert pinned.term_cid == act1.ACT1_TERM_CID
        assert pinned.all_in_total.amount == act1.ACT1_TOTAL_LOCKED
        assert len(pinned.hold_previews) == 2

        pinned_read = client.get_terms(pinned.term_cid)
        assert pinned_read == pinned

        # 4. Accept quote.
        quote_accept = client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-quote-1",
                action_kind=ActionKind.QUOTE_ACCEPT,
                purpose="openstay:quote",
                data_scope=["openstay:terms_summary"],
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-quote-accept-1",
        )
        assert quote_accept.decision is Decision.ALLOW
        assert quote_accept.term_cid == pinned.term_cid

        # 5. Pay hold with lost acknowledgement -> INDETERMINATE / PENDING / Stage.UNKNOWN.
        pay_hold = client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-hold-1",
                action_kind=ActionKind.PAY_HOLD,
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-pay-hold-1",
        )
        assert pay_hold.decision is Decision.INDETERMINATE
        assert pay_hold.sub_state is SubState.PENDING
        assert pay_hold.stage is Stage.UNKNOWN
        assert pay_hold.reason_codes == [ReasonCode.EFFECT_UNKNOWN]
        assert pay_hold.signer_invoked is True

        # Budget still counts UNKNOWN exposure!
        principal_unknown = client.get_principal()
        assert principal_unknown.budgets[0].unknown_amount == act1.ACT1_TOTAL_LOCKED
        assert principal_unknown.budgets[0].remaining_amount == act1.ACT1_REMAINING_WHILE_LOCKED

        op_unknown = client.get_operation(pay_hold.operation_id)
        assert op_unknown.stage is Stage.UNKNOWN
        assert op_unknown.reconciled is False

        # Reconcile under the original operation_id (no re-dispatch, no double booking).
        op_reconciled = client.reconcile_operation(
            pay_hold.operation_id,
            idempotency_key="act1-reconcile-1",
            note="reconcile lost hold ack",
        )
        assert op_reconciled.operation_id == pay_hold.operation_id
        assert op_reconciled.original_operation_id == pay_hold.original_operation_id
        assert op_reconciled.reconciled is True
        assert op_reconciled.stage is Stage.CONFIRMED
        assert op_reconciled.decision is Decision.ALLOW

        holds_open = client.list_holds()
        assert len(holds_open.holds) == 2
        assert all(h.state == "OPEN" for h in holds_open.holds)

        page2 = poller.poll_once(cursor=cursor)
        cursor = page2.next_cursor
        kinds2 = [ev.kind for ev in page2.events]
        assert "operation.updated" in kinds2
        assert "hold.updated" in kinds2
        assert "sealed.received" in kinds2
        sealed_evt = next(ev for ev in page2.events if ev.kind == "sealed.received")
        assert sealed_evt.sealed_id == act1.ACT1_SEALED_ID
        assert "access_code" not in sealed_evt.payload

        # 6. Open sealed delivery (requires sealed.open; stub verifies Cache-Control: no-store).
        opened = client.open_sealed(
            act1.ACT1_SEALED_ID,
            purpose="openstay:access",
            idempotency_key="act1-open-sealed-1",
        )
        assert opened.sealed_id == act1.ACT1_SEALED_ID
        assert opened.plaintext["access_code"] == "482910"

        # 7. Checkout observation & settlement + SPINE-BOM receipt.
        settle = client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-checkout-1",
                action_kind=ActionKind.OBSERVE,
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="act1-checkout-1",
        )
        assert settle.decision is Decision.ALLOW
        assert settle.stage is Stage.SETTLED
        assert settle.bom_revision_digest == act1.ACT1_BOM_DIGEST

        balances_final = client.get_balances()
        assert balances_final.balances[0].live == act1.ACT1_SPENDABLE_AFTER_SETTLE

        principal_final = client.get_principal()
        assert principal_final.budgets[0].spent_amount == act1.ACT1_PAYER_NET_COST
        assert principal_final.budgets[0].remaining_amount == act1.ACT1_REMAINING_AFTER_SETTLE

        holds_final = {h.hold_id: h.state for h in client.list_holds().holds}
        assert holds_final == {
            act1.ACT1_HOLD_PRIMARY_ID: "SETTLED",
            act1.ACT1_HOLD_SECONDARY_ID: "RELEASED",
        }

        page3 = poller.poll_once(cursor=cursor)
        assert any(ev.kind == "receipt.final" for ev in page3.events)

        bom = client.get_bom(act1.ACT1_BOM_DIGEST)
        assert bom.completeness_label == "COMPLETE_FOR_DECLARED_CLOSURE"
        assert len(bom.dependencies) == 2


@pytest.mark.unit
def test_spine_sealed_create_bundles_and_idempotency_roundtrips() -> None:
    stub = build_act1_stub_node()
    with _make_client(stub) as client:
        # Ingest external material as captured Episode.
        ep = client.ingest_episode(
            EpisodeIngestRequest(
                object_id="ext-module-1",
                purpose="openstay:module",
                app_schema_cid=act1.ACT1_APP_SCHEMA_CID,
                payload={"module_name": "verifier-v1"},
            ),
            idempotency_key="ep-1",
        )
        assert ep.spine_class == "EPISODES"
        assert ep.status == "CAPTURED"

        # Same idempotency key + same body returns identical result.
        ep_replay = client.ingest_episode(
            EpisodeIngestRequest(
                object_id="ext-module-1",
                purpose="openstay:module",
                app_schema_cid=act1.ACT1_APP_SCHEMA_CID,
                payload={"module_name": "verifier-v1"},
            ),
            idempotency_key="ep-1",
        )
        assert ep_replay == ep

        # Same idempotency key + different body raises IdempotencyKeyReusedError (409).
        with pytest.raises(IdempotencyKeyReusedError) as exc_info:
            client.ingest_episode(
                EpisodeIngestRequest(
                    object_id="ext-module-1",
                    purpose="openstay:module",
                    app_schema_cid=act1.ACT1_APP_SCHEMA_CID,
                    payload={"module_name": "tampered"},
                ),
                idempotency_key="ep-1",
            )
        assert exc_info.value.status_code == 409

        # Query SPINE & read single revision.
        queried = client.query_spine(spine_class="EPISODES", object_id="ext-module-1")
        assert len(queried.revisions) == 1
        rev = client.get_spine_revision(ep.revision_digest)
        assert rev.revision_digest == ep.revision_digest
        assert rev.status == "CAPTURED"

        # Request promotion into PROCEDURES -> NEEDS_APPROVAL + owner-console hand-off.
        promo = client.request_promotion(
            PromotionProposalRequest(
                source_revision_digest=ep.revision_digest,
                target_object_id="proc-verifier-1",
                target_spine_class="PROCEDURES",
            ),
            idempotency_key="promo-1",
        )
        assert promo.status == "NEEDS_APPROVAL"
        assert promo.approval is not None
        assert promo.approval.kind == "PROMOTION_APPROVAL"
        assert client.get_promotion_proposal(promo.proposal_id) == promo

        # Submit BOM draft & read back.
        bom = client.submit_bom_draft(
            BomDraftRequest(
                bom_id="bom-draft-1",
                bom_revision="1",
                artifact=BomArtifact(
                    kind="PROCEDURE",
                    object_id="proc-verifier-1",
                    revision_id="rev-1",
                    digest=ep.revision_digest,
                ),
                observer_policy_digest=act1.ACT1_OBSERVER_POLICY_DIGEST,
                limits=BomLimits(max_depth="4", max_nodes="16", max_edges="32"),
                completeness_label="COMPLETE_FOR_DECLARED_CLOSURE",
            ),
            idempotency_key="bom-1",
        )
        assert client.get_bom(bom.bom_revision_digest) == bom

        # Create sealed delivery.
        sealed = client.create_sealed(
            SealedCreateRequest(
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                term_cid=act1.ACT1_TERM_CID,
                valid_not_before="1",
                valid_expires_at="168",
                plaintext={"token": "opaque-123"},
            ),
            idempotency_key="seal-create-1",
        )
        assert sealed.decision is Decision.ALLOW
        assert sealed.sealed_id is not None

        # Bundle export & import round trip.
        exp = client.request_bundle_export(
            BundleExportRequest(
                target_delegate_key_id=act1.fixture_digest(0x99),
                target_node_id="nomad-node",
            ),
            idempotency_key="bundle-exp-1",
        )
        assert exp.status == "NEEDS_APPROVAL"
        assert exp.approval is not None
        assert client.get_bundle(exp.bundle_id) == exp

        imp = client.request_bundle_import(
            BundleImportRequest(bundle_b64=base64.b64encode(b"opaque-bundle").decode("ascii")),
            idempotency_key="bundle-imp-1",
        )
        assert imp.status == "IMPORTED"
        assert imp.import_report is not None
        assert imp.import_report.verify2_equal is True

        # Out-of-mandate draft -> DENY with zero signer calls, visible via list_operations.
        denied = client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-rogue-1",
                action_kind=ActionKind.TRANSFER,
                purpose="openstay:rogue",
                data_scope=[],
                recipient_authority_id="acct-attacker",
                proposed_params=DraftProposedParams(),
                expires_at="168",
            ),
            idempotency_key="rogue-1",
        )
        assert denied.decision is Decision.DENY
        assert denied.reason_codes == [ReasonCode.ACTION_NOT_IN_MANDATE]
        assert denied.signer_invoked is False

        denied_ops = client.list_operations(stage=Stage.DENIED)
        assert any(o.operation_id == denied.operation_id for o in denied_ops.operations)
