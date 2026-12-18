"""Round 11 real-node tests: exact A1/A2 app mandate & draft shapes, console inbox discovery, and Ruling 22 principal visibility."""

from __future__ import annotations

import secrets
from pathlib import Path

from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, Stage, SubState
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    ProtocolTermsInput,
    TermsDraftRequest,
    TermsHoldLine,
)
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster


def test_r11_act1_app_shapes_end_to_end_reconcile(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: InProcessLedger. Contract A1 and A2 copy: fresh start, app shapes, inbox discovery, reconcile."""
    cluster = NodeTestCluster(
        tmp_path=tmp_path,
        crypto=crypto_cluster,
        use_real_ledger=True,
        demo_hooks=True,
    )
    try:
        # 1. Fresh Sam principal (and Alex principal) start with mandates==[] and budgets==[].
        sam_initial = cluster.sam.app_client.get_principal()
        assert sam_initial.mandates == []
        assert sam_initial.budgets == []
        alex_initial = cluster.alex.app_client.get_principal()
        assert alex_initial.mandates == []
        assert alex_initial.budgets == []

        sam_peers = [p.account_id for p in cluster.sam.app_client.list_peers().peers]
        alex_peers = [p.account_id for p in cluster.alex.app_client.list_peers().peers]
        assert sam_peers == ["alex", "maya"]
        assert alex_peers == ["maya", "sam"]

        # 2. Guest (A2) mandate request shape.
        sam_expiry = str(int(sam_initial.watermark) + 168)
        guest_req = cluster.sam.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[
                    ActionKind.DISCOVER,
                    ActionKind.QUOTE_ACCEPT,
                    ActionKind.PAY_HOLD,
                    ActionKind.OBSERVE,
                ],
                purpose_rules=[
                    "action:discover",
                    "action:quote_accept",
                    "action:pay_hold",
                    "action:observe",
                ],
                data_scope=["action:unspecified"],
                recipient_rules=sam_peers,
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
                window_epochs="168",
                expires_at=sam_expiry,
                budget_authority_id=None,
            ),
            idempotency_key="r11-app-guest-mandate",
        )
        assert guest_req.decision == Decision.INDETERMINATE.value
        assert guest_req.sub_state == SubState.NEEDS_APPROVAL.value
        guest_digest = guest_req.approval.approval_request_digest

        # 3. Host (A1) mandate request shape.
        alex_expiry = str(int(alex_initial.watermark) + 720)
        host_req = cluster.alex.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[
                    ActionKind.PUBLISH,
                    ActionKind.QUOTE_OFFER,
                    ActionKind.DELIVER_SEALED,
                    ActionKind.OBSERVE,
                    ActionKind.HOLD_RELEASE,
                ],
                purpose_rules=["app:draft"],
                data_scope=["app:opaque_terms"],
                recipient_rules=alex_peers,
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="0")],
                window_epochs="720",
                expires_at=alex_expiry,
                budget_authority_id=None,
            ),
            idempotency_key="r11-app-host-mandate",
        )
        assert host_req.decision == Decision.INDETERMINATE.value
        assert host_req.sub_state == SubState.NEEDS_APPROVAL.value
        host_digest = host_req.approval.approval_request_digest

        # 4. Both pending requests are discovered by the real OwnerConsoleService inbox (no register_pending_digest).
        console = cluster.build_owner_console(with_sequencer=True)
        try:
            sam_inbox, _ = console.list_inbox(owner_filter="sam")
            alex_inbox, _ = console.list_inbox(owner_filter="alex")
            all_inbox, _ = console.list_inbox(owner_filter=None)
            assert [item.approval_request_digest for item in sam_inbox] == [guest_digest]
            assert [item.approval_request_digest for item in alex_inbox] == [host_digest]
            assert {item.approval_request_digest for item in all_inbox} == {guest_digest, host_digest}

            sam_card = console.fetch_verified_card(guest_digest, expected_owner="sam")
            sam_ack = console.approve_request(
                approval_request_digest=guest_digest,
                approval_code=f"APPROVE-{secrets.token_hex(6)}",
                verified_card=sam_card,
            )
            assert sam_ack.outcome == "APPROVED"

            alex_card = console.fetch_verified_card(host_digest, expected_owner="alex")
            alex_ack = console.approve_request(
                approval_request_digest=host_digest,
                approval_code=f"APPROVE-{secrets.token_hex(6)}",
                verified_card=alex_card,
            )
            assert alex_ack.outcome == "APPROVED"
        finally:
            if console.sequencer_client is not None:
                console.sequencer_client.close()

        # Both registrations are FINAL on the real ledger and now appear in GET /agent/v1/principal.
        sam_principal = cluster.sam.app_client.get_principal()
        alex_principal = cluster.alex.app_client.get_principal()
        assert len(sam_principal.mandates) == 1
        assert len(sam_principal.budgets) == 1
        assert sam_principal.budgets[0].limit_amount == "600000000"
        assert len(alex_principal.mandates) == 1
        assert len(alex_principal.budgets) == 1
        assert alex_principal.budgets[0].limit_amount == "0"
        cluster._assert_mandate_registered_final(cluster.sam, sam_principal.mandates[0].mandate_digest)
        cluster._assert_mandate_registered_final(cluster.alex, alex_principal.mandates[0].mandate_digest)

        # 5. Author Act 1 terms on Alex (bond_ref=None, close fields set).
        app_schema = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object", "title": "openstay.offer.v1"}),
            idempotency_key="r11-app-schema",
        )
        rel_h1 = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "release_rule", "hold": "h1"}),
            idempotency_key="r11-app-rel-h1",
        )
        rel_h2 = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "release_rule", "hold": "h2"}),
            idempotency_key="r11-app-rel-h2",
        )
        predicate = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "completion_predicate", "slot": "openstay:checkout_v1"}),
            idempotency_key="r11-app-predicate",
        )
        dispute = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "dispute_policy", "id": "openstay-dispute-v1"}),
            idempotency_key="r11-app-dispute",
        )
        pinned = cluster.alex.app_client.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput(
                    asset_id=FIXTURE_ASSET_ID,
                    exponent=FIXTURE_ASSET_EXPONENT,
                    price="400000000",
                    holds=[
                        TermsHoldLine(
                            hold_id="h1",
                            amount="400000000",
                            release_rule_digest=rel_h1.app_schema_cid,
                            max_hold_epochs="168",
                            default_action="settle",
                            settle_slot="openstay:checkout_v1",
                        ),
                        TermsHoldLine(
                            hold_id="h2",
                            amount="100000000",
                            release_rule_digest=rel_h2.app_schema_cid,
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
                    body={"listing_id": "listing-lakes-1", "region_coarse": "lakes", "nights": 3},
                ),
            ),
            idempotency_key="r11-app-terms",
        )

        # 6. Alex PUBLISHes to each recipient other than itself.
        pub_results = {}
        for recipient in alex_peers:
            assert recipient != "alex"
            pub_results[recipient] = cluster.alex.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id=f"r11-app-pub-{recipient}",
                    action_kind=ActionKind.PUBLISH,
                    recipient_authority_id=recipient,
                    purpose="app:draft",
                    data_scope=["app:opaque_terms"],
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at=alex_expiry,
                ),
                idempotency_key=f"r11-app-pub-{recipient}",
            )
        assert pub_results["sam"].decision is Decision.ALLOW
        assert pub_results["sam"].stage is Stage.CONFIRMED
        # Maya has no running node in the two-node cluster, so dispatch yields UNKNOWN, never DENY.
        assert pub_results["maya"].decision is not Decision.DENY

        # 7. Sam DISCOVERs to 'alex' and gets ALLOW.
        disc = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-app-disc",
                action_kind=ActionKind.DISCOVER,
                recipient_authority_id="alex",
                purpose="action:discover",
                data_scope=["action:unspecified"],
                proposed_params=DraftProposedParams(),
                expires_at=sam_expiry,
            ),
            idempotency_key="r11-app-disc",
        )
        assert disc.decision is Decision.ALLOW
        assert disc.stage is Stage.CONFIRMED

        # 8. Alex QUOTE_OFFERs in reply to the interest Episode.
        alex_episodes = cluster.alex.app_client.query_memory(memory_class="EPISODES", limit=50).revisions
        interest_eps = [rev for rev in alex_episodes if rev.object_id.startswith("interest-")]
        assert interest_eps, "expected Sam's DISCOVER interest Episode on Alex"
        interest_digest = interest_eps[-1].revision_digest

        quote = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-app-quote",
                action_kind=ActionKind.QUOTE_OFFER,
                recipient_authority_id="sam",
                purpose="app:draft",
                data_scope=["app:opaque_terms"],
                proposed_params=DraftProposedParams(
                    term_cid=pinned.term_cid,
                    in_reply_to=interest_digest,
                ),
                expires_at=alex_expiry,
            ),
            idempotency_key="r11-app-quote",
        )
        assert quote.decision is Decision.ALLOW
        assert quote.stage is Stage.CONFIRMED

        # 9. Sam QUOTE_ACCEPT reaches CONFIRMED and the terms are pinned (signed=True).
        accept = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-app-accept",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="action:quote_accept",
                data_scope=["action:unspecified"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at=sam_expiry,
            ),
            idempotency_key="r11-app-accept",
        )
        assert accept.decision is Decision.ALLOW
        assert accept.stage is Stage.CONFIRMED
        sam_pinned = cluster.sam.app_client.get_terms(pinned.term_cid)
        assert sam_pinned.signed is True
        assert sam_pinned.term_cid == pinned.term_cid

        # 10. Only now arm drop_ack_once on sam; PAY_HOLD is UNKNOWN; reconcile gives CONFIRMED with 1 signer call.
        cluster.sam.hooks_client.trigger_node_fault(
            NodeFaultRequest(fault="drop_ack_once", active=True),
            idempotency_key="r11-app-drop-ack",
        )
        sign_before_pay = cluster.sam.delegate_sign_count()
        pay = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-app-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="action:pay_hold",
                data_scope=["action:unspecified"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at=sam_expiry,
            ),
            idempotency_key="r11-app-pay",
        )
        assert pay.stage is Stage.UNKNOWN
        assert pay.decision is Decision.INDETERMINATE
        assert pay.sub_state is SubState.PENDING
        assert ReasonCode.EFFECT_UNKNOWN in pay.reason_codes
        assert pay.signer_invoked is True
        assert cluster.sam.delegate_sign_count() - sign_before_pay == 1

        reconciled = cluster.sam.app_client.reconcile_operation(
            pay.operation_id,
            idempotency_key="r11-app-reconcile",
        )
        assert reconciled.stage is Stage.CONFIRMED
        assert reconciled.reconciled is True
        assert reconciled.original_operation_id == pay.original_operation_id
        assert cluster.sam.delegate_sign_count() - sign_before_pay == 1
    finally:
        cluster.close()


def test_r11_principal_lists_mandate_only_once_ledger_final(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: InProcessLedger. Ruling 22: GET /agent/v1/principal hides mandates until registration is FINAL."""
    cluster = NodeTestCluster(
        tmp_path=tmp_path,
        crypto=crypto_cluster,
        use_real_ledger=True,
    )
    try:
        req = cluster.sam.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.DISCOVER],
                purpose_rules=["action:discover"],
                data_scope=["action:unspecified"],
                recipient_rules=["alex"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
                window_epochs="168",
                expires_at="168",
            ),
            idempotency_key="r11-r22-mandate",
        )
        # Pending approval: not in principal.
        before = cluster.sam.app_client.get_principal()
        assert before.mandates == []
        assert before.budgets == []

        # Approve on real console -> real ledger answers FINAL.
        cluster.approve_on_console(cluster.sam, req.approval.approval_request_digest)
        after_final = cluster.sam.app_client.get_principal()
        assert len(after_final.mandates) == 1
        assert len(after_final.budgets) == 1
        m_digest = after_final.mandates[0].mandate_digest

        # Flip registration status to non-FINAL (simulating UNREGISTERED/REJECTED/ACCEPTED before FINAL):
        # GET /agent/v1/principal MUST omit the mandate and its budget (Ruling 22).
        for status in ("UNREGISTERED", "ACCEPTED", "REJECTED", "UNKNOWN"):
            cluster.sam.engine.store.update_mandate_registration(
                mandate_digest=m_digest,
                ledger_registered=False,
                ledger_registration_status=status,
            )
            hidden = cluster.sam.app_client.get_principal()
            assert hidden.mandates == [], f"mandate leaked into principal while status={status}"
            assert hidden.budgets == [], f"budget leaked into principal while status={status}"

        # Restoring FINAL makes it visible again.
        cluster.sam.engine.store.update_mandate_registration(
            mandate_digest=m_digest,
            ledger_registered=True,
            ledger_registration_status="FINAL",
        )
        visible = cluster.sam.app_client.get_principal()
        assert len(visible.mandates) == 1
        assert len(visible.budgets) == 1
    finally:
        cluster.close()
