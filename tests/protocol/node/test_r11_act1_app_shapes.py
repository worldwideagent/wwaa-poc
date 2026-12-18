"""Round 11 & 12 real-node tests: exact A1/A2 app mandate & draft shapes through release, negative legs, and Ruling 22/23 invariants."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.demurrage_q64 import Account, value_at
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
    SealedCreateRequest,
    TermsDraftRequest,
    TermsHoldLine,
)
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest

from tests.protocol.node.conftest import (
    REPO_ROOT,
    LocalApiError,
    NodeTestCluster,
    SessionCryptoCluster,
)

GOLDEN_PATH = REPO_ROOT / "tests" / "fixtures" / "contract" / "golden_numbers.json"


def _load_golden_act1() -> dict[str, Any]:
    return dict(json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))["act1"])


def _live_by_kind(balances: list[Any], kind: str) -> int:
    return sum(int(entry.live) for entry in balances if entry.kind == kind)


def test_r11_act1_app_shapes_end_to_end_reconcile(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: InProcessLedger. Full Act 1 app contract: fresh start, app shapes, reconcile, sealed, co-signed settle, release, negative legs, and golden numbers."""
    golden = _load_golden_act1()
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

        # 3. Host (A1) mandate request shape (D3 / Ruling 23: purpose_rules includes action:observe).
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
                purpose_rules=["app:draft", "action:observe"],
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

        # 9a. Negative leg (BOOK-03): QUOTE_ACCEPT carrying non-pinned app_terms -> DENY TERM_CID_MISMATCH, 0 signer calls.
        non_pinned_app_terms = AppTermsObject(
            app_schema_cid=app_schema.app_schema_cid,
            body={"offer_ref": "guest-local-words-not-pinned"},
        )
        sam_signs_before_bad_accept = cluster.sam.delegate_sign_count()
        bad_accept = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r12-app-accept-bad-terms",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="action:quote_accept",
                data_scope=["action:unspecified"],
                proposed_params=DraftProposedParams(
                    term_cid=pinned.term_cid,
                    app_terms=non_pinned_app_terms,
                ),
                expires_at=sam_expiry,
            ),
            idempotency_key="r12-app-accept-bad-terms",
        )
        assert bad_accept.decision is Decision.DENY
        assert ReasonCode.TERM_CID_MISMATCH in bad_accept.reason_codes
        assert bad_accept.signer_invoked is False
        assert cluster.sam.delegate_sign_count() == sam_signs_before_bad_accept

        # 9b. Sam QUOTE_ACCEPT (app_terms=None) reaches CONFIRMED and the terms are pinned (signed=True).
        accept = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-app-accept",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="action:quote_accept",
                data_scope=["action:unspecified"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid, app_terms=None),
                expires_at=sam_expiry,
            ),
            idempotency_key="r11-app-accept",
        )
        assert accept.decision is Decision.ALLOW
        assert accept.stage is Stage.CONFIRMED
        sam_pinned = cluster.sam.app_client.get_terms(pinned.term_cid)
        assert sam_pinned.signed is True
        assert sam_pinned.term_cid == pinned.term_cid

        # Event-shape & ACCESS-6 assertions after QUOTE_ACCEPT alone (before PAY_HOLD):
        # - alex's notice.acceptance has sender sam, term_cid, and its operation_id answers 404 on alex.
        # - alex lists NO holds before Sam pays.
        alex_events_after_accept = cluster.alex.app_client.get_events(limit=200).events
        acc_evs = [ev for ev in alex_events_after_accept if ev.kind == "notice.acceptance"]
        assert len(acc_evs) == 1
        acc_ev = acc_evs[0]
        assert acc_ev.verification.sender_authority_id == "sam"
        assert acc_ev.term_cid == pinned.term_cid
        assert acc_ev.payload.get("term_cid") == pinned.term_cid
        assert acc_ev.operation_id is not None
        with pytest.raises(LocalApiError) as acc_op_404:
            cluster.alex.app_client.get_operation(acc_ev.operation_id)
        assert acc_op_404.value.status_code == 404
        assert cluster.alex.app_client.list_holds().holds == []

        # 10a. Negative leg (BOOK-03): PAY_HOLD carrying non-pinned app_terms -> DENY TERM_CID_MISMATCH, 0 signer calls.
        sam_signs_before_bad_pay = cluster.sam.delegate_sign_count()
        bad_pay = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r12-app-pay-bad-terms",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="action:pay_hold",
                data_scope=["action:unspecified"],
                proposed_params=DraftProposedParams(
                    term_cid=pinned.term_cid,
                    app_terms=non_pinned_app_terms,
                ),
                expires_at=sam_expiry,
            ),
            idempotency_key="r12-app-pay-bad-terms",
        )
        assert bad_pay.decision is Decision.DENY
        assert ReasonCode.TERM_CID_MISMATCH in bad_pay.reason_codes
        assert bad_pay.signer_invoked is False
        assert cluster.sam.delegate_sign_count() == sam_signs_before_bad_pay

        # Record balances right before PAY_HOLD for golden-number checks.
        initial_sam_spendable = _live_by_kind(cluster.sam.app_client.get_balances().balances, "spendable")
        initial_alex_bond_free = _live_by_kind(cluster.alex.app_client.get_balances().balances, "bond_free")

        # 10b. Only now arm drop_ack_once on sam; PAY_HOLD is UNKNOWN; reconcile gives CONFIRMED with 1 signer call and emits 1 operation.updated event.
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
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid, app_terms=None),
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

        sam_events_before_rec = cluster.sam.app_client.get_events(limit=200).events
        reconciled = cluster.sam.app_client.reconcile_operation(
            pay.operation_id,
            idempotency_key="r11-app-reconcile",
        )
        assert reconciled.stage is Stage.CONFIRMED
        assert reconciled.reconciled is True
        assert reconciled.original_operation_id == pay.original_operation_id
        assert cluster.sam.delegate_sign_count() - sign_before_pay == 1

        sam_events_after_rec = cluster.sam.app_client.get_events(limit=200).events
        rec_new_evs = sam_events_after_rec[len(sam_events_before_rec) :]
        assert len(rec_new_evs) == 1
        assert rec_new_evs[0].kind == "operation.updated"
        assert rec_new_evs[0].payload == {
            "operation_id": pay.operation_id,
            "action_kind": ActionKind.PAY_HOLD.value,
            "stage": Stage.CONFIRMED.value,
            "decision": Decision.ALLOW.value,
            "reconciled": True,
        }

        # ACCESS-6 on real ledger: Alex gets exactly one hold.updated OPEN per hold line; Sam gets none.
        alex_holds_0 = {h.hold_id: h for h in cluster.alex.app_client.list_holds().holds}
        assert set(alex_holds_0.keys()) == {"h1", "h2"}
        alex_open_evs = [
            ev
            for ev in cluster.alex.app_client.get_events(limit=200).events
            if ev.kind == "hold.updated" and ev.payload.get("state") == "OPEN"
        ]
        assert {ev.payload["hold_id"] for ev in alex_open_evs} == {"h1", "h2"}
        assert len(alex_open_evs) == 2
        sam_open_evs = [
            ev
            for ev in cluster.sam.app_client.get_events(limit=200).events
            if ev.kind == "hold.updated" and ev.payload.get("state") == "OPEN"
        ]
        assert sam_open_evs == []

        # 11. Alex DELIVER_SEALED with the host shape gives CONFIRMED, and sealed.received appears on sam only.
        door_plaintext = {
            "access_code": "482910",
            "code_kind": "static_not_person_bound",
            "note": "Check-in keypad entry code",
        }
        sealed = cluster.alex.app_client.create_sealed(
            SealedCreateRequest(
                recipient_authority_id="sam",
                term_cid=pinned.term_cid,
                valid_not_before="0",
                valid_expires_at=sam_expiry,
                plaintext=door_plaintext,
            ),
            idempotency_key="r12-app-sealed",
        )
        assert sealed.decision is Decision.ALLOW
        assert sealed.stage is Stage.CONFIRMED
        assert sealed.sealed_id is not None

        sam_sealed_evs = [
            ev for ev in cluster.sam.app_client.get_events(limit=200).events if ev.kind == "sealed.received"
        ]
        alex_sealed_evs = [
            ev for ev in cluster.alex.app_client.get_events(limit=200).events if ev.kind == "sealed.received"
        ]
        assert len(sam_sealed_evs) == 1
        assert sam_sealed_evs[0].sealed_id == sealed.sealed_id
        assert sam_sealed_evs[0].term_cid == pinned.term_cid
        assert alex_sealed_evs == []

        opened = cluster.sam.app_client.open_sealed(
            sealed.sealed_id,
            purpose="action:observe",
            idempotency_key="r12-app-open-sealed",
        )
        assert opened.plaintext == door_plaintext

        # 12. At +72 h: Sam OBSERVEs with guest shape -> puts request.observation with sender sam on alex.
        cluster.advance_clock(72)
        obs_sam = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r12-app-obs-sam",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="alex",
                purpose="action:observe",
                data_scope=["action:unspecified"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid, app_terms=None),
                expires_at=sam_expiry,
            ),
            idempotency_key="r12-app-obs-sam",
        )
        assert obs_sam.decision is Decision.ALLOW
        assert obs_sam.stage is Stage.CONFIRMED

        alex_obs_reqs = [
            ev for ev in cluster.alex.app_client.get_events(limit=200).events if ev.kind == "request.observation"
        ]
        assert len(alex_obs_reqs) == 1
        obs_req_ev = alex_obs_reqs[0]
        assert obs_req_ev.verification.sender_authority_id == "sam"
        assert set(obs_req_ev.payload.keys()) == {"term_cid", "slot", "statement_digest"}
        assert obs_req_ev.payload["term_cid"] == pinned.term_cid
        assert obs_req_ev.payload["slot"] == "openstay:checkout_v1"
        assert str(obs_req_ev.payload["statement_digest"]).startswith("s512:")

        # 12b. Negative leg (CHECKOUT-02): Alex OBSERVE with purpose 'app:draft' after Sam's -> DENY DATA_SCOPE_EXCEEDED, 0 signer calls.
        alex_signs_before_bad_obs = cluster.alex.delegate_sign_count()
        bad_obs_alex = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r12-app-obs-alex-wrong-purpose",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="sam",
                purpose="app:draft",
                data_scope=["app:opaque_terms"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid, app_terms=None),
                expires_at=alex_expiry,
            ),
            idempotency_key="r12-app-obs-alex-wrong-purpose",
        )
        assert bad_obs_alex.decision is Decision.DENY
        assert ReasonCode.DATA_SCOPE_EXCEEDED in bad_obs_alex.reason_codes
        assert bad_obs_alex.signer_invoked is False
        assert cluster.alex.delegate_sign_count() == alex_signs_before_bad_obs

        # 12c. Positive leg (CHECKOUT-02): Alex OBSERVEs with purpose 'action:observe' -> ALLOW and h1 is SETTLED.
        obs_alex = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r12-app-obs-alex",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="sam",
                purpose="action:observe",
                data_scope=["app:opaque_terms"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid, app_terms=None),
                expires_at=alex_expiry,
            ),
            idempotency_key="r12-app-obs-alex",
        )
        assert obs_alex.decision is Decision.ALLOW
        assert obs_alex.stage is Stage.CONFIRMED

        holds_72 = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert holds_72["h1"].state == "SETTLED"
        assert holds_72["h2"].state == "OPEN"

        h1_settled_evs = [
            ev
            for ev in cluster.sam.app_client.get_events(limit=200).events
            if ev.kind == "hold.updated"
            and ev.payload.get("hold_id") == "h1"
            and ev.payload.get("state") == "SETTLED"
        ]
        assert h1_settled_evs
        assert h1_settled_evs[-1].payload["payee_amount"] == str(golden["primary"]["payee_amount"])
        assert h1_settled_evs[-1].payload["demurrage"] == str(golden["primary"]["hold_decay"])
        assert h1_settled_evs[-1].payload["rebate"] == str(golden["primary"]["payer_rebate"])

        # 13. At +24 h (+96 h total): negative HOLD_RELEASE legs, then real HOLD_RELEASE to sam with app_terms=None.
        cluster.advance_clock(24)

        # 13a. Negative leg (RELEASE-03): HOLD_RELEASE addressed to the ledger issuer -> RECIPIENT_NOT_ALLOWED, 0 signer calls.
        alex_signs_before_bad_rel = cluster.alex.delegate_sign_count()
        bad_rel_issuer = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r12-app-rel-ledger-issuer",
                action_kind=ActionKind.HOLD_RELEASE,
                recipient_authority_id=cluster.genesis.ledger_issuer(),
                purpose="app:draft",
                data_scope=["app:opaque_terms"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid, app_terms=None),
                expires_at=alex_expiry,
            ),
            idempotency_key="r12-app-rel-ledger-issuer",
        )
        assert bad_rel_issuer.decision is Decision.DENY
        assert ReasonCode.RECIPIENT_NOT_ALLOWED in bad_rel_issuer.reason_codes
        assert bad_rel_issuer.signer_invoked is False
        assert cluster.alex.delegate_sign_count() == alex_signs_before_bad_rel

        # 13b. Negative leg (BOOK-03): HOLD_RELEASE carrying non-pinned app_terms -> DENY TERM_CID_MISMATCH, 0 signer calls.
        bad_rel_terms = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r12-app-rel-bad-terms",
                action_kind=ActionKind.HOLD_RELEASE,
                recipient_authority_id="sam",
                purpose="app:draft",
                data_scope=["app:opaque_terms"],
                proposed_params=DraftProposedParams(
                    term_cid=pinned.term_cid,
                    app_terms=non_pinned_app_terms,
                ),
                expires_at=alex_expiry,
            ),
            idempotency_key="r12-app-rel-bad-terms",
        )
        assert bad_rel_terms.decision is Decision.DENY
        assert ReasonCode.TERM_CID_MISMATCH in bad_rel_terms.reason_codes
        assert bad_rel_terms.signer_invoked is False
        assert cluster.alex.delegate_sign_count() == alex_signs_before_bad_rel

        # 13c. Positive leg (RELEASE-03/04): Alex HOLD_RELEASE to sam with app_terms=None -> CONFIRMED and h2 RELEASED.
        rel = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r12-app-release",
                action_kind=ActionKind.HOLD_RELEASE,
                recipient_authority_id="sam",
                purpose="app:draft",
                data_scope=["app:opaque_terms"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid, app_terms=None),
                expires_at=alex_expiry,
            ),
            idempotency_key="r12-app-release",
        )
        assert rel.decision is Decision.ALLOW
        assert rel.stage is Stage.CONFIRMED

        holds_96 = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert holds_96["h1"].state == "SETTLED"
        assert holds_96["h2"].state == "RELEASED"

        h2_released_evs = [
            ev
            for ev in cluster.sam.app_client.get_events(limit=200).events
            if ev.kind == "hold.updated"
            and ev.payload.get("hold_id") == "h2"
            and ev.payload.get("state") == "RELEASED"
        ]
        assert h2_released_evs
        assert h2_released_evs[-1].payload["demurrage"] == str(golden["secondary"]["hold_decay"])
        assert h2_released_evs[-1].payload["returned"] == str(golden["secondary"]["payer_returned"])

        # Golden balance invariants hold at +96 h on the real ledger.
        unheld_at_0 = initial_sam_spendable - int(golden["locked_total"])
        sam_at_72 = value_at(Account(unheld_at_0, 0), 72) + int(golden["primary"]["payer_rebate"])
        expected_sam_at_96 = value_at(Account(sam_at_72, 72), 96) + int(golden["secondary"]["payer_returned"])
        assert _live_by_kind(cluster.sam.app_client.get_balances().balances, "spendable") == expected_sam_at_96

        alex_balances = cluster.alex.app_client.get_balances().balances
        expected_alex_at_96 = value_at(Account(int(golden["primary"]["payee_amount"]), 72), 96)
        assert _live_by_kind(alex_balances, "spendable") == expected_alex_at_96
        bond_free_at_0 = initial_alex_bond_free - int(golden["liens_total"])
        bond_free_at_72 = value_at(Account(bond_free_at_0, 0), 72) + int(golden["primary"]["bond_release"])
        expected_alex_bond_free_at_96 = (
            value_at(Account(bond_free_at_72, 72), 96) + int(golden["secondary"]["bond_release"])
        )
        assert _live_by_kind(alex_balances, "bond_free") == expected_alex_bond_free_at_96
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
