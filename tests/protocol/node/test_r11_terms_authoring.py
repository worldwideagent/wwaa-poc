"""Round 11 real-node tests: terms authoring, genesis bond binding, hold-line close fields, and real-ledger settlement."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, HASH_SUITE
from wwaa_core.errors import Decision, Stage
from wwaa_core.wwap import pin as pin_terms
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    DraftIntentRequest,
    DraftProposedParams,
    ProtocolTermsInput,
    TermsDraftRequest,
    TermsHoldLine,
)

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


def _alex_genesis_bond_digest(cluster: NodeTestCluster) -> str:
    matches = [
        str(op.payload["bond_terms_digest"])
        for op in cluster.genesis.initial_ledger_ops
        if op.op is LedgerOp.BOND_POST and op.principal_id == "alex"
    ]
    assert len(matches) == 1
    return matches[0]


def test_unissued_terms_references(cluster: NodeTestCluster) -> None:
    """Every hold and both policy fields must resolve locally in the specified role."""
    node = cluster.alex
    client = node.app_client
    schema = client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}), idempotency_key="offer-schema",
    )
    remote = cluster.sam.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"kind": "dispute_policy", "id": "remote"}),
        idempotency_key="remote-dispute",
    )
    protocol = client.registered_act1_terms()
    protocol["bond_ref"] = None
    valid = TermsDraftRequest(
        protocol_terms=ProtocolTermsInput.model_validate(protocol),
        app_terms=AppTermsObject(app_schema_cid=schema.app_schema_cid, body={}),
    )
    unknown = "s512:" + "ef" * 64
    before = node.engine.store.list_pinned_terms()
    for field, substitute in (
        ("release_rule_digest", unknown),
        ("release_rule_digest", protocol["dispute_policy_digest"]),
        ("completion_predicate_digest", unknown),
        ("completion_predicate_digest", schema.app_schema_cid),
        ("dispute_policy_digest", unknown),
        ("dispute_policy_digest", remote.app_schema_cid),
        ("dispute_policy_digest", protocol["completion_predicate_digest"]),
    ):
        raw = valid.model_dump(mode="json")
        target = raw["protocol_terms"]
        if field == "release_rule_digest":
            target = target["holds"][-1]
        target[field] = substitute
        with pytest.raises(LocalApiError) as invalid:
            client.submit_terms_draft(TermsDraftRequest.model_validate(raw), idempotency_key="issue-terms")
        assert invalid.value.status_code == 422
        assert invalid.value.body["code"] == "UNSUPPORTED_APP_SCHEMA"
        assert node.engine.store.list_pinned_terms() == before
    # The ledger opens no hold whose limit and claim window together pass 8760 epochs, so the node pins no such terms.
    raw = valid.model_dump(mode="json")
    raw["protocol_terms"]["holds"][-1].update(max_hold_epochs="8737", claim_window_epochs="24")
    with pytest.raises(LocalApiError) as too_long:
        client.submit_terms_draft(TermsDraftRequest.model_validate(raw), idempotency_key="issue-terms")
    assert (too_long.value.status_code, too_long.value.body["code"]) == (400, "SCHEMA_INVALID")
    assert node.engine.store.list_pinned_terms() == before
    pinned = client.submit_terms_draft(valid, idempotency_key="issue-terms")
    assert client.submit_terms_draft(valid, idempotency_key="issue-terms") == pinned


def test_r11_terms_authoring_bond_binding_close_fields_and_real_ledger_open_and_release(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: InProcessLedger. Author terms from fresh node, verify bond & close fields, PAY_HOLD, OBSERVE, and h2 HOLD_RELEASE."""
    golden = _load_golden_act1()
    cluster = NodeTestCluster(
        tmp_path=tmp_path,
        crypto=crypto_cluster,
        use_real_ledger=True,
        demo_hooks=True,
    )
    try:
        # 1. Fresh alex-node: STATE, EPISODES, operations are empty, and GET /terms/{x} is 404.
        assert cluster.alex.app_client.query_memory(memory_class="STATE").revisions == []
        assert cluster.alex.app_client.query_memory(memory_class="EPISODES").revisions == []
        assert cluster.alex.app_client.list_operations().operations == []
        missing_cid = "s512:" + ("ab" * 64)
        with pytest.raises(LocalApiError) as not_found_exc:
            cluster.alex.app_client.get_terms(missing_cid)
        assert not_found_exc.value.status_code == 404

        # 2. Register release, predicate, dispute, and app-terms documents via POST /app-schemas.
        app_schema = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object", "title": "openstay.act1.v1"}),
            idempotency_key="r11-terms-app-schema",
        )
        rel_h1 = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "release_rule", "hold": "h1"}),
            idempotency_key="r11-terms-rel-h1",
        )
        rel_h2 = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "release_rule", "hold": "h2"}),
            idempotency_key="r11-terms-rel-h2",
        )
        predicate = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "completion_predicate", "slot": "openstay:checkout_v1"}),
            idempotency_key="r11-terms-predicate",
        )
        dispute = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "dispute_policy", "id": "openstay-dispute-v1"}),
            idempotency_key="r11-terms-dispute",
        )

        # 3. Submit terms draft with bond_ref=None, price 400000000, and the two close-field hold lines.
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
                    body={"listing_id": "listing-alex-1", "region_coarse": "lakes", "nights": 3},
                ),
            ),
            idempotency_key="r11-terms-author",
        )

        alex_bond_digest = _alex_genesis_bond_digest(cluster)
        assert pinned.signed is True
        assert pinned.protocol_terms.bond_ref == alex_bond_digest
        assert pinned.all_in_total.amount == str(golden["locked_total"]) == "500402792"
        assert [p.carry_amount for p in pinned.hold_previews] == [
            str(golden["primary"]["carry"]),
            str(golden["secondary"]["carry"]),
        ]
        assert [p.carry_amount for p in pinned.hold_previews] == ["313278", "89514"]

        # Verify hold-line close fields round-trip on POST response AND GET /agent/v1/terms/{cid}.
        fetched = cluster.alex.app_client.get_terms(pinned.term_cid)
        for view in (pinned, fetched):
            assert view.protocol_terms.holds[0].hold_id == "h1"
            assert view.protocol_terms.holds[0].default_action == "settle"
            assert view.protocol_terms.holds[0].settle_slot == "openstay:checkout_v1"
            assert view.protocol_terms.holds[0].claim_window_epochs is None
            assert view.protocol_terms.holds[1].hold_id == "h2"
            assert view.protocol_terms.holds[1].default_action == "release"
            assert view.protocol_terms.holds[1].claim_window_epochs == "24"
            assert view.protocol_terms.holds[1].settle_slot is None

        # Verify omitted/null close fields were NOT written back into the pinned canonical terms record.
        stored_row = cluster.alex.engine.store.get_pinned_terms(pinned.term_cid)
        assert stored_row is not None
        stored_h1, stored_h2 = stored_row["terms"]["holds"]
        assert stored_h1["default_action"] == "settle"
        assert stored_h1["settle_slot"] == "openstay:checkout_v1"
        assert "claim_window_epochs" not in stored_h1
        assert stored_h2["default_action"] == "release"
        assert stored_h2["claim_window_epochs"] == "24"
        assert "settle_slot" not in stored_h2

        # Verify a hold line with all close fields null omits all three keys before pinning (preserving term_cid).
        plain_pinned = cluster.alex.app_client.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput(
                    asset_id=FIXTURE_ASSET_ID,
                    exponent=FIXTURE_ASSET_EXPONENT,
                    price="100000000",
                    holds=[
                        TermsHoldLine(
                            hold_id="h-plain",
                            amount="100000000",
                            release_rule_digest=rel_h1.app_schema_cid,
                            max_hold_epochs="24",
                        )
                    ],
                    completion_predicate_digest=predicate.app_schema_cid,
                    dispute_policy_digest=dispute.app_schema_cid,
                    observation_slots=[],
                    bond_ref=None,
                ),
                app_terms=AppTermsObject(
                    app_schema_cid=app_schema.app_schema_cid,
                    body={"plain": True},
                ),
            ),
            idempotency_key="r11-terms-plain",
        )
        plain_stored = cluster.alex.engine.store.get_pinned_terms(plain_pinned.term_cid)
        assert plain_stored is not None
        plain_hold = plain_stored["terms"]["holds"][0]
        assert "default_action" not in plain_hold
        assert "claim_window_epochs" not in plain_hold
        assert "settle_slot" not in plain_hold
        expected_plain = pin_terms(
            {
                "hash_suite": HASH_SUITE,
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "price": "100000000",
                "fees": [],
                "holds": [
                    {
                        "hold_id": "h-plain",
                        "amount": "100000000",
                        "release_rule_digest": rel_h1.app_schema_cid,
                        "max_hold_epochs": "24",
                    }
                ],
                "completion_predicate_digest": predicate.app_schema_cid,
                "dispute_policy_digest": dispute.app_schema_cid,
                "rights_dependencies": [],
                "observation_slots": [],
                "bond_ref": alex_bond_digest,
            },
            {
                "schema": "wwaa-poc/app_terms/1",
                "app_schema_cid": app_schema.app_schema_cid,
                "body": {"plain": True},
            },
        )
        assert plain_pinned.term_cid == expected_plain.term_cid
        plain_fetched = cluster.alex.app_client.get_terms(plain_pinned.term_cid)
        assert plain_fetched.protocol_terms.holds[0].default_action is None
        assert plain_fetched.protocol_terms.holds[0].claim_window_epochs is None
        assert plain_fetched.protocol_terms.holds[0].settle_slot is None

        # 4. Another digest as bond_ref gets HTTP 422 SCHEMA_INVALID.
        wrong_bond = "s512:" + ("99" * 64)
        assert wrong_bond != alex_bond_digest
        with pytest.raises(LocalApiError) as bad_bond_exc:
            cluster.alex.app_client.submit_terms_draft(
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
                            )
                        ],
                        completion_predicate_digest=predicate.app_schema_cid,
                        dispute_policy_digest=dispute.app_schema_cid,
                        observation_slots=["openstay:checkout_v1"],
                        bond_ref=wrong_bond,
                    ),
                    app_terms=AppTermsObject(
                        app_schema_cid=app_schema.app_schema_cid,
                        body={"bad_bond": True},
                    ),
                ),
                idempotency_key="r11-terms-bad-bond",
            )
        assert bad_bond_exc.value.status_code == 422
        assert isinstance(bad_bond_exc.value.body, dict)
        assert bad_bond_exc.value.body.get("code") == "SCHEMA_INVALID"

        # An account with no genesis bond (sam) leaves bond_ref null when None and gets 422 otherwise.
        sam_schema = cluster.sam.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object", "title": "sam.nobond"}),
            idempotency_key="r11-sam-schema",
        )
        sam_refs = cluster.sam.app_client.registered_act1_terms()
        sam_nobond = cluster.sam.app_client.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput(
                    asset_id=FIXTURE_ASSET_ID,
                    exponent=FIXTURE_ASSET_EXPONENT,
                    price="10000000",
                    holds=[],
                    completion_predicate_digest=sam_refs["completion_predicate_digest"],
                    dispute_policy_digest=sam_refs["dispute_policy_digest"],
                    observation_slots=[],
                    bond_ref=None,
                ),
                app_terms=AppTermsObject(
                    app_schema_cid=sam_schema.app_schema_cid,
                    body={"no_bond": True},
                ),
            ),
            idempotency_key="r11-sam-nobond",
        )
        assert sam_nobond.protocol_terms.bond_ref is None

        with pytest.raises(LocalApiError) as sam_bad_bond:
            cluster.sam.app_client.submit_terms_draft(
                TermsDraftRequest(
                    protocol_terms=ProtocolTermsInput(
                        asset_id=FIXTURE_ASSET_ID,
                        exponent=FIXTURE_ASSET_EXPONENT,
                        price="10000000",
                        holds=[],
                        completion_predicate_digest=sam_refs["completion_predicate_digest"],
                        dispute_policy_digest=sam_refs["dispute_policy_digest"],
                        observation_slots=[],
                        bond_ref=alex_bond_digest,
                    ),
                    app_terms=AppTermsObject(
                        app_schema_cid=sam_schema.app_schema_cid,
                        body={"not_sams_bond": True},
                    ),
                ),
                idempotency_key="r11-sam-bad-bond",
            )
        assert sam_bad_bond.value.status_code == 422
        assert isinstance(sam_bad_bond.value.body, dict)
        assert sam_bad_bond.value.body.get("code") == "SCHEMA_INVALID"

        # 5. Full real-ledger settlement and release flow with the authored terms.
        cluster.ensure_alex_provider_mandate()
        cluster.ensure_sam_buyer_mandate()
        initial_sam_spendable = _live_by_kind(cluster.sam.app_client.get_balances().balances, "spendable")
        initial_alex_bond_free = _live_by_kind(cluster.alex.app_client.get_balances().balances, "bond_free")

        for node, kind, recip, purpose, scope, pid in (
            (cluster.alex, ActionKind.PUBLISH, "sam", "openstay:discover", ["openstay:region_coarse"], "r11-t-pub"),
            (cluster.alex, ActionKind.QUOTE_OFFER, "sam", "openstay:quote", ["openstay:terms_summary"], "r11-t-quote"),
            (cluster.sam, ActionKind.QUOTE_ACCEPT, "alex", "openstay:book", ["openstay:terms_summary"], "r11-t-accept"),
            (cluster.sam, ActionKind.PAY_HOLD, "alex", "openstay:book", ["openstay:terms_summary"], "r11-t-pay"),
        ):
            res = node.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id=pid,
                    action_kind=kind,
                    recipient_authority_id=recip,
                    purpose=purpose,
                    data_scope=scope,
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at="168",
                ),
                idempotency_key=pid,
            )
            assert res.decision is Decision.ALLOW, f"{pid} refused: {res.reason_codes}"
            assert res.stage is Stage.CONFIRMED, f"{pid} not confirmed: {res.stage} {res.reason_codes}"

        # Verify open holds and seller lien at t=0.
        holds_0 = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert set(holds_0.keys()) == {"h1", "h2"}
        assert holds_0["h1"].state == "OPEN"
        assert holds_0["h1"].locked_amount == str(golden["primary"]["locked"])
        assert holds_0["h2"].state == "OPEN"
        assert holds_0["h2"].locked_amount == str(golden["secondary"]["locked"])
        assert (
            initial_sam_spendable
            - _live_by_kind(cluster.sam.app_client.get_balances().balances, "spendable")
            == int(golden["locked_total"])
        )
        # On the real ledger, liens reduce bond_free:alex by exact golden liens_total (403119).
        assert (
            initial_alex_bond_free
            - _live_by_kind(cluster.alex.app_client.get_balances().balances, "bond_free")
            == int(golden["liens_total"])
        )

        # +72h: Sam OBSERVE, then Alex OBSERVE settles h1 (no SLOT_MISMATCH).
        cluster.advance_clock(72)
        obs_sam = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-t-obs-sam",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="alex",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="r11-t-obs-sam",
        )
        obs_alex = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-t-obs-alex",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="r11-t-obs-alex",
        )
        assert obs_sam.decision is Decision.ALLOW
        assert obs_alex.decision is Decision.ALLOW

        # Verify Alex built and finalized the unsigned evidence settlement with NO SLOT_MISMATCH.
        slot = pinned.protocol_terms.observation_slots[0]
        obs = cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
        assert obs is not None
        settle_op = cluster.alex.app_client.get_operation(str(obs["statement_digest"])[5:])
        assert settle_op.stage is Stage.CONFIRMED
        assert settle_op.decision is Decision.ALLOW
        assert settle_op.signer_invoked is False
        assert "SLOT_MISMATCH" not in [r.value for r in settle_op.reason_codes]
        holds_72 = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert holds_72["h1"].state == "SETTLED"
        assert holds_72["h2"].state == "OPEN"

        # +24h (+96h total): Alex HOLD_RELEASE releases h2 on the real ledger; golden numbers hold.
        cluster.advance_clock(24)
        rel = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-t-release",
                action_kind=ActionKind.HOLD_RELEASE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="r11-t-release",
        )
        assert rel.decision is Decision.ALLOW
        assert rel.stage is Stage.CONFIRMED

        holds_96 = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert holds_96["h1"].state == "SETTLED"
        assert holds_96["h2"].state == "RELEASED"

        sam_events_96 = cluster.sam.app_client.get_events(limit=200).events
        h2_released_ev = [
            ev
            for ev in sam_events_96
            if ev.kind == "hold.updated"
            and ev.payload.get("hold_id") == "h2"
            and ev.payload.get("state") == "RELEASED"
        ]
        assert h2_released_ev
        assert h2_released_ev[-1].payload["demurrage"] == str(golden["secondary"]["hold_decay"])
        assert h2_released_ev[-1].payload["returned"] == str(golden["secondary"]["payer_returned"])
    finally:
        cluster.close()


def test_r11_cosigned_observation_settles_h1_on_real_ledger(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: InProcessLedger. Full real-ledger Act 1 settlement of h1 on co-signed OBSERVE and release of h2."""
    golden = _load_golden_act1()
    cluster = NodeTestCluster(
        tmp_path=tmp_path,
        crypto=crypto_cluster,
        use_real_ledger=True,
        demo_hooks=True,
    )
    try:
        app_schema = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object", "title": "openstay.settle.v1"}),
            idempotency_key="r11-settle-app-schema",
        )
        rel_h1 = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "release_rule", "hold": "h1"}),
            idempotency_key="r11-settle-rel-h1",
        )
        rel_h2 = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "release_rule", "hold": "h2"}),
            idempotency_key="r11-settle-rel-h2",
        )
        predicate = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "completion_predicate", "slot": "openstay:checkout_v1"}),
            idempotency_key="r11-settle-predicate",
        )
        dispute = cluster.alex.app_client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"kind": "dispute_policy", "id": "openstay-dispute-v1"}),
            idempotency_key="r11-settle-dispute",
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
                    body={"listing_id": "listing-alex-1", "region_coarse": "lakes", "nights": 3},
                ),
            ),
            idempotency_key="r11-settle-terms",
        )

        cluster.ensure_alex_provider_mandate()
        cluster.ensure_sam_buyer_mandate()
        initial_sam_spendable = _live_by_kind(cluster.sam.app_client.get_balances().balances, "spendable")
        initial_alex_bond_free = _live_by_kind(cluster.alex.app_client.get_balances().balances, "bond_free")

        for node, kind, recip, purpose, scope, pid in (
            (cluster.alex, ActionKind.PUBLISH, "sam", "openstay:discover", ["openstay:region_coarse"], "r11-s-pub"),
            (cluster.alex, ActionKind.QUOTE_OFFER, "sam", "openstay:quote", ["openstay:terms_summary"], "r11-s-quote"),
            (cluster.sam, ActionKind.QUOTE_ACCEPT, "alex", "openstay:book", ["openstay:terms_summary"], "r11-s-accept"),
            (cluster.sam, ActionKind.PAY_HOLD, "alex", "openstay:book", ["openstay:terms_summary"], "r11-s-pay"),
        ):
            res = node.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id=pid,
                    action_kind=kind,
                    recipient_authority_id=recip,
                    purpose=purpose,
                    data_scope=scope,
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at="168",
                ),
                idempotency_key=pid,
            )
            assert res.decision is Decision.ALLOW
            assert res.stage is Stage.CONFIRMED

        cluster.advance_clock(72)
        assert (
            cluster.sam.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id="r11-s-obs-sam",
                    action_kind=ActionKind.OBSERVE,
                    recipient_authority_id="alex",
                    purpose="openstay:checkout",
                    data_scope=["openstay:terms_summary"],
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at="168",
                ),
                idempotency_key="r11-s-obs-sam",
            ).decision
            is Decision.ALLOW
        )
        assert (
            cluster.alex.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id="r11-s-obs-alex",
                    action_kind=ActionKind.OBSERVE,
                    recipient_authority_id="sam",
                    purpose="openstay:checkout",
                    data_scope=["openstay:terms_summary"],
                    proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                    expires_at="168",
                ),
                idempotency_key="r11-s-obs-alex",
            ).decision
            is Decision.ALLOW
        )

        holds_72 = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert holds_72["h1"].state == "SETTLED"
        assert holds_72["h2"].state == "OPEN"

        sam_events_72 = cluster.sam.app_client.get_events(limit=200).events
        h1_settled_ev = [
            ev
            for ev in sam_events_72
            if ev.kind == "hold.updated"
            and ev.payload.get("hold_id") == "h1"
            and ev.payload.get("state") == "SETTLED"
        ]
        assert h1_settled_ev
        assert h1_settled_ev[-1].payload["payee_amount"] == str(golden["primary"]["payee_amount"])
        assert h1_settled_ev[-1].payload["demurrage"] == str(golden["primary"]["hold_decay"])
        assert h1_settled_ev[-1].payload["rebate"] == str(golden["primary"]["payer_rebate"])

        cluster.advance_clock(24)
        rel = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r11-s-release",
                action_kind=ActionKind.HOLD_RELEASE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="168",
            ),
            idempotency_key="r11-s-release",
        )
        assert rel.decision is Decision.ALLOW
        assert rel.stage is Stage.CONFIRMED

        holds_96 = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
        assert holds_96["h1"].state == "SETTLED"
        assert holds_96["h2"].state == "RELEASED"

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
