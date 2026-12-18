"""Round 7 tests: contract-snapshot r7 fields on the real agent node engine.

Committed first with ``xfail(strict=True)`` before implementing the Round 7
changes across ``protocol/wwaa_services/agent_node/``. Each test states whether
it runs against ``FakeLedgerSequencer``, ``InProcessLedger``, or local genesis.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.canonical import format_display, parse_amount, parse_display
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.vouch.holds import carry_buffer, carry_lien
from wwaa_core.vouch.royalty import PolicyWeight, largest_remainder
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    DisputeNoticeProjection,
    EarningsResponse,
    EpisodeIngestRequest,
    ProtocolTermsInput,
    RoyaltyPolicyResponse,
    TermsDraftRequest,
    TermsHoldLine,
    TermsRightsDependency,
)
from wwaa_services.agent_node.config import AgentNodeConfig, parse_bind
from wwaa_services.agent_node.runtime.display import build_dispute_notice_projection
from wwaa_services.agent_node.runtime.engine import AgentNodeEngine
from wwaa_services.bootstrap import load as load_genesis

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS, ACT1_DEFAULT_PROTOCOL_TERMS

REPO_ROOT = Path(__file__).resolve().parents[3]
GOLDEN_PATH = REPO_ROOT / "tests" / "fixtures" / "contract" / "golden_numbers.json"


def _load_golden() -> dict[str, Any]:
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


@pytest.mark.xfail(strict=True, reason="Round 7 Items 1 & 2: InspectSpineResponse memory_chain_head/position not yet filled")
def test_r7_item1_item2_genesis_seeded_status_and_inspect_memory_chain_head(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: none (local genesis load). GENESIS_SEEDED status and InspectSpineResponse memory_chain_head/position."""
    genesis = load_genesis(crypto_cluster.genesis_128f_path)
    maya_signer = crypto_cluster.signers["maya-signer"]
    cfg = AgentNodeConfig(
        runtime_id="maya",
        node_id="maya-node",
        account_id="maya",
        app_id="maya-app",
        genesis_path=crypto_cluster.genesis_128f_path,
        data_dir=tmp_path / "maya_r7_data",
        signer_sock_dir=maya_signer.socket_dir,
        ledger_url="http://ledger-sequencer:7200",
        console_origin="http://owner.localhost:8088",
        api_bind=parse_bind("127.0.0.1:8195", field_name="api_bind"),
        border_bind=parse_bind("127.0.0.1:7195", field_name="border_bind"),
        hooks_bind=parse_bind("127.0.0.1:9195", field_name="hooks_bind"),
        app_token_file=tmp_path / "maya_r7_tok" / "app.token",
    )
    engine = AgentNodeEngine(config=cfg, genesis=genesis, signer_client=maya_signer.client)
    try:
        q = engine.memory.query_spine(spine_class="PROCEDURES")
        assert len(q.revisions) == 1
        assert q.revisions[0].status == "GENESIS_SEEDED"

        head1 = engine.memory.spine.memory_chain_head()
        insp1 = engine.memory.get_inspect_spine(spine_class="PROCEDURES")
        assert len(insp1.revisions) == 1
        assert insp1.revisions[0].status == "GENESIS_SEEDED"
        assert insp1.memory_chain_head == head1.digest
        assert insp1.memory_chain_head is not None
        assert insp1.memory_chain_position == str(head1.position)
        assert insp1.memory_chain_position == "1"

        # Appending an Episode advances memory_chain_head and memory_chain_position on /inspect/v1/spine.
        caller = engine.authenticate_app(engine.app_token)
        assert caller is not None
        reg = engine.register_app_schema(
            caller,
            AppSchemaRegisterRequest(schema_document={"type": "object"}),
            idempotency_key="r7-maya-schema",
        )
        engine.ingest_episode(
            caller,
            EpisodeIngestRequest(
                object_id="maya-r7-ep",
                purpose="protocol:note",
                app_schema_cid=reg.app_schema_cid,
                payload={"step": 2},
            ),
            idempotency_key="r7-maya-ep",
        )
        head2 = engine.memory.spine.memory_chain_head()
        insp2 = engine.memory.get_inspect_spine()
        assert insp2.memory_chain_head == head2.digest
        assert insp2.memory_chain_head != head1.digest
        assert insp2.memory_chain_position == str(head2.position)
        assert int(insp2.memory_chain_position) > int(insp1.memory_chain_position)
    finally:
        engine.close()


@pytest.mark.xfail(strict=True, reason="Round 7 Item 3: PinnedTermsResponse carry_buffer_total/seller_lien/refundable_hold_principal not yet filled")
def test_r7_item3_pinned_terms_aggregates_match_golden_act1_and_dynamic_terms(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. PinnedTermsResponse computes carry_buffer_total, seller_lien, and refundable_hold_principal from money functions."""
    golden = _load_golden()["act1"]
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="r7-i3-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))

    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="r7-i3-terms-act1",
    )
    expected_carry_total = int(golden["primary"]["carry"]) + int(golden["secondary"]["carry"])
    expected_lien_total = int(golden["liens_total"])
    expected_refundable = int(golden["secondary"]["principal"])

    for view in (pinned, cluster.alex.app_client.get_terms(pinned.term_cid)):
        assert view.carry_buffer_total == str(expected_carry_total)
        assert view.carry_buffer_total_display == format_display(expected_carry_total, FIXTURE_ASSET_ID)
        assert view.seller_lien == str(expected_lien_total)
        assert view.seller_lien_display == format_display(expected_lien_total, FIXTURE_ASSET_ID)
        assert view.refundable_hold_principal == str(expected_refundable)
        assert view.refundable_hold_principal_display == format_display(expected_refundable, FIXTURE_ASSET_ID)

    # Non-Act-1 terms prove values come from wwaa_core.vouch.holds.{carry_buffer, carry_lien}, never hard-coded!
    proto_custom = copy.deepcopy(proto)
    proto_custom["price"] = "250000000"
    proto_custom["holds"] = [
        TermsHoldLine(
            hold_id="hold-custom-primary",
            amount="250000000",
            release_rule_digest=proto["holds"][0]["release_rule_digest"],
            max_hold_epochs="48",
        ).model_dump(mode="json"),
        TermsHoldLine(
            hold_id="hold-custom-refundable",
            amount="75000000",
            release_rule_digest=proto["holds"][1]["release_rule_digest"],
            max_hold_epochs="72",
        ).model_dump(mode="json"),
    ]
    custom = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto_custom),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="r7-i3-terms-custom",
    )
    exp_custom_carry = carry_buffer(250_000_000, 0, 48) + carry_buffer(75_000_000, 0, 72)
    exp_custom_lien = carry_lien(250_000_000, 0, 48) + carry_lien(75_000_000, 0, 72)
    assert custom.carry_buffer_total == str(exp_custom_carry)
    assert custom.carry_buffer_total_display == format_display(exp_custom_carry, FIXTURE_ASSET_ID)
    assert custom.seller_lien == str(exp_custom_lien)
    assert custom.seller_lien_display == format_display(exp_custom_lien, FIXTURE_ASSET_ID)
    assert custom.refundable_hold_principal == "75000000"
    assert custom.refundable_hold_principal_display == format_display(75_000_000, FIXTURE_ASSET_ID)


@pytest.mark.xfail(strict=True, reason="Round 7 Item 4: DisputeNoticeProjection party limits and proposed amounts not yet implemented")
def test_r7_item4_dispute_notice_projection_limits_and_proposed_amounts(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. DisputeNoticeProjection derives party limits from pinned terms and formats proposed party amounts."""
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="r7-i4-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="r7-i4-terms",
    )
    pinned_row = cluster.alex.engine.store.get_pinned_terms(pinned.term_cid)
    assert pinned_row is not None

    # 1. Before disposition: limits derived from pinned terms for hold-act1-secondary (100_000_000); proposed absent.
    pre = build_dispute_notice_projection(
        case_id="case-r7-1",
        hold_id="hold-act1-secondary",
        asset_id=FIXTURE_ASSET_ID,
        exponent=FIXTURE_ASSET_EXPONENT,
        disputed_amount="50000000",
        state="PROVISIONAL_HOLD",
        deadline_epoch="96",
        pinned_terms=pinned_row["terms"],
    )
    assert isinstance(pre, DisputeNoticeProjection)
    assert pre.payer_receives_limit == "100000000"
    assert pre.payer_receives_limit_display == format_display(100_000_000, FIXTURE_ASSET_ID)
    assert pre.payee_receives_limit == "100000000"
    assert pre.payee_receives_limit_display == format_display(100_000_000, FIXTURE_ASSET_ID)
    assert pre.proposed_payer_amount is None
    assert pre.proposed_payer_amount_display is None
    assert pre.proposed_payee_amount is None
    assert pre.proposed_payee_amount_display is None

    # 2. Once disposition is proposed: proposed party amounts and twins are filled and surfaced via GET /agent/v1/events.
    disp_dig = "s512:" + ("44" * 64)
    proposed = build_dispute_notice_projection(
        case_id="case-r7-1",
        hold_id="hold-act1-secondary",
        asset_id=FIXTURE_ASSET_ID,
        exponent=FIXTURE_ASSET_EXPONENT,
        disputed_amount="50000000",
        state="REVIEW_READY",
        deadline_epoch="96",
        disposition_digest=disp_dig,
        pinned_terms=pinned_row["terms"],
        proposed_payer_amount=20_000_000,
        proposed_payee_amount=30_000_000,
    )
    assert proposed.proposed_payer_amount == "20000000"
    assert proposed.proposed_payer_amount_display == format_display(20_000_000, FIXTURE_ASSET_ID)
    assert proposed.proposed_payee_amount == "30000000"
    assert proposed.proposed_payee_amount_display == format_display(30_000_000, FIXTURE_ASSET_ID)

    cluster.alex.engine.emit_event(
        kind="notice.dispute",
        term_cid=pinned.term_cid,
        verification={
            "verified": True,
            "sender_authority_id": cluster.genesis.ledger_issuer(),
            "policy_epoch": "1",
            "checkpoint_seq": "0",
        },
        dispute=proposed,
        payload={"case_id": "case-r7-1", "state": "REVIEW_READY"},
    )
    ev = next(e for e in cluster.alex.app_client.get_events(limit=50).events if e.kind == "notice.dispute")
    assert ev.dispute is not None
    assert ev.dispute.payer_receives_limit == "100000000"
    assert ev.dispute.payee_receives_limit == "100000000"
    assert ev.dispute.proposed_payer_amount == "20000000"
    assert ev.dispute.proposed_payee_amount == "30000000"
    assert ev.dispute.proposed_payee_amount_display == format_display(30_000_000, FIXTURE_ASSET_ID)


@pytest.mark.xfail(strict=True, reason="Round 7 Item 5: RoyaltySplitWeight.per_use_amount not yet computed with largest_remainder")
def test_r7_item5_royalty_policy_per_use_shares_largest_remainder(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. GET /agent/v1/royalty-policies/{digest} fills per_use_amount via largest_remainder."""
    golden_act2 = _load_golden()["act2"]
    pol_dig = "s512:" + ("85" * 64)
    bom_dig = "s512:" + ("81" * 64)
    lic_dig = "s512:" + ("86" * 64)

    # Pin terms carrying Act 2 rights_dependency fee = 10_000_000.
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="r7-i5-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    proto["rights_dependencies"] = [
        TermsRightsDependency(
            license_digest=lic_dig,
            royalty_policy_digest=pol_dig,
            bom_revision_digest=bom_dig,
            fee=str(golden_act2["fee"]),
            payer_account_id="sam",
        ).model_dump(mode="json")
    ]
    cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="r7-i5-terms",
    )
    cluster.alex.engine.store.save_royalty_policy(
        royalty_policy_digest=pol_dig,
        policy={
            "royalty_policy_digest": pol_dig,
            "bom_revision_digest": bom_dig,
            "license_digest": lic_dig,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "fee_split": [
                {"payee_account_id": "maya", "basis_points": "7000", "role_label": "poc:publisher"},
                {"payee_account_id": "upstream-pool", "basis_points": "2800", "role_label": "poc:upstream_pool"},
                {"payee_account_id": "commons:reserve", "basis_points": "200", "role_label": "poc:commons"},
            ],
            "pool_account_id": "upstream-pool",
            "pool_split": [
                {"payee_account_id": "acoustic-lab", "basis_points": "6000", "role_label": "poc:upstream_primary"},
                {"payee_account_id": "hvac-coop", "basis_points": "4000", "role_label": "poc:upstream_secondary"},
            ],
            "cascade": "NONE",
        },
        epoch=0,
    )
    raw = cluster.alex.app_client._req("GET", f"/agent/v1/royalty-policies/{pol_dig}")
    pol = RoyaltyPolicyResponse.model_validate(raw)
    fee_by_payee = {row.payee_account_id: row for row in pol.fee_split}
    pool_by_payee = {row.payee_account_id: row for row in pol.pool_split}

    assert fee_by_payee["maya"].per_use_amount == str(golden_act2["publisher_amount"])
    assert fee_by_payee["maya"].per_use_amount_display == format_display(golden_act2["publisher_amount"], FIXTURE_ASSET_ID)
    assert fee_by_payee["upstream-pool"].per_use_amount == str(golden_act2["upstream_pool"])
    assert fee_by_payee["upstream-pool"].per_use_amount_display == format_display(golden_act2["upstream_pool"], FIXTURE_ASSET_ID)
    assert fee_by_payee["commons:reserve"].per_use_amount == str(golden_act2["commons_gross"])
    assert fee_by_payee["commons:reserve"].per_use_amount_display == format_display(golden_act2["commons_gross"], FIXTURE_ASSET_ID)
    assert pool_by_payee["acoustic-lab"].per_use_amount == str(golden_act2["upstream_first"])
    assert pool_by_payee["acoustic-lab"].per_use_amount_display == format_display(golden_act2["upstream_first"], FIXTURE_ASSET_ID)
    assert pool_by_payee["hvac-coop"].per_use_amount == str(golden_act2["upstream_second"])
    assert pool_by_payee["hvac-coop"].per_use_amount_display == format_display(golden_act2["upstream_second"], FIXTURE_ASSET_ID)

    # Uneven fee proves largest_remainder (not // 10000 truncation) is used and shares conserve the fee!
    uneven_dig = "s512:" + ("88" * 64)
    uneven_fee = 100
    proto_u = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto_u["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    proto_u["rights_dependencies"] = [
        TermsRightsDependency(
            license_digest=lic_dig,
            royalty_policy_digest=uneven_dig,
            bom_revision_digest=bom_dig,
            fee=str(uneven_fee),
            payer_account_id="sam",
        ).model_dump(mode="json")
    ]
    cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto_u),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="r7-i5-terms-uneven",
    )
    cluster.alex.engine.store.save_royalty_policy(
        royalty_policy_digest=uneven_dig,
        policy={
            "royalty_policy_digest": uneven_dig,
            "bom_revision_digest": bom_dig,
            "license_digest": lic_dig,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "fee_split": [
                {"payee_account_id": "maya", "basis_points": "3333"},
                {"payee_account_id": "upstream-pool", "basis_points": "3333"},
                {"payee_account_id": "commons:reserve", "basis_points": "3334"},
            ],
            "pool_account_id": "upstream-pool",
            "pool_split": [
                {"payee_account_id": "acoustic-lab", "basis_points": "5000"},
                {"payee_account_id": "hvac-coop", "basis_points": "5000"},
            ],
            "cascade": "NONE",
        },
        epoch=0,
    )
    raw_u = cluster.alex.app_client._req("GET", f"/agent/v1/royalty-policies/{uneven_dig}")
    pol_u = RoyaltyPolicyResponse.model_validate(raw_u)
    expected_top = largest_remainder(
        uneven_fee,
        (
            PolicyWeight("maya", 3333),
            PolicyWeight("upstream-pool", 3333),
            PolicyWeight("commons:reserve", 3334),
        ),
    )
    expected_pool = largest_remainder(
        expected_top[1],
        (PolicyWeight("acoustic-lab", 5000), PolicyWeight("hvac-coop", 5000)),
    )
    assert [parse_amount(r.per_use_amount or "0") for r in pol_u.fee_split] == list(expected_top)
    assert sum(parse_amount(r.per_use_amount or "0") for r in pol_u.fee_split) == uneven_fee
    assert [parse_amount(r.per_use_amount or "0") for r in pol_u.pool_split] == list(expected_pool)
    assert sum(parse_amount(r.per_use_amount or "0") for r in pol_u.pool_split) == expected_top[1]


@pytest.mark.xfail(strict=True, reason="Round 7 Item 6: GET /agent/v1/earnings not yet implemented on AgentNodeEngine")
def test_r7_item6_earnings_route_act2_totals_ledger_final_only_and_demurrage(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. GET /agent/v1/earnings sums ledger-final allocations and computes commons_demurrage."""
    golden_act2 = _load_golden()["act2"]

    # 1. Fresh node: 200 with empty payees and absent commons_demurrage.
    empty = EarningsResponse.model_validate(cluster.alex.app_client._req("GET", "/agent/v1/earnings"))
    assert empty.account_id == "alex"
    assert empty.payees == []
    assert empty.commons_demurrage is None
    assert empty.commons_demurrage_display is None

    # 2. Record two ledger-final Act 2 allocations + one unfinalized + one ahead-of-checkpoint allocation.
    pol_dig = "s512:" + ("85" * 64)
    bom_dig = "s512:" + ("81" * 64)
    latest_cp_seq = cluster.ledger_backend.get_latest_checkpoint().body["sequence"]

    def _act2_alloc(hex_byte: str, *, finalized: bool, cp_seq: str) -> dict[str, Any]:
        return {
            "allocation_digest": "s512:" + (hex_byte * 64),
            "royalty_policy_digest": pol_dig,
            "bom_revision_digest": bom_dig,
            "checkpoint_seq": cp_seq,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "gross_amount": str(golden_act2["fee"]),
            "legs": [
                {
                    "payee_account_id": "maya",
                    "amount": str(golden_act2["publisher_amount"]),
                    "basis_points": "7000",
                    "role_label": "poc:publisher",
                },
                {
                    "payee_account_id": "acoustic-lab",
                    "amount": str(golden_act2["upstream_first"]),
                    "basis_points": "1680",
                    "role_label": "poc:upstream_primary",
                },
                {
                    "payee_account_id": "hvac-coop",
                    "amount": str(golden_act2["upstream_second"]),
                    "basis_points": "1120",
                    "role_label": "poc:upstream_secondary",
                },
                {
                    "payee_account_id": "commons:reserve",
                    "amount": str(golden_act2["commons_net"]),
                    "basis_points": "200",
                    "role_label": "poc:commons",
                },
            ],
            "finalized": finalized,
        }

    # Two valid ledger-final allocations:
    cluster.alex.engine.store.save_royalty_allocation(
        allocation_digest="s512:" + ("a1" * 64),
        allocation=_act2_alloc("a1", finalized=True, cp_seq=latest_cp_seq),
        epoch=0,
    )
    cluster.alex.engine.store.save_royalty_allocation(
        allocation_digest="s512:" + ("a2" * 64),
        allocation=_act2_alloc("a2", finalized=True, cp_seq=latest_cp_seq),
        epoch=0,
    )
    # Unfinalized allocation MUST be ignored:
    cluster.alex.engine.store.save_royalty_allocation(
        allocation_digest="s512:" + ("b1" * 64),
        allocation=_act2_alloc("b1", finalized=False, cp_seq=latest_cp_seq),
        epoch=0,
    )
    # Allocation claiming a checkpoint ahead of the verified finalized ledger head MUST be ignored:
    cluster.alex.engine.store.save_royalty_allocation(
        allocation_digest="s512:" + ("b2" * 64),
        allocation=_act2_alloc("b2", finalized=True, cp_seq="999999"),
        epoch=0,
    )

    resp = EarningsResponse.model_validate(cluster.alex.app_client._req("GET", "/agent/v1/earnings"))
    by_payee = {(p.payee_account_id, p.role_label): p for p in resp.payees}
    assert by_payee[("maya", "poc:publisher")].amount == str(2 * golden_act2["publisher_amount"])
    assert by_payee[("maya", "poc:publisher")].amount_display == format_display(
        2 * golden_act2["publisher_amount"], FIXTURE_ASSET_ID
    )
    assert by_payee[("acoustic-lab", "poc:upstream_primary")].amount == str(2 * golden_act2["upstream_first"])
    assert by_payee[("hvac-coop", "poc:upstream_secondary")].amount == str(2 * golden_act2["upstream_second"])
    assert by_payee[("commons:reserve", "poc:commons")].amount == str(2 * golden_act2["commons_net"])

    expected_demurrage = 2 * golden_act2["hold_decay"]
    assert resp.commons_demurrage == str(expected_demurrage)
    assert resp.commons_demurrage_display == format_display(expected_demurrage, FIXTURE_ASSET_ID)
    assert parse_display(resp.commons_demurrage_display, FIXTURE_ASSET_ID) == expected_demurrage

    # 3. When demurrage IS itself a payee leg (gross_amount == sum(legs)), commons_demurrage is omitted.
    cluster.sam.engine.store.save_royalty_allocation(
        allocation_digest="s512:" + ("c1" * 64),
        allocation={
            "allocation_digest": "s512:" + ("c1" * 64),
            "royalty_policy_digest": pol_dig,
            "bom_revision_digest": bom_dig,
            "checkpoint_seq": latest_cp_seq,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "gross_amount": "400134292",
            "legs": [
                {"payee_account_id": "alex", "amount": "400000000", "role_label": "poc:payee"},
                {"payee_account_id": "commons:reserve", "amount": "134292", "role_label": "poc:commons_demurrage"},
            ],
            "finalized": True,
        },
        epoch=0,
    )
    sam_earn = EarningsResponse.model_validate(cluster.sam.app_client._req("GET", "/agent/v1/earnings"))
    assert len(sam_earn.payees) == 2
    assert sam_earn.commons_demurrage is None
    assert sam_earn.commons_demurrage_display is None
