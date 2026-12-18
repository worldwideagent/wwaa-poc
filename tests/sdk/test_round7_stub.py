"""Round 7: the recorded stub serves the new Act 1 and Act 2 fields."""

from __future__ import annotations

import pytest
from wwaa_app_sdk import AgentClient

from tests.stubnode import act1, build_act1_stub_node
from tests.stubnode.act1 import format_stub_display
from tests.stubnode.server import StubNode


def _client(stub: StubNode) -> AgentClient:
    return AgentClient("http://stub-node:7100", stub.token, transport=stub.transport())


@pytest.mark.xfail(strict=True, reason="round 7: stub pinned terms omit the aggregate amounts")
@pytest.mark.unit
def test_act1_terms_serve_carry_lien_and_refundable_principal() -> None:
    """Act 1 pinned terms carry the three node-computed totals and their displays."""
    stub = build_act1_stub_node()
    with _client(stub) as client:
        terms = client.get_terms(act1.ACT1_TERM_CID).model_dump()
    carry = str(int(act1.ACT1_PRIMARY_CARRY) + int(act1.ACT1_SECONDARY_CARRY))
    assert terms["carry_buffer_total"] == carry
    assert terms["carry_buffer_total_display"] == format_stub_display(carry)
    assert terms["seller_lien"] == "391906"
    assert terms["seller_lien_display"] == format_stub_display("391906")
    assert terms["refundable_hold_principal"] == act1.ACT1_SECONDARY_PRINCIPAL
    assert terms["refundable_hold_principal_display"] == format_stub_display(
        act1.ACT1_SECONDARY_PRINCIPAL
    )


@pytest.mark.xfail(strict=True, reason="round 7: stub does not serve GENESIS_SEEDED")
@pytest.mark.unit
def test_stub_serves_genesis_seeded_memory_status() -> None:
    """A recorded procedure revision uses the amendment 10 memory status."""
    stub = build_act1_stub_node()
    with _client(stub) as client:
        page = client.query_spine(status="GENESIS_SEEDED")
    assert len(page.revisions) == 1
    assert page.revisions[0].status == "GENESIS_SEEDED"
    assert page.revisions[0].spine_class == "PROCEDURES"


@pytest.mark.xfail(strict=True, reason="round 7: stub dispute projection has no party limits")
@pytest.mark.unit
def test_stub_dispute_serves_pinned_party_limits() -> None:
    """A dispute on an Act 1 hold reports each party's pinned limit and display."""
    stub = build_act1_stub_node()
    with _client(stub) as client:
        stub.push_event(
            "notice.dispute",
            dispute={
                "case_id": "case-act1-limits",
                "hold_id": act1.ACT1_HOLD_PRIMARY_ID,
                "disputed_amount": "50000000",
                "asset_id": act1.FIXTURE_ASSET_ID,
                "exponent": act1.FIXTURE_ASSET_EXPONENT,
                "state": "OPEN",
                "deadline_epoch": "120",
            },
        )
        dispute = client.get_events(wait_ms=0, kinds=["notice.dispute"]).events[0].dispute
    assert dispute is not None
    assert dispute.payer_receives_limit == act1.ACT1_PRIMARY_PRINCIPAL
    assert dispute.payee_receives_limit == act1.ACT1_PRIMARY_PRINCIPAL
    assert dispute.payer_receives_limit_display == format_stub_display(act1.ACT1_PRIMARY_PRINCIPAL)
    assert dispute.payee_receives_limit_display == format_stub_display(act1.ACT1_PRIMARY_PRINCIPAL)
    assert dispute.proposed_payer_amount is None
    assert dispute.proposed_payee_amount is None


@pytest.mark.xfail(strict=True, reason="round 7: stub has no cumulative earnings read")
@pytest.mark.unit
def test_stub_earnings_sum_settled_royalty_allocations() -> None:
    """Publisher earnings are the Act 2 settlement plus commons demurrage."""
    stub = build_act1_stub_node(persona="publisher")
    with _client(stub) as client:
        earnings = client.get_earnings()
    by_role = {row.role_label: row for row in earnings.payees}
    assert by_role["poc:publisher"].amount == "7000000"
    assert by_role["poc:upstream_primary"].amount == "1680000"
    assert by_role["poc:upstream_secondary"].amount == "1120000"
    assert by_role["poc:commons"].amount == "62350"
    for row in earnings.payees:
        assert row.amount_display == format_stub_display(row.amount)
    assert earnings.commons_demurrage == "137650"
    assert earnings.commons_demurrage_display == format_stub_display("137650")


@pytest.mark.xfail(strict=True, reason="round 7: royalty view has no per-use shares")
@pytest.mark.unit
def test_stub_royalty_policy_serves_per_use_shares() -> None:
    """Each split row carries its per-use share of the pinned module fee."""
    stub = build_act1_stub_node(persona="publisher")
    with _client(stub) as client:
        policy = client.get_royalty_policy(act1.ACT2_ROYALTY_POLICY_DIGEST)
    fee = {row.role_label: row for row in policy.fee_split}
    pool = {row.role_label: row for row in policy.pool_split}
    assert fee["poc:publisher"].per_use_amount == "7000000"
    assert fee["poc:upstream_pool"].per_use_amount == "2800000"
    assert fee["poc:commons"].per_use_amount == "200000"
    assert pool["poc:upstream_primary"].per_use_amount == "1680000"
    assert pool["poc:upstream_secondary"].per_use_amount == "1120000"
    for row in (*policy.fee_split, *policy.pool_split):
        assert row.per_use_amount_display == format_stub_display(row.per_use_amount)
