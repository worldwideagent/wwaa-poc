"""The stub node treats a coverage breach as the node does: closed, but no successful end.

The breach itself is recorded by hand, because no draft of an application causes one. Everything
around it goes through the SDK.
"""

from __future__ import annotations

import pytest
from wwaa_app_sdk import ActionKind, AgentClient, Decision, Stage

from tests.sdk.test_round10_fresh_stub import (
    _accept,
    _draft,
    _events,
    _guest_mandate,
    _linked,
    _of,
    _pay,
    _publish,
)
from tests.stubnode import act1
from tests.stubnode.server import StubNode

_CLAIMS = {"spendable:alex": "10000", "spendable:sam": "15000"}


def _breach(node: StubNode, term_cid: str, hold_id: str) -> None:
    node._mark_hold(hold_id, "COVERAGE_BREACH", _CLAIMS)
    node.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={
            "hold_id": hold_id,
            "state": "COVERAGE_BREACH",
            "term_cid": term_cid,
            "payee_amount": "39990000",
            "returned": "59985000",
            "breach_open": "25000",
            "breach_secured": "0",
        },
    )


def _release(host: AgentClient, term_cid: str) -> None:
    released = host.submit_draft(
        _draft(
            ActionKind.HOLD_RELEASE,
            "prop-breach-release",
            purpose="action:release",
            recipient="sam",
            term_cid=term_cid,
        ),
        idempotency_key="breach-release",
    )
    assert released.decision is Decision.ALLOW


@pytest.mark.unit
def test_a_breached_hold_is_closed_and_names_its_open_claims() -> None:
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        _pay(guest, term_cid)
        assert [hold.open_claims for hold in guest.list_holds().holds] == [[], []]
        _breach(payer, term_cid, act1.ACT1_HOLD_PRIMARY_ID)
        rows = {hold.hold_id: hold for hold in guest.list_holds().holds}
        row = rows[act1.ACT1_HOLD_PRIMARY_ID]
        assert (row.state, row.live_amount, row.live_amount_display) == ("COVERAGE_BREACH", "0", "0.000000 KNC")
        assert [
            (claim.account_ref, claim.amount_display, claim.secured_amount_display) for claim in row.open_claims
        ] == [
            ("spendable:alex", "0.010000 KNC", "0.000000 KNC"),
            ("spendable:sam", "0.015000 KNC", "0.000000 KNC"),
        ]
        assert payer._term_has_ledger_hold(term_cid)
        assert rows[act1.ACT1_HOLD_SECONDARY_ID].open_claims == []
        payload = _of(_events(guest), "hold.updated")[-1].payload
        assert (payload["breach_open_display"], payload["breach_secured_display"]) == ("0.025000 KNC", "0.000000 KNC")


@pytest.mark.unit
def test_no_final_receipt_comes_after_a_breach() -> None:
    """Every hold is closed, so nothing is locked. The payment stays CONFIRMED and gets no receipt."""
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        paid = _pay(guest, term_cid)
        assert guest.get_operation(paid.operation_id).exposure
        for node in (payer, provider):
            _breach(node, term_cid, act1.ACT1_HOLD_PRIMARY_ID)
        assert guest.get_operation(paid.operation_id).exposure
        _release(host, term_cid)
        states = {hold.hold_id: hold.state for hold in guest.list_holds().holds}
        assert states == {act1.ACT1_HOLD_PRIMARY_ID: "COVERAGE_BREACH", act1.ACT1_HOLD_SECONDARY_ID: "RELEASED"}
        assert _of(_events(guest), "receipt.final") == []
        after = guest.get_operation(paid.operation_id)
        assert (after.stage, after.exposure, after.receipts) == (Stage.CONFIRMED, [], [])


@pytest.mark.unit
def test_a_breach_is_not_turned_into_a_release() -> None:
    with _linked() as (payer, provider, guest, host):
        term_cid, _schema = _publish(host, provider)
        _guest_mandate(payer, guest)
        _accept(guest, term_cid)
        _pay(guest, term_cid)
        for node in (payer, provider):
            _breach(node, term_cid, act1.ACT1_HOLD_SECONDARY_ID)
        _release(host, term_cid)
        for client in (guest, host):
            row = next(h for h in client.list_holds().holds if h.hold_id == act1.ACT1_HOLD_SECONDARY_ID)
            assert row.state == "COVERAGE_BREACH" and row.open_claims
            events = _of(_events(client), "hold.updated")
            assert not [event for event in events if event.payload.get("state") == "RELEASED"]
