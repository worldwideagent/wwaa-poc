"""What Nomad shows for a hold that did not simply settle or go back.

A coverage breach closed the hold with less than it owed: it has its own word and never looks settled or
returned. A divided hold paid both sides, so both amounts are on the screen.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from fastapi.testclient import TestClient
from nomad_client import SdkNomadPort, create_app
from nomad_client.sdk_translate import event_view
from wwaa_app_sdk import AgentClient, AgentEvent, EventVerification

from tests.apps.nomad_client.test_amount_provenance import _node_response, _parse_page, _resolve_pointer
from tests.apps.nomad_client.test_sdk_node_mode import RecordingTransport, _port, _prepare_booked
from tests.stubnode import StubNode, act1, build_act1_stub_node
from tests.stubnode.act1 import format_stub_display

pytestmark = pytest.mark.apps

PRIMARY, SECONDARY = act1.ACT1_HOLD_PRIMARY_ID, act1.ACT1_HOLD_SECONDARY_ID
ENDED_WELL = re.compile(r"\b(settled|returned|refunded|released|finished|finalised|completed)\b", re.IGNORECASE)
SETTLED = {
    "payee_amount": act1.ACT1_PRIMARY_PRINCIPAL,
    "demurrage": act1.ACT1_PRIMARY_DEMURRAGE,
    "rebate": act1.ACT1_PRIMARY_REBATE,
}
BREACH = {
    "payee_amount": "39990000",
    "returned": "59985000",
    "demurrage": "114514",
    "breach_open": "25000",
    "breach_secured": "0",
}
CLAIMS = {"spendable:alex": "10000", "spendable:sam": "15000"}


def _shown(figures: dict[str, str]) -> dict[str, str]:
    return figures | {f"{key}_display": format_stub_display(value) for key, value in figures.items()}


class _Ended:
    """A booked stay on the stub node whose holds are then closed as the node would report it."""

    def __init__(self) -> None:
        self.stub: StubNode = build_act1_stub_node(simulate_lost_ack=True)
        self.port: SdkNomadPort = _port(self.stub, RecordingTransport(self.stub))
        _prepare_booked(self.port)
        self.pay = next(op for op in self.stub._operations.values() if op["action_kind"] == "PAY_HOLD")
        self.pay["exposure"] = []
        self.client = TestClient(create_app(self.port))

    def close(self, hold_id: str, state: str, figures: dict[str, str], claims: dict[str, str] | None = None) -> None:
        hold = next(row for row in self.stub._holds if row["hold_id"] == hold_id)
        hold.update(state=state, **_shown({"live_amount": "0"}))
        hold["open_claims"] = [
            {"account_ref": ref, **_shown({"amount": amount, "secured_amount": "0"})}
            for ref, amount in (claims or {}).items()
        ]
        self.event("hold.updated", {"hold_id": hold_id, "state": state, **_shown(figures)})

    def event(self, kind: str, payload: dict[str, Any]) -> None:
        self.stub.push_event(
            kind, operation_id=self.pay["operation_id"], term_cid=act1.ACT1_TERM_CID, payload=payload
        )

    def receipt(self) -> None:
        self.pay["receipts"] = [{
            "receipt_digest": act1.ACT1_RECEIPT_DIGEST,
            "accepted_contract_digest": act1.ACT1_TERM_CID,
            "allocation_digest": act1.ACT1_ALLOCATION_DIGEST,
            "status": "ACCEPTED",
            "finality_basis": act1.ACT1_FINALITY_BASIS,
            "checkpoint_seq": "2",
        }]

    def page(self, route: str) -> tuple[str, list[tuple[str, str]]]:
        """The words of one page, and its amounts with the place each was copied from."""
        parsed = _parse_page(self.client.get(route))
        with AgentClient("http://sam-node:7100", self.stub.token, transport=self.stub.transport()) as node:
            for marker in parsed.markers:
                body = _node_response(node, marker["route"])
                assert _resolve_pointer(body, marker["pointer"]) == marker["display"]
        words = " ".join(" ".join(parsed.outside_text).split())
        return words, [(marker["pointer"], marker["display"]) for marker in parsed.markers]


def _fields(amounts: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(pointer.rsplit("/", 1)[1].removesuffix("_display"), display) for pointer, display in amounts]


@pytest.fixture
def ended() -> _Ended:
    return _Ended()


@pytest.fixture
def breached(ended: _Ended) -> _Ended:
    # An earlier purchase came to its good end. That says nothing about this one.
    ended.stub.push_event("receipt.final", payload={})
    ended.close(PRIMARY, "SETTLED", SETTLED)
    ended.close(SECONDARY, "COVERAGE_BREACH", BREACH, CLAIMS)
    return ended


@pytest.mark.parametrize("route", ["/", "/stay", "/stay/checkout", "/stay/receipt"])
@pytest.mark.parametrize("with_receipt", [True, False])
def test_a_breach_has_its_own_word_and_both_amounts(breached: _Ended, route: str, with_receipt: bool) -> None:
    if with_receipt:
        breached.receipt()
    words, amounts = breached.page(route)
    assert "Coverage breach. This hold closed with less than it owed. Part of it is still unpaid." in words
    assert "Still owed to alex" in words and "Still owed to sam" in words and "Of that, secured" in words
    assert [item for item in amounts if "/open_claims/" in item[0]] == [
        ("/holds/1/open_claims/0/amount_display", "0.010000 KNC"),
        ("/holds/1/open_claims/0/secured_amount_display", "0.000000 KNC"),
        ("/holds/1/open_claims/1/amount_display", "0.015000 KNC"),
        ("/holds/1/open_claims/1/secured_amount_display", "0.000000 KNC"),
    ]
    assert ENDED_WELL.findall(words) == []


def test_a_breach_is_named_while_its_hold_cannot_be_read(breached: _Ended) -> None:
    assert (stay := breached.port.get_active_stay()) is not None and stay.status_label == "Coverage breach"
    breached.stub._holds.clear()
    stay = breached.port.get_active_stay()
    assert stay is not None and (stay.status_label, stay.breached_holds) == ("Coverage breach", [])
    for route in ("/", "/stay"):
        assert "Coverage breach" in breached.page(route)[0]


def test_checkout_cannot_pay_what_a_breach_left_open(breached: _Ended) -> None:
    words, _ = breached.page("/stay/checkout")
    assert "Checkout cannot pay what is still owed" in words
    assert "payable at checkout" not in words
    assert 'action="/stay/checkout"' not in breached.client.get("/stay/checkout").text


def test_checkout_stays_possible_while_another_hold_is_open(ended: _Ended) -> None:
    ended.close(SECONDARY, "COVERAGE_BREACH", BREACH, CLAIMS)
    words, _ = ended.page("/stay/checkout")
    assert "Coverage breach." in words and "Checkout cannot pay" not in words
    assert 'action="/stay/checkout"' in ended.client.get("/stay/checkout").text


def test_the_feed_names_a_breach_and_does_not_call_itself_settled(breached: _Ended) -> None:
    words, amounts = breached.page("/stay/events")
    assert "Coverage breach: the hold closed with less than it owed." in words
    assert _fields(amounts) == [
        ("payee_amount", "39.990000 KNC"),
        ("returned", "59.985000 KNC"),
        ("breach_open", "0.025000 KNC"),
        ("breach_secured", "0.000000 KNC"),
    ]
    assert ENDED_WELL.findall(words) == []


def test_the_receipt_of_a_breach_gives_no_total(breached: _Ended) -> None:
    breached.receipt()
    words, amounts = breached.page("/stay/receipt")
    assert "Payments From the Holds" in words and "Net guest cost" not in words
    # The sender of an event is not the party that is owed the money.
    assert "Still owed ·" not in words and "Paid to host ·" not in words
    fields = [field for field, _ in _fields(amounts)]
    assert fields[-8:] == [
        "payee_amount", "demurrage", "rebate",
        "payee_amount", "demurrage", "returned", "breach_open", "breach_secured",
    ]
    assert fields.count("payee_amount") == 2 and fields.count("returned") == 1
    # The word of the receipt record, ACCEPTED, would read as a good end.
    assert "ACCEPTED" not in words
    receipt = breached.port.get_receipt()
    assert receipt is not None
    assert (receipt.finalized, receipt.payout_to_host_micro, receipt.refund_to_guest_micro) == (False, None, None)


def test_the_receipt_names_a_breach_while_the_node_cannot_read_the_hold(breached: _Ended) -> None:
    """The node leaves out a hold row when the ledger does not answer. The event is still there."""
    breached.receipt()
    breached.stub._holds.clear()
    words, amounts = breached.page("/stay/receipt")
    assert "Coverage breach" in words and "Still owed" in words and "Of that, secured" in words
    assert _fields(amounts)[-2:] == [("breach_open", "0.025000 KNC"), ("breach_secured", "0.000000 KNC")]
    assert ENDED_WELL.findall(words) == []
    assert "Settlement Postings" not in words and "ACCEPTED" not in words


@pytest.mark.parametrize("state", ["SETTLED", "COVERAGE_BREACH"])
def test_the_budget_does_not_call_a_breach_settled(ended: _Ended, state: str) -> None:
    ended.close(PRIMARY, state, BREACH if state == "COVERAGE_BREACH" else SETTLED)
    ended.port.submit_bundle_import("opaque", idempotency_key="import-budget")
    label, other = ("Spent", "Settled") if state == "COVERAGE_BREACH" else ("Settled", "Spent")
    for route in ("/mandate", "/import"):
        words, _ = ended.page(route)
        assert re.search(rf"\b{label}\b", words) and not re.search(rf"\b{other}\b", words)


def test_the_import_page_names_a_breach(breached: _Ended) -> None:
    breached.port.submit_bundle_import("opaque", idempotency_key="import-breach")
    words, amounts = breached.page("/import")
    assert f"{PRIMARY} (SETTLED)" in words
    assert f"{SECONDARY} (Coverage breach)" in words
    assert "COVERAGE_BREACH" not in words
    # Only the hold that settled still names an undisputed part.
    assert words.count("Undisputed part") == 1
    assert ("/holds/1/open_claims/0/amount_display", "0.010000 KNC") in amounts
    assert ("/holds/1/open_claims/0/secured_amount_display", "0.000000 KNC") in amounts


def test_a_divided_hold_shows_what_both_sides_got(ended: _Ended) -> None:
    ended.close(PRIMARY, "SETTLED", SETTLED)
    ended.close(
        SECONDARY, "RELEASED", {"payee_amount": "30000000", "returned": "70040000", "demurrage": "49514"}
    )
    ended.event("receipt.final", _shown({"payer_net_cost": "430183806", "payee_amount": "430000000"}))
    ended.receipt()
    words, amounts = ended.page("/stay")
    assert "The hold was divided between host and guest." in words
    assert "Paid to host: " in words and "Paid back to guest: " in words
    assert _fields(amounts)[-2:] == [("payee_amount", "30.000000 KNC"), ("returned", "70.040000 KNC")]
    assert "breach" not in words.lower()
    words, amounts = ended.page("/stay/receipt")
    assert "Paid to host" in words and "Returned / refunded to guest" in words
    assert ("payee_amount", "430.000000 KNC") in _fields(amounts)
    assert ("payee_amount", "30.000000 KNC") in _fields(amounts)
    assert ("returned", "70.040000 KNC") in _fields(amounts)


def test_a_part_returned_before_the_settlement_is_no_unused_carry(ended: _Ended) -> None:
    ended.close(
        PRIMARY, "SETTLED", {**SETTLED, "payee_amount": "370000000", "returned": "30000000"}
    )
    ended.close(SECONDARY, "RELEASED", {"returned": act1.ACT1_SECONDARY_RETURNED, "demurrage": "0"})
    ended.event("receipt.final", _shown({"payer_net_cost": "370134292", "payee_amount": "370000000"}))
    ended.receipt()
    words, amounts = ended.page("/stay")
    assert "The hold was divided between host and guest." in words
    assert _fields(amounts)[-2:] == [("payee_amount", "370.000000 KNC"), ("returned", "30.000000 KNC")]
    words, amounts = ended.page("/stay/receipt")
    assert ("returned", "30.000000 KNC") in _fields(amounts) and ("rebate", "0.178986 KNC") in _fields(amounts)
    receipt = ended.port.get_receipt()
    assert receipt is not None and receipt.refund_to_guest_micro is not None
    assert receipt.refund_to_guest_micro.amount == act1.ACT1_SECONDARY_RETURNED


@pytest.mark.parametrize(
    "payload",
    [
        {"state": "SETTLED", **SETTLED},
        {"state": "RELEASED", "returned": act1.ACT1_SECONDARY_RETURNED, "demurrage": "0"},
        # A refund after the seller's breach gave everything back: there is nothing to add.
        {"state": "RELEASED", "returned": act1.ACT1_SECONDARY_LOCKED, "demurrage": "0", "payee_amount": "0"},
    ],
)
def test_an_ordinary_ending_looks_as_before(payload: dict[str, str]) -> None:
    state = payload["state"]
    figures = {key: value for key, value in payload.items() if key != "state"}
    event = AgentEvent(
        seq="1", event_id="evt-1", kind="hold.updated", payload={"state": state, **_shown(figures)},
        verification=EventVerification(verified=True),
    )
    item = event_view(event)
    assert (item.summary, item.amounts) == ("hold.updated", [])
