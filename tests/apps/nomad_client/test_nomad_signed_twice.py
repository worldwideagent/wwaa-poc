"""Nomad warns when the node has signed two different statements about one observation."""

from __future__ import annotations

import re
from typing import Any

import pytest
from fastapi.testclient import TestClient
from nomad_client import InMemoryNomadPort, SdkNomadPort, create_app
from nomad_client.port import EventFeedPage, EventItem, OperationView
from nomad_client.sdk_port import NodeConnectionError
from nomad_client.signed_twice import read_signed_twice

from tests.apps.nomad_client.conftest import extract_csrf_and_op_key
from tests.stubnode import act1, build_act1_stub_node

pytestmark = pytest.mark.apps

CODE = "EQUIVOCATION_PROVEN"
AFFECTED = "op-observe-twice"
HOLD = "hold-" + "9" * 128
TITLE = "Warning: your node signed two different statements about the same observation."
PAGES = ("/", "/stay", "/stay/checkout", "/stay/receipt")


class MarkedPort(InMemoryNomadPort):
    """The imported stay, with one observation that the node has flagged."""

    def arrange(
        self,
        *,
        stage: str = "CONFIRMED",
        code: bool = True,
        event: bool = False,
        readable: bool = True,
        hold: str | None = HOLD,
    ) -> MarkedPort:
        self.marked_stage, self.code, self.announced, self.readable, self.hold = stage, code, event, readable, hold
        return self

    def list_operations(self) -> list[OperationView]:
        row = OperationView(
            operation_id=AFFECTED,
            original_operation_id=AFFECTED,
            action_kind="OBSERVE",
            stage=self.marked_stage,
            decision="ALLOW",
            reason_codes=[CODE] if self.code else [],
            term_cid=self.get_active_stay().term_cid,
            action_intent_digest=None,
        )
        return [*super().list_operations(), *([row] if self.readable else [])]

    def get_events(self, *, cursor: str | None = None) -> EventFeedPage:
        page = super().get_events(cursor=cursor)
        term = self.get_active_stay().term_cid
        rows: list[dict[str, Any]] = [{"summary": "CONFIRMED-observation"}]
        if self.announced:
            rows.append({"summary": "operation.updated", "reason": CODE, "hold_id": self.hold})
        added = [
            EventItem(
                seq=900 + index,
                event_id=f"ev-twice-{index}",
                kind="operation.updated",
                operation_id=AFFECTED,
                recorded_at=None,
                term_cid=term,
                **row,
            )
            for index, row in enumerate(rows)
        ]
        after = int(cursor) if cursor and cursor.isdigit() else 0
        visible = [item for item in added if item.seq > after]
        return page.model_copy(
            update={"events": [*page.events, *visible], "next_cursor": str(added[-1].seq)}
        )


class ConfirmingPort(MarkedPort):
    """The recorded outcome of the affected operation arrives when the owner asks for it."""

    def reconcile_operation(self, operation_id: str, *, idempotency_key: str) -> OperationView:
        self.marked_stage = "CONFIRMED"
        row = next(row for row in self.list_operations() if row.operation_id == operation_id)
        return row.model_copy(update={"summary": CODE})


class StandingPort(MarkedPort):
    """The other statement stands: its checkout operation is confirmed. Only the affected one stays unknown."""

    def list_operations(self) -> list[OperationView]:
        rows = super().list_operations()
        standing = rows[-1].model_copy(
            update={"operation_id": "op-observe-standing", "stage": "CONFIRMED", "reason_codes": []}
        )
        return [*rows, standing]


class CountingPort(MarkedPort):
    """Count operation and event reads, and optionally fail the operation list."""

    def __init__(self, *, fail_list: bool = False, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.fail_list = fail_list
        self.list_calls = 0
        self.event_calls = 0

    def list_operations(self) -> list[OperationView]:
        self.list_calls += 1
        if self.fail_list:
            raise NodeConnectionError("node unreachable")
        return super().list_operations()

    def get_events(self, *, cursor: str | None = None) -> EventFeedPage:
        self.event_calls += 1
        return super().get_events(cursor=cursor)


def _client(**how: Any) -> TestClient:
    return TestClient(create_app(MarkedPort(scenario="imported").arrange(**how)))


def _get(client: TestClient, path: str) -> str:
    response = client.get(path)
    assert response.status_code == 200
    return response.text


@pytest.mark.parametrize("stage", ["CONFIRMED", "UNKNOWN"])
def test_operation_with_the_code_warns_on_first_and_booking_pages(stage: str) -> None:
    client = _client(stage=stage)
    for path in PAGES:
        page = _get(client, path)
        assert page.count(TITLE) == 1, path
        assert f'operation <span class="nm-mono">{AFFECTED}</span>' in page
        assert "The statement of this operation is not sent again." in page
        assert (
            "The ledger can take the two statements as proof against you, the owner of the node, "
            "and you can lose a bond." in page
        )
        assert (
            "Your node keeps to one of the two statements. If you confirm the observation again, "
            "it does not sign a different one." in page
        )
        assert "Keep the data of your node for a dispute." in page
        assert "Do not confirm this observation again" not in page
        assert "second statement was not sent" not in page
        assert "No checkout observation can be sent" not in page


def test_confirmed_operation_with_the_code_is_no_finished_step_and_keeps_checkout_form() -> None:
    plain = _get(_client(code=False), "/stay")
    assert "CONFIRMED-observation" in plain
    page = _get(_client(), "/stay")
    assert "CONFIRMED-observation" not in page
    assert "CONFIRMED · see the warning" in page
    assert "This operation signed a statement that differs from another one of your node." in page
    assert "Two different statements were signed for this operation." not in page
    assert "Imported mid-stay" in page
    assert '<span class="nm-badge nm-badge-warn">See the warning</span>' not in page
    checkout = _get(_client(), "/stay/checkout")
    assert 'action="/stay/checkout"' in checkout
    assert "No checkout observation can be sent" not in checkout
    assert "The node confirmed the checkout" not in checkout


def test_checkout_post_stays_open_and_is_not_refused() -> None:
    port = MarkedPort(scenario="imported").arrange(code=False)
    client = TestClient(create_app(port))
    csrf, key = extract_csrf_and_op_key(_get(client, "/stay/checkout"))
    port.arrange(code=True)
    response = client.post("/stay/checkout", data={"csrf_token": csrf, "operation_key": key})
    sent = [call for call in port.recorded_calls if call.method == "submit_draft"]
    assert response.status_code == 200
    assert len(sent) == 1
    assert "Node Gate Result" in response.text
    assert "Undisputed part settled." in response.text
    assert TITLE in response.text
    assert "No checkout observation can be sent" not in response.text


def test_checkout_page_still_shows_done_when_another_operation_confirmed() -> None:
    port = StandingPort(scenario="checked_out").arrange(stage="UNKNOWN", code=False)
    client = TestClient(create_app(port))
    before = _get(client, "/stay/checkout")
    port.arrange(stage="UNKNOWN", code=True)
    after = _get(client, "/stay/checkout")
    assert "Undisputed part settled." in before
    assert "Undisputed part settled." in after
    assert TITLE in after
    assert "No checkout observation can be sent" not in after


def test_stay_and_receipt_keep_their_real_status_beside_the_warning() -> None:
    client = TestClient(create_app(MarkedPort(scenario="resolved").arrange()))
    welcome = _get(client, "/")
    stay = _get(client, "/stay")
    receipt = _get(client, "/stay/receipt")
    assert "Completed &amp; settled in Block #8" in welcome and TITLE in welcome
    assert "See the warning" not in welcome
    assert "Completed &amp; settled in Block #8" in stay and TITLE in stay
    assert "See the warning" not in stay.split("Operations", 1)[0]
    assert "Finalised (2-of-3 SLH-DSA-128s checkpoint)" in receipt and TITLE in receipt
    assert "See the warning" not in receipt


def test_reconciled_affected_operation_is_not_reported_as_a_success() -> None:
    client = TestClient(create_app(ConfirmingPort(scenario="imported").arrange(stage="UNKNOWN")))
    csrf, key = extract_csrf_and_op_key(_get(client, "/stay"))
    page = client.post(
        f"/operations/{AFFECTED}/reconcile", data={"csrf_token": csrf, "operation_key": key},
    )
    assert page.status_code == 200, page.text
    assert TITLE in page.text
    assert '<div class="nm-alert nm-alert-ok" role="status">' not in page.text
    assert f'<div class="nm-alert nm-alert-danger" role="status">Operation {AFFECTED} checked (CONFIRMED)' in page.text


@pytest.mark.parametrize("readable", [False, True])
def test_the_event_alone_warns_on_pages_that_read_events(readable: bool) -> None:
    client = _client(code=False, event=True, readable=readable)
    stay = _get(client, "/stay")
    assert stay.count(TITLE) == 1
    assert f'hold <span class="nm-mono">{HOLD}</span>' in stay
    assert "CONFIRMED-observation" not in stay
    assert "two different statements about one observation were signed" in stay
    poll = _get(client, "/stay/events")
    assert poll.count(TITLE) == 1
    assert f'hold <span class="nm-mono">{HOLD}</span>' in poll
    assert "CONFIRMED-observation" not in poll


def test_event_and_operation_give_one_warning_with_the_hold() -> None:
    client = _client(event=True)
    for path in PAGES:
        page = _get(client, path)
        assert page.count(TITLE) == 1 and f'hold <span class="nm-mono">{HOLD}</span>' in page


def test_polled_event_feed_brings_warning_once_via_oob() -> None:
    port = MarkedPort(scenario="imported").arrange(code=False, event=False)
    client = TestClient(create_app(port))
    before = _get(client, "/stay")
    assert re.search(r'<div id="nomad-signed-twice" hidden>\s*</div>', before)
    assert "lose a bond" not in before
    port.arrange(code=True, event=True)
    first = client.get("/stay/events?cursor=900")
    assert first.status_code == 200
    assert 'id="nomad-signed-twice" hx-swap-oob="outerHTML"' in first.text
    assert first.text.count(TITLE) == 1
    assert f'hold <span class="nm-mono">{HOLD}</span>' in first.text
    assert "you can lose a bond" in first.text
    idle = client.get("/stay/events?cursor=901")
    assert idle.status_code == 204
    again = client.get("/stay/events?cursor=0")
    assert again.status_code == 200
    assert again.text.count('id="nomad-signed-twice" hx-swap-oob="outerHTML"') == 1
    assert again.text.count(TITLE) == 1


def test_ids_are_escaped() -> None:
    page = _get(_client(event=True, hold="<script>x</script>"), "/")
    assert "<script>x" not in page and "&lt;script&gt;x" in page


def test_ordinary_operation_gives_no_warning() -> None:
    client = _client(code=False)
    for path in PAGES:
        assert TITLE not in _get(client, path)


def test_read_signed_twice_skips_events_when_clean_or_list_fails() -> None:
    clean = CountingPort(scenario="imported").arrange(code=False, event=True)
    assert read_signed_twice(clean) == []
    assert (clean.list_calls, clean.event_calls) == (1, 0)

    flagged = CountingPort(scenario="imported").arrange(code=True, event=True)
    found = read_signed_twice(flagged)
    assert [(row.operation_id, row.hold_id) for row in found] == [(AFFECTED, HOLD)]
    assert (flagged.list_calls, flagged.event_calls) == (1, 1)

    broken = CountingPort(scenario="imported", fail_list=True).arrange(code=True, event=True)
    assert read_signed_twice(broken) == []
    assert (broken.list_calls, broken.event_calls) == (1, 0)


def test_clean_receipt_page_reads_no_events_for_the_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    stub = build_act1_stub_node()
    asked: list[str] = []
    real = type(stub).handle_httpx_request

    def record(self: Any, request: Any) -> Any:
        asked.append(request.url.path)
        return real(self, request)

    monkeypatch.setattr(type(stub), "handle_httpx_request", record)
    port = SdkNomadPort(node_url="http://sam-node:7100", app_token=stub.token, transport=stub.transport())
    client = TestClient(create_app(port))
    asked.clear()
    assert client.get("/stay/receipt").status_code == 200
    assert "/agent/v1/events" not in asked


def test_sdk_get_active_stay_ignores_affected_observe_for_checkout_status() -> None:
    stub = build_act1_stub_node()
    stub._operations["op-pay"] = stub._confirmed_record(
        op_id="op-pay",
        proposal_id="p-pay",
        action="PAY_HOLD",
        intent_digest="s512:" + "1" * 128,
        term_cid=act1.ACT1_TERM_CID,
    )
    stub._operations[AFFECTED] = {
        **stub._confirmed_record(
            op_id=AFFECTED,
            proposal_id="p-twice",
            action="OBSERVE",
            intent_digest="s512:" + "2" * 128,
            term_cid=act1.ACT1_TERM_CID,
        ),
        "stage": "SETTLED",
        "reason_codes": [CODE],
    }
    port = SdkNomadPort(node_url="http://sam-node:7100", app_token=stub.token, transport=stub.transport())
    stay = port.get_active_stay()
    assert stay is not None and stay.undisputed_settled is False

    stub._operations["op-standing"] = {
        **stub._confirmed_record(
            op_id="op-standing",
            proposal_id="p-stand",
            action="OBSERVE",
            intent_digest="s512:" + "3" * 128,
            term_cid=act1.ACT1_TERM_CID,
        ),
        "stage": "SETTLED",
    }
    stay_after = port.get_active_stay()
    assert stay_after is not None and stay_after.undisputed_settled is True


def test_trip_page_lists_at_most_50_operations_while_checking_all_200() -> None:
    stub = build_act1_stub_node()
    stub._operations[AFFECTED] = {
        **stub._confirmed_record(
            op_id=AFFECTED,
            proposal_id="p-affected",
            action="OBSERVE",
            intent_digest="s512:" + "1" * 128,
            term_cid=act1.ACT1_TERM_CID,
        ),
        "reason_codes": [CODE],
    }
    # The affected one is not among the newest 50 and still among the 200 that a node lists.
    for number in range(150):
        stub._operations[f"op-filler-{number}"] = stub._confirmed_record(
            op_id=f"op-filler-{number}",
            proposal_id=f"p-{number}",
            action="DISCOVER",
            intent_digest="s512:" + "1" * 128,
            term_cid=act1.ACT1_TERM_CID,
        )
    port = SdkNomadPort(node_url="http://sam-node:7100", app_token=stub.token, transport=stub.transport())
    page = _get(TestClient(create_app(port)), "/stay")
    cards = page.split('aria-label="Active operations"', 1)[1].count("nm-card nm-card-subtle")
    assert cards == 50
    assert page.count(TITLE) == 1
    assert f'operation <span class="nm-mono">{AFFECTED}</span>' in page


def test_the_sdk_port_reads_the_code_and_the_event_from_the_node() -> None:
    stub = build_act1_stub_node()
    term = "s512:" + "2" * 128
    record = stub._confirmed_record(
        op_id=AFFECTED,
        proposal_id="proposal-twice",
        action="OBSERVE",
        intent_digest="s512:" + "1" * 128,
        term_cid=term,
    )
    stub._operations[AFFECTED] = {**record, "reason_codes": [CODE]}
    stub.push_event(
        "operation.updated",
        operation_id=AFFECTED,
        term_cid=term,
        payload={"operation_id": AFFECTED, "reason": CODE, "hold_id": HOLD, "observation_slot": "checkout"},
    )
    port = SdkNomadPort(node_url="http://sam-node:7100", app_token=stub.token, transport=stub.transport())
    assert [row.reason_codes for row in port.list_operations() if row.operation_id == AFFECTED] == [[CODE]]
    announced = [row for row in port.get_events().events if row.reason == CODE]
    assert [(row.hold_id, row.term_cid) for row in announced] == [(HOLD, term)]
