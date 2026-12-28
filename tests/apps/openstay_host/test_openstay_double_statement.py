"""The host is warned when the node has signed two different statements about one observation."""

import re
from dataclasses import replace
from types import SimpleNamespace

import pytest
from conftest import ClientFactory
from openstay_host import FixtureState, InMemoryHostDataPort
from openstay_host.models import Decision, Event, Operation, OperationStage
from test_sdk_adapter import make_rig

from tests.stubnode import act1

CODE = "EQUIVOCATION_PROVEN"
TERM = "fixture:terms:act1:r1"
AFFECTED = "op-observation-1"
STANDING = "op-observation-standing"
HOLD = "hold-" + "9" * 128
TITLE = "Warning: two different statements signed"


class MarkedPort(InMemoryHostDataPort):
    """The fixture, with one operation that carries the reason code and the node's one event."""

    def __init__(
        self,
        state: FixtureState | str,
        *,
        stage: OperationStage = OperationStage.CONFIRMED,
        code: bool = True,
        listed: bool = True,
        event: bool = False,
        hold: str | None = HOLD,
    ) -> None:
        super().__init__(state)
        self.marked_stage, self.code, self.listed, self.event, self.hold = stage, code, listed, event, hold

    def get_operation(self, operation_id: str) -> Operation:
        operation = super().get_operation(operation_id)
        if operation_id != AFFECTED:
            return operation
        unknown = self.marked_stage is OperationStage.UNKNOWN
        return replace(
            operation,
            stage=self.marked_stage,
            reason_codes=(CODE,) if self.code else (),
            decision=Decision.INDETERMINATE if unknown else Decision.ALLOW,
        )

    def get_listing(self):
        listing = super().get_listing()
        if not (self.code and self.listed):
            return listing
        return replace(listing, double_signed=(self.get_operation(AFFECTED),))

    def get_events(self, cursor: str | None = None):
        feed = super().get_events(cursor)
        if not self.event:
            return feed
        announced = Event(
            seq=90,
            event_id="event-two-statements",
            kind="operation.updated",
            operation_id=AFFECTED,
            episode_id=None,
            verification="VERIFIED",
            app_schema_cid="fixture:app-schema",
            deadline=None,
            counterparty_authority_id=None,
            counterparty_text="Node event",
            verified=True,
            term_cid=TERM,
            payload={"operation_id": AFFECTED, "reason": CODE, "hold_id": self.hold, "observation_slot": "checkout"},
        )
        events = feed.events if cursor == announced.event_id else (*feed.events, announced)
        return replace(feed, events=events, next_cursor=announced.event_id)


class StandingObservationPort(MarkedPort):
    """One affected observation and a second standing observation that confirmed checkout."""

    def get_operation(self, operation_id: str) -> Operation:
        if operation_id == STANDING:
            return Operation(
                operation_id=STANDING,
                stage=OperationStage.CONFIRMED,
                decision=Decision.ALLOW,
                sub_state=None,
                reason_codes=(),
                original_operation_id=STANDING,
                action_intent_digest=None,
                term_cid=TERM,
                exposure=None,
                receipts=(),
                next_poll_ms=2000,
            )
        return super().get_operation(operation_id)

    def get_events(self, cursor: str | None = None):
        feed = super().get_events(cursor)
        if cursor is not None:
            return feed
        extra = (
            Event(
                seq=80,
                event_id="event-observe-affected",
                kind="operation.updated",
                operation_id=AFFECTED,
                episode_id="episode-observe-1",
                verification="VERIFIED",
                app_schema_cid="fixture:app-schema",
                deadline=None,
                counterparty_authority_id="fixture:authority:sam",
                counterparty_text="Checkout co-signed",
                sender_authority_id=None,
                verified=True,
                term_cid=TERM,
                payload={"action_kind": "OBSERVE", "stage": "CONFIRMED", "decision": "ALLOW"},
            ),
            Event(
                seq=81,
                event_id="event-observe-standing",
                kind="operation.updated",
                operation_id=STANDING,
                episode_id="episode-observe-2",
                verification="VERIFIED",
                app_schema_cid="fixture:app-schema",
                deadline=None,
                counterparty_authority_id="fixture:authority:sam",
                counterparty_text="Checkout co-signed",
                sender_authority_id=None,
                verified=True,
                term_cid=TERM,
                payload={"action_kind": "OBSERVE", "stage": "CONFIRMED", "decision": "ALLOW"},
            ),
        )
        return replace(feed, events=(*feed.events, *extra))


def _page(client_factory: ClientFactory, path: str, **port) -> str:
    state = port.pop("state", FixtureState.OBSERVED)
    response = client_factory(state, MarkedPort(state, **port)).get(path)
    assert response.status_code == 200
    return response.text


def test_confirmed_operation_with_the_code_warns_and_is_not_a_checkout_step(client_factory: ClientFactory) -> None:
    assert "Checkout co-signed" in _page(client_factory, "/stays", code=False)
    for path in ("/listings", "/stays", "/stays/feed"):
        page = _page(client_factory, path)
        assert page.count(TITLE) == 1
        assert "Your node signed two different statements about the same observation." in page
        assert f"operation <code>{AFFECTED}</code>" in page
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
        assert "Checkout co-signed" not in page and 'data-step="checkout"' not in page


def test_warning_sits_on_the_card_of_its_booking(client_factory: ClientFactory) -> None:
    page = _page(client_factory, "/stays")
    assert page.index('class="card stay-card"') < page.index(TITLE)


def test_unknown_operation_with_the_code_keeps_reconcile_and_warns(client_factory: ClientFactory) -> None:
    page = _page(client_factory, "/stays", stage=OperationStage.UNKNOWN)
    assert page.count(TITLE) == 1
    assert "Reconcile original operation" in page
    assert "Checkout co-signed" not in page


def test_the_event_alone_warns_and_names_the_hold(client_factory: ClientFactory) -> None:
    for path in ("/listings", "/stays"):
        page = _page(client_factory, path, code=False, event=True)
        assert page.count(TITLE) == 1
        assert f"hold <code>{HOLD}</code>" in page


def test_event_and_operation_give_one_warning_and_no_step(client_factory: ClientFactory) -> None:
    for path in ("/listings", "/stays"):
        page = _page(client_factory, path, event=True)
        assert page.count(TITLE) == 1
        assert f"hold <code>{HOLD}</code>" in page
        assert "Checkout co-signed" not in page
        assert "The node supplied no operation status" not in page


def test_event_without_a_hold_names_the_operation(client_factory: ClientFactory) -> None:
    page = _page(client_factory, "/stays", event=True, hold=None)
    assert f"operation <code>{AFFECTED}</code>" in page


def test_ids_are_escaped(client_factory: ClientFactory) -> None:
    page = _page(client_factory, "/stays", event=True, hold="<script>x</script>")
    assert "<script>x" not in page and "&lt;script&gt;x" in page


def test_co_sign_form_stays_and_post_is_accepted(client_factory: ClientFactory) -> None:
    port = MarkedPort(FixtureState.ACCESS_SENT, code=True)
    client = client_factory(FixtureState.ACCESS_SENT, port)
    page = client.get("/stays").text
    assert page.count(TITLE) == 1
    assert "Draft observation co-signature" in page
    match = re.search(r'action="(/stays/[^"]+/observation)".*?</form>', page, flags=re.S)
    assert match is not None
    fields = dict(re.findall(r'name="([^"]+)" value="([^"]*)"', match.group(0)))
    answer = client.post(
        match.group(1),
        data={**fields, "observation_summary": "Stay ended"},
        headers={"Origin": "http://testserver"},
    )
    assert answer.status_code == 200
    sent = [draft for draft, _key in port.draft_requests if draft.action_kind == "OBSERVE"]
    assert len(sent) == 1
    assert "Do not confirm this observation again" not in answer.text
    assert answer.text.count(TITLE) == 1


def test_another_confirmed_observation_still_marks_checkout_done_beside_warning(
    client_factory: ClientFactory,
) -> None:
    port = StandingObservationPort(FixtureState.ACCESS_SENT, code=True, event=True)
    page = client_factory(FixtureState.ACCESS_SENT, port).get("/stays").text
    assert page.count(TITLE) == 1
    assert f"hold <code>{HOLD}</code>" in page
    assert "Checkout co-signed" in page and 'data-step="checkout"' in page
    assert "Draft observation co-signature" not in page


def test_polled_stay_feed_brings_warning_once_and_then_204(client_factory: ClientFactory) -> None:
    port = MarkedPort(FixtureState.ACCESS_SENT, code=False, event=False)
    client = client_factory(FixtureState.ACCESS_SENT, port)
    before = client.get("/stays").text
    assert TITLE not in before
    match = re.search(r'hx-get="/stays/feed\?cursor=([^"]+)"', before)
    assert match is not None
    port.code = True
    port.event = True
    poll = client.get(f"/stays/feed?cursor={match.group(1)}")
    assert poll.status_code == 200
    assert poll.text.count(TITLE) == 1
    assert f"hold <code>{HOLD}</code>" in poll.text
    next_match = re.search(r'hx-get="/stays/feed\?cursor=([^"]+)"', poll.text)
    assert next_match is not None
    assert client.get(f"/stays/feed?cursor={next_match.group(1)}").status_code == 204


def test_ordinary_operation_gives_no_warning(client_factory: ClientFactory) -> None:
    for path in ("/listings", "/stays"):
        assert TITLE not in _page(client_factory, path, code=False)


def test_the_node_adapter_takes_the_code_from_the_operation_list(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    record = rig.stub._confirmed_record(
        op_id="op-signed-twice",
        proposal_id="proposal-signed-twice",
        action="OBSERVE",
        intent_digest="s512:" + "1" * 128,
        term_cid=act1.ACT1_TERM_CID,
    )
    rig.stub._operations["op-signed-twice"] = {**record, "reason_codes": [CODE]}
    listed = SimpleNamespace(before=len(rig.transport.requests))
    page = rig.client.get("/listings").text
    assert page.count(TITLE) == 1 and "operation <code>op-signed-twice</code>" in page
    reads = [item for item in rig.transport.requests[listed.before:] if item["path"] == "/agent/v1/operations"]
    assert len(reads) == 1


def test_pages_make_no_extra_node_requests_for_the_warning(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    counts_clean: dict[str, int] = {}
    for path in ("/listings", "/stays"):
        start = len(rig.transport.requests)
        assert rig.client.get(path).status_code == 200
        counts_clean[path] = len(
            [item for item in rig.transport.requests[start:] if item["path"] != "/agent/v1/events"]
        )
    record = rig.stub._confirmed_record(
        op_id=AFFECTED,
        proposal_id="proposal-signed-twice",
        action="OBSERVE",
        intent_digest="s512:" + "1" * 128,
        term_cid=act1.ACT1_TERM_CID,
    )
    rig.stub._operations[AFFECTED] = {**record, "reason_codes": [CODE]}
    for path in ("/listings", "/stays"):
        start = len(rig.transport.requests)
        assert rig.client.get(path).status_code == 200
        made = [item for item in rig.transport.requests[start:] if item["path"] != "/agent/v1/events"]
        assert len(made) == counts_clean[path]


@pytest.mark.parametrize("path", ["/listings", "/stays"])
def test_the_warning_shows_when_the_operation_is_not_in_the_list(
    client_factory: ClientFactory, path: str
) -> None:
    """The node lists the newest 200 only. The event names the older one."""
    rig = make_rig(client_factory)
    for number in range(210):
        rig.stub._operations[f"op-filler-{number}"] = rig.stub._confirmed_record(
            op_id=f"op-filler-{number}",
            proposal_id=f"p-{number}",
            action="DISCOVER",
            intent_digest="s512:" + "1" * 128,
            term_cid=None,
        )
    record = rig.stub._confirmed_record(
        op_id=AFFECTED,
        proposal_id="proposal-signed-twice",
        action="OBSERVE",
        intent_digest="s512:" + "1" * 128,
        term_cid=act1.ACT1_TERM_CID,
    )
    rig.stub._operations[AFFECTED] = {**record, "reason_codes": [CODE]}
    rig.stub.push_event(
        "operation.updated",
        operation_id=AFFECTED,
        term_cid=act1.ACT1_TERM_CID,
        payload={"operation_id": AFFECTED, "reason": CODE, "hold_id": None, "observation_slot": "checkout"},
    )
    rig.port._refresh_events()
    page = rig.client.get(path).text
    assert page.count(TITLE) == 1
