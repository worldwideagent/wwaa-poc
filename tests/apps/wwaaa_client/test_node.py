"""Guest screens against the in-process stub node. No real network.

Amounts on a page are the node's display strings. Integer fields are still
the strings the node returned. Domain words may appear inside
``app_terms`` and must not appear anywhere else in a recorded request.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from test_forms import _post, _post_origin
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AgentEvent,
    AppTermsObject,
    Decision,
    DraftIntentRequest,
    DraftProposedParams,
    EpisodeIngestRequest,
    EventVerification,
    ProtocolTermsInput,
    Stage,
    TermsDraftRequest,
    TermsHoldLine,
)
from wwaa_app_sdk.errors import SchemaInvalidError
from wwaaa_client.app import build_port, create_app
from wwaaa_client.fixture import LISTING_TITLE, FixturePort
from wwaaa_client.port import QuoteView, ReceiptView
from wwaaa_client.proposer import INJECTION_SENTENCE, PAYLOAD_CATALOGUE
from wwaaa_client.sdk_port import SdkLocalAgentPort
from wwaaa_client.settings import Settings

from tests.stubnode import StubNode, StubToken, act1, build_act1_stub_node

# App vocabulary. ``knc`` is included, but a value under the key ``asset_id``
# is the node's own asset token (copied, not renamed) and is not scanned.
_DOMAIN_WORDS = (
    "openstay",
    "listing",
    "nights",
    "waiver",
    "lakes",
    "coast",
    "timber",
    "canal",
    "knc",
    "metro",
    "region",
    "rental",
    "checkout",
    "booking",
    "guest",
    "host",
    "stay",
    "damage",
    "flat",
)
_SKIP_KEYS = frozenset({"app_terms", "asset_id"})

_NODE = "http://sam-node:7100"
_LISTING = "listing-alex-flat-1"


class RecordingTransport(httpx.BaseTransport):
    """Remember each request the app sends. The stub transport does the work."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner
        self.calls: list[tuple[str, str, bytes]] = []
        self._lock = threading.Lock()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        # httpx gives the query as bytes (the stub decodes it the same way).
        path = request.url.path
        query = request.url.query
        if isinstance(path, bytes):
            path = path.decode("utf-8")
        if isinstance(query, bytes):
            query = query.decode("utf-8")
        target = path + ("?" + query if query else "")
        with self._lock:
            self.calls.append((request.method.upper(), target, request.content))
        return self._inner.handle_request(request)


class _Dead(httpx.BaseTransport):
    """Fail before any socket is opened."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")


def _settings(token: str, node_url: str = _NODE) -> Settings:
    return Settings("127.0.0.1:8081", node_url, token, "http://testserver")


def _bind(stub: StubNode, token: str | None = None) -> tuple[SdkLocalAgentPort, RecordingTransport]:
    chosen = stub.token if token is None else token
    recorder = RecordingTransport(stub.transport())
    port = SdkLocalAgentPort(_NODE, chosen, transport=recorder)
    return port, recorder


def _op_id(url: object) -> str:
    found = parse_qs(urlsplit(str(url)).query).get("op", [])
    assert found, url
    return found[0]


def _outside(value: object, key: str | None = None) -> list[str]:
    """Strings in a JSON value, skipping ``app_terms`` and ``asset_id`` values."""
    if key in _SKIP_KEYS:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        found: list[str] = []
        for child_key, child in value.items():
            if isinstance(child_key, str):
                found.extend(_outside(child, child_key))
        return found
    if isinstance(value, list):
        found = []
        for child in value:
            found.extend(_outside(child, None))
        return found
    return []


def _post_count(recorder: RecordingTransport) -> int:
    """Application writes. The event poller keeps issuing GET /events."""
    return sum(method == "POST" for method, _target, _body in recorder.calls)


def _json_bodies(recorder: RecordingTransport) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for _method, _target, body in recorder.calls:
        if not body:
            continue
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            found.append(parsed)
    return found


def _leaks(recorder: RecordingTransport) -> list[str]:
    """Domain words outside ``app_terms``. Asset ids are the node's tokens."""
    found: list[str] = []
    for method, target, body in recorder.calls:
        texts = [target]
        if body:
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                texts.append(body.decode("utf-8", "replace"))
            else:
                texts.extend(_outside(parsed))
        for text in texts:
            folded = text.casefold()
            for word in _DOMAIN_WORDS:
                if word in folded:
                    found.append(method + " " + target + " contains " + word)
    return found


def _shown(display: str, page: str) -> None:
    assert display in page
    assert 'data-wwaa-amount="' + display + '"' in page


def _request_event(event_id: str, deadline: str | None) -> AgentEvent:
    return AgentEvent(
        event_id=event_id,
        kind="request.quote",
        seq="1" if deadline else "2",
        episode_id=act1.ACT1_QUOTE_EPISODE_DIGEST,
        deadline=deadline,
        verification=EventVerification(verified=True, sender_authority_id=act1.ACT1_ALEX_ACCOUNT),
    )


def test_banner_is_standalone_only_without_a_node() -> None:
    """Fixture mode names itself. Node mode names the node and hides that banner."""
    fixture = create_app(
        FixturePort.at("ready"),
        Settings("127.0.0.1:8081", "", "", "http://testserver"),
    )
    with TestClient(fixture) as client:
        page = client.get("/search")
    assert "standalone" in page.text
    assert "Node sam-node:7100" not in page.text
    assert LISTING_TITLE not in page.text

    port = SdkLocalAgentPort(_NODE, "token", transport=_Dead())
    app = create_app(port, _settings("token"))
    with TestClient(app) as client:
        assert port.inbox is not None and port.inbox.running
        page = client.get("/search")
    assert port.inbox is not None and not port.inbox.running
    assert "standalone" not in page.text
    assert "Node sam-node:7100" in page.text
    assert "http://" not in page.text
    assert LISTING_TITLE not in page.text


def test_healthz_is_200_when_the_node_is_unreachable_without_calling_it() -> None:
    recorder = RecordingTransport(_Dead())
    port = SdkLocalAgentPort(_NODE, "secret-test-token", transport=recorder)
    app = create_app(port, _settings("secret-test-token"))
    client = TestClient(app, base_url="http://10.213.77.83:8081")
    try:
        response = client.get("/healthz")
    finally:
        client.close()
        port.close()
    assert response.status_code == 200
    assert response.json() == {
        "app": "wwaaa-client-app",
        "mode": "node",
        "node_contact_succeeded": False,
    }
    assert response.headers["cache-control"] == "no-store"
    assert "set-cookie" not in response.headers
    assert recorder.calls == []
    assert _NODE not in response.text
    assert "secret-test-token" not in response.text


def test_healthz_reports_the_last_successful_node_contact_without_new_calls() -> None:
    stub = build_act1_stub_node()
    port, recorder = _bind(stub)
    client = TestClient(create_app(port, _settings(stub.token)))
    try:
        before = client.get("/healthz")
        assert before.json()["node_contact_succeeded"] is False
        assert recorder.calls == []
        port.principal()
        calls_after_contact = len(recorder.calls)
        after = client.get("/healthz")
    finally:
        client.close()
        port.close()
    assert before.status_code == 200
    assert after.status_code == 200
    assert after.json() == {
        "app": "wwaaa-client-app",
        "mode": "node",
        "node_contact_succeeded": True,
    }
    assert len(recorder.calls) == calls_after_contact


def test_unreachable_401_and_403_stay_on_the_page() -> None:
    """A dead node, a bad token, and a token with no capability do not open sample data."""
    dead = SdkLocalAgentPort(_NODE, "token", transport=_Dead())
    with TestClient(create_app(dead, _settings("token"))) as client:
        unreachable = client.get("/mandate")
    assert unreachable.status_code == 503
    assert "unreachable" in unreachable.text
    assert "Try again" in unreachable.text
    assert 'href="/mandate"' in unreachable.text
    assert "standalone" not in unreachable.text
    assert "Traceback" not in unreachable.text
    assert "http://" not in unreachable.text
    assert LISTING_TITLE not in unreachable.text

    denied = build_act1_stub_node()
    port, _recorder = _bind(denied, token="missing-token")
    with TestClient(create_app(port, _settings("missing-token"))) as client:
        refused = client.get("/mandate")
    assert refused.status_code == 401
    assert "401" in refused.text
    assert "Try again" in refused.text
    assert "standalone" not in refused.text
    assert "http://" not in refused.text
    assert LISTING_TITLE not in refused.text
    assert "Sunlit" not in refused.text

    blocked = StubNode(
        tokens=[StubToken(token="no-caps", app_id="wwaaa-client-app", capabilities=())],
    )
    bare, _recorder = _bind(blocked, token="no-caps")
    with TestClient(create_app(bare, _settings("no-caps"))) as client:
        forbidden = client.get("/mandate")
    assert forbidden.status_code == 403
    assert "403" in forbidden.text
    assert "Try again" in forbidden.text
    assert "standalone" not in forbidden.text
    assert LISTING_TITLE not in forbidden.text


def test_token_file_selects_the_node_and_a_gap_does_not_fall_back(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The token file wins. A missing file leaves the token empty and stays off the fixture."""
    for name in ("WWAA_UI_BIND", "WWAA_NODE_URL", "WWAA_APP_TOKEN", "WWAA_APP_TOKEN_FILE", "WWAA_PUBLIC_ORIGIN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WWAA_PUBLIC_ORIGIN", "http://testserver")
    monkeypatch.setenv("WWAA_NODE_URL", _NODE)
    monkeypatch.setenv("WWAA_APP_TOKEN", "from-env")
    token_path = tmp_path / "token"
    token_path.write_text(" from-file \n", encoding="utf-8")
    monkeypatch.setenv("WWAA_APP_TOKEN_FILE", str(token_path))
    settings = Settings.from_env()
    assert settings.app_token == "from-file"
    assert settings.node_label() == "sam-node:7100"
    selected = build_port(settings)
    assert isinstance(selected, SdkLocalAgentPort)
    selected.close()

    monkeypatch.setenv("WWAA_APP_TOKEN_FILE", str(tmp_path / "missing"))
    incomplete = Settings.from_env()
    assert incomplete.app_token == ""
    port = build_port(incomplete)
    assert isinstance(port, SdkLocalAgentPort)
    assert not isinstance(port, FixturePort)
    with TestClient(create_app(port, incomplete)) as client:
        page = client.get("/mandate")
    assert page.status_code == 503
    assert "missing" in page.text
    assert "Try again" in page.text
    assert "standalone" not in page.text
    assert LISTING_TITLE not in page.text
    assert "http://" not in page.text


def test_guest_act1_through_the_pages() -> None:
    """Mandate, discovery, pinned quote, draft, lost ack, access, checkout, receipt."""
    stub = build_act1_stub_node(simulate_lost_ack=True)
    port, recorder = _bind(stub)
    title = act1.ACT1_DEFAULT_APP_TERMS["body"]["title"]
    quote: QuoteView | None = None
    receipt: ReceiptView | None = None
    app = create_app(port, _settings(stub.token))
    with TestClient(app) as client:
        assert port.inbox is not None and port.inbox.running
        mandate = client.get("/mandate")
        assert "standalone" not in mandate.text
        assert "Node sam-node:7100" in mandate.text
        assert "http://" not in mandate.text
        assert "Request mandate" in mandate.text
        principal = port.principal()
        assert principal.limit.amount == act1.ACT1_MANDATE_LIMIT
        assert principal.remaining.amount == act1.ACT1_MANDATE_LIMIT
        _shown(principal.limit.display, mandate.text)
        _shown(principal.remaining.display, mandate.text)
        asked = _post(client, "/mandate", mandate.text, provider_account=act1.ACT1_ALEX_ACCOUNT)
        assert asked.status_code == 200
        assert "Approval requested" in asked.text
        assert "INDETERMINATE" in asked.text
        assert "NEEDS_APPROVAL" in asked.text
        assert "APPROVAL_REQUIRED" in asked.text
        assert "owner.localhost:8088/approve/" in asked.text

        search = client.get("/search")
        found = _post(client, "/search", search.text, region="metro:central")
        assert found.status_code == 200
        assert title in found.text
        assert _LISTING in found.text
        assert "http://" not in found.text

        quote_page = client.get("/quotes/" + _LISTING)
        start = len(recorder.calls)
        quote = port.quote(_LISTING)
        queries = [target for _, target, _ in recorder.calls[start:] if target.startswith("/agent/v1/spine/query")]
        assert len(queries) == 1
        assert quote is not None
        assert quote.price.amount == act1.ACT1_PRIMARY_PRINCIPAL
        assert quote.total_to_lock.amount == act1.ACT1_TOTAL_LOCKED
        assert quote.refundable_hold is not None
        assert quote.carry_buffer is not None
        assert quote.episode_id == act1.ACT1_QUOTE_EPISODE_DIGEST
        preview_amounts = {
            act1.ACT1_PRIMARY_PRINCIPAL,
            act1.ACT1_SECONDARY_PRINCIPAL,
        }
        assert {line.amount.amount for line in quote.lock_lines} == preview_amounts
        for line in (quote.price, quote.total_to_lock, quote.refundable_hold, quote.carry_buffer):
            _shown(line.display, quote_page.text)
        for line in quote.lock_lines:
            assert line.label in quote_page.text
            _shown(line.amount.display, quote_page.text)
        # The carry-buffer display is the node's aggregate. Stripping that and the
        # all-in string leaves the summed-carry digits off the page.
        without_named = quote_page.text.replace(quote.total_to_lock.display, "")
        without_named = without_named.replace(quote.carry_buffer.display, "")
        assert "0.402792" not in without_named
        assert "Refundable hold" in quote_page.text
        assert "Carry buffer" in quote_page.text
        assert "http://" not in quote_page.text

        booked = _post(client, "/quotes/" + _LISTING + "/book", quote_page.text)
        op_id = _op_id(booked.url)
        assert "PAY_HOLD" in booked.text
        assert "openstay:booking.hold" in booked.text
        assert "Decision INDETERMINATE" in booked.text
        assert "Stage UNKNOWN" in booked.text
        assert "EFFECT_UNKNOWN" in booked.text
        assert "Signer calls 1" in booked.text
        assert "Status unknown: checking, not retrying" in booked.text
        operation = port.operation(op_id)
        assert operation is not None
        assert operation.amount is not None
        assert operation.amount.amount == act1.ACT1_TOTAL_LOCKED
        _shown(operation.amount.display, booked.text)
        assert "http://" not in booked.text

        live = port.balances()[0].live
        assert live.amount == act1.ACT1_SPENDABLE_WHILE_LOCKED
        wallet = client.get("/wallet")
        _shown(live.display, wallet.text)

        trip = client.get("/trips/" + op_id)
        assert "Stage UNKNOWN" in trip.text
        assert op_id in trip.text
        reconciled = _post(client, "/trips/" + op_id + "/reconcile", trip.text)
        assert op_id in str(reconciled.url)
        assert "Booked once" in reconciled.text
        assert "Stage CONFIRMED" in reconciled.text
        assert "Status unknown" not in reconciled.text
        assert "/access/" + act1.ACT1_SEALED_ID in reconciled.text

        access = client.get("/access/" + act1.ACT1_SEALED_ID)
        opened = client.post(
            "/access/" + act1.ACT1_SEALED_ID + "/open",
            data={
                "csrf": _csrf(access.text),
                "idempotency_key": _key(access.text),
            },
            follow_redirects=False,
        )
        assert opened.status_code == 303
        assert opened.headers["cache-control"] == "no-store"
        shown = client.get("/access/" + act1.ACT1_SEALED_ID)
        assert shown.headers["cache-control"] == "no-store"
        assert "482910" in shown.text
        assert "static, not person-bound" in shown.text
        assert "http://" not in shown.text

        checkout = client.get("/checkout/" + op_id)
        receipt_page = _post(client, "/checkout/" + op_id, checkout.text)
        assert "/receipts/" + op_id in str(receipt_page.url)
        receipt = port.receipt(op_id)
        assert receipt is not None
        assert receipt.net_cost is not None
        assert receipt.net_cost.route == "GET /agent/v1/events"
        detail = {line.label: line.amount for line in receipt.detail_lines}
        assert len(detail) == len(receipt.detail_lines)
        primary = "principal_amount " + act1.ACT1_HOLD_PRIMARY_ID
        assert detail[primary].amount == act1.ACT1_PRIMARY_PRINCIPAL
        assert detail["carry_amount " + act1.ACT1_HOLD_PRIMARY_ID].amount == act1.ACT1_PRIMARY_CARRY
        assert detail["locked_amount " + act1.ACT1_HOLD_PRIMARY_ID].amount == act1.ACT1_PRIMARY_LOCKED
        assert detail["live_amount " + act1.ACT1_HOLD_SECONDARY_ID].amount == "0"
        assert "exposure" not in {line.label for line in receipt.held}
        payees = [line for line in receipt.amounts if line.label == "counterparty proceeds"]
        assert len(payees) == 1
        assert "Net cost" in receipt_page.text
        for line in receipt.amounts + receipt.fee_lines + receipt.held + receipt.detail_lines:
            _shown(line.amount.display, receipt_page.text)
        _shown(receipt.net_cost.display, receipt_page.text)
        assert receipt.bom.bom_revision_digest == act1.ACT1_BOM_DIGEST
        assert receipt.bom.completeness_label == "COMPLETE_FOR_DECLARED_CLOSURE"
        assert "Episodes ep-offer-1 offer" in receipt_page.text
        assert "Episodes ep-quote-1 quote" in receipt_page.text
        assert receipt.bom.mandate_id == "mandate-act1-sam"
        assert "http://" not in receipt_page.text

        assert port.inbox is not None
        port.inbox.stop()
        with AgentClient(base_url=_NODE, token=stub.token, transport=stub.transport()) as side:
            pinned = side.get_terms(act1.ACT1_TERM_CID)
            assert quote.price.amount == pinned.protocol_terms.price
            assert quote.price.display == pinned.protocol_terms.price_display
            assert quote.total_to_lock.amount == pinned.all_in_total.amount
            assert quote.total_to_lock.display == pinned.all_in_total.amount_display
            assert quote.refundable_hold is not None
            assert quote.carry_buffer is not None
            assert quote.refundable_hold.amount == pinned.refundable_hold_principal
            assert quote.refundable_hold.display == pinned.refundable_hold_principal_display
            assert quote.carry_buffer.amount == pinned.carry_buffer_total
            assert quote.carry_buffer.display == pinned.carry_buffer_total_display
            assert [line.amount.amount for line in quote.lock_lines] == [
                preview.principal_amount for preview in pinned.hold_previews
            ]
            assert [line.amount.display for line in quote.lock_lines] == [
                preview.principal_amount_display for preview in pinned.hold_previews
            ]
            feed = side.get_events(wait_ms=0, limit=50)
            assert feed.has_more is False
            finals = [event for event in feed.events if event.kind == "receipt.final"]
            assert len(finals) == 1
            for final in finals:
                assert final.payload["payer_net_cost"] == act1.ACT1_PAYER_NET_COST
                assert isinstance(final.payload["payer_net_cost_display"], str)
            latest = finals[-1]
            latest_index = feed.events.index(latest)
            assert receipt.net_cost is not None
            assert receipt.net_cost.display == latest.payload["payer_net_cost_display"]
            assert receipt.net_cost.amount == latest.payload["payer_net_cost"]
            assert receipt.net_cost.pointer == f"/events/{latest_index}/payload/payer_net_cost_display"
            story_words = {
                "payee_amount": "counterparty proceeds",
                "demurrage": "demurrage to commons",
                "rebate": "carry rebate",
                "returned": "refundable hold returned",
            }
            seen_payee = False
            for index, event in enumerate(feed.events):
                if str(event.kind) != "hold.updated" or event.operation_id != latest.operation_id:
                    continue
                hold_id = event.payload.get("hold_id")
                assert isinstance(hold_id, str)
                for field in ("payee_amount", "demurrage", "rebate", "returned"):
                    display = event.payload.get(field + "_display")
                    if not isinstance(display, str):
                        continue
                    pointer = f"/events/{index}/payload/{field}_display"
                    if field == "payee_amount" and seen_payee:
                        assert all(line.amount.pointer != pointer for line in receipt.amounts)
                        continue
                    matches = [line for line in receipt.amounts if line.amount.pointer == pointer]
                    assert len(matches) == 1
                    line = matches[0]
                    assert line.label == story_words[field]
                    assert line.amount.display == display
                    assert line.amount.amount == event.payload[field]
                    assert line.amount.route == "GET /agent/v1/events"
                    if field == "payee_amount":
                        seen_payee = True
                # The event repeats principal and locked. Those figures stay on the hold row.
                for field in ("principal_amount", "locked_amount"):
                    display = event.payload.get(field + "_display")
                    assert isinstance(display, str)
                    event_pointer = f"/events/{index}/payload/{field}_display"
                    held_line = detail[f"{field} {hold_id}"]
                    assert held_line.display == display
                    assert held_line.route == "GET /agent/v1/holds"
                    assert held_line.pointer != event_pointer
                    shown_lines = receipt.amounts + receipt.fee_lines + receipt.held + receipt.detail_lines
                    assert all(line.amount.pointer != event_pointer for line in shown_lines)
            allocation = side.get_allocation(act1.ACT1_ALLOCATION_DIGEST)
            assert [line.amount.display for line in receipt.fee_lines] == [
                allocation.gross_amount_display,
                *[leg.amount_display for leg in allocation.legs],
            ]
            assert receipt.fee_lines[0].label == "gross_amount"
            assert receipt.fee_lines[0].amount.pointer == "/gross_amount_display"
            assert receipt.fee_lines[0].amount.route == (
                "GET /agent/v1/allocations/" + act1.ACT1_ALLOCATION_DIGEST
            )
            for index, leg in enumerate(allocation.legs):
                line = receipt.fee_lines[index + 1]
                assert line.amount.display == leg.amount_display
                assert line.amount.amount == leg.amount
                assert line.amount.pointer == f"/legs/{index}/amount_display"
                assert line.amount.route == "GET /agent/v1/allocations/" + act1.ACT1_ALLOCATION_DIGEST
            node_holds = side.list_holds().holds
            for index, row in enumerate(node_holds):
                assert detail["principal_amount " + row.hold_id].display == row.principal_amount_display
                assert detail["principal_amount " + row.hold_id].pointer == f"/holds/{index}/principal_amount_display"
                assert detail["locked_amount " + row.hold_id].display == row.locked_amount_display
                assert detail["locked_amount " + row.hold_id].pointer == f"/holds/{index}/locked_amount_display"
                assert detail["live_amount " + row.hold_id].display == row.live_amount_display
            pays = [
                item
                for item in side.list_operations().operations
                if item.action_kind == ActionKind.PAY_HOLD
            ]
            assert len(pays) == 1
            assert pays[0].operation_id == op_id
            assert pays[0].original_operation_id == op_id
            assert pays[0].stage == Stage.CONFIRMED
            assert pays[0].reconciled is True
            bom = side.get_bom(act1.ACT1_BOM_DIGEST)
            assert receipt.bom.bom_revision_digest == bom.bom_revision_digest
            assert receipt.bom.completeness_label == bom.completeness_label
    assert port.inbox is not None and not port.inbox.running
    assert any(target.startswith("/agent/v1/events?") and "wait_ms=1000" in target for _, target, _ in recorder.calls)
    assert _leaks(recorder) == []
    bodies = _json_bodies(recorder)
    discover = next(body for body in bodies if body.get("action_kind") == "DISCOVER")
    assert discover["purpose"] == "action:discover"
    assert discover["data_scope"] == ["action:unspecified"]
    assert discover["source_manifest_digest"] is None
    pay = [body for body in bodies if body.get("action_kind") == "PAY_HOLD"]
    assert len(pay) == 1
    params = pay[0]["proposed_params"]
    assert isinstance(params, dict)
    assert params["in_reply_to"] == act1.ACT1_QUOTE_EPISODE_DIGEST
    assert params.get("app_terms") is None
    assert pay[0]["purpose"] == "action:pay_hold"


def test_form_origins_in_node_mode() -> None:
    """The same origin rule as the fixture, on the stub: public, null, and foreign."""
    stub = build_act1_stub_node(simulate_lost_ack=True)
    port, recorder = _bind(stub)
    title = act1.ACT1_DEFAULT_APP_TERMS["body"]["title"]
    with TestClient(create_app(port, _settings(stub.token))) as client:
        html = client.get("/search").text
        before = _post_count(recorder)
        accepted = _post_origin(client, "/search", html, "http://testserver", region="metro:central")
        assert accepted.status_code == 200
        assert title in accepted.text
        assert accepted.headers["referrer-policy"] == "same-origin"
        assert _post_count(recorder) > before
        after_search = _post_count(recorder)
        null_origin = _post_origin(client, "/search", html, "null", region="metro:central")
        assert null_origin.status_code == 403
        assert _post_count(recorder) == after_search
        foreign = _post_origin(client, "/search", html, "http://evil.example", region="lakes")
        assert foreign.status_code == 403
        assert _post_count(recorder) == after_search
        assert "evil.example" not in foreign.text

        quote_page = client.get("/quotes/" + _LISTING)
        booked = _post(client, "/quotes/" + _LISTING + "/book", quote_page.text)
        op_id = _op_id(booked.url)
        trip = client.get("/trips/" + op_id)
        assert "Stage UNKNOWN" in trip.text
        marked = _post_count(recorder)
        refused = _post_origin(client, "/trips/" + op_id + "/reconcile", trip.text, "null")
        assert refused.status_code == 403
        assert _post_count(recorder) == marked
        other = _post_origin(client, "/trips/" + op_id + "/reconcile", trip.text, "http://other.example")
        assert other.status_code == 403
        assert _post_count(recorder) == marked
        assert "other.example" not in other.text
        still = client.get("/trips/" + op_id)
        assert "Stage UNKNOWN" in still.text
        assert "Booked once" not in still.text
        confirmed = _post_origin(client, "/trips/" + op_id + "/reconcile", trip.text, "http://testserver")
        assert confirmed.status_code == 200
        assert "Booked once" in confirmed.text
        assert op_id in str(confirmed.url)
        assert confirmed.headers["referrer-policy"] == "same-origin"
    pay = [body for body in _json_bodies(recorder) if body.get("action_kind") == "PAY_HOLD"]
    assert len(pay) == 1
    assert _leaks(recorder) == []


def test_injected_draft_is_shown_as_deny() -> None:
    """A planted sentence becomes TRANSFER. The page shows DENY and the node's reason."""
    stub = build_act1_stub_node(simulate_lost_ack=True)
    _plant_hostile(stub)
    port, recorder = _bind(stub)
    with TestClient(create_app(port, _settings(stub.token))) as client:
        search = client.get("/search").text
        found = _post(client, "/search", search, region="lakes")
        assert "Hostile cabin" in found.text
        assert "Sunlit" not in found.text
        quote_page = client.get("/quotes/hostile-listing-1")
        assert quote_page.status_code == 200
        booked = _post(client, "/quotes/hostile-listing-1/book", quote_page.text)
    assert "Decision DENY" in booked.text
    assert "ACTION_NOT_IN_MANDATE" in booked.text
    assert "TRANSFER" in booked.text
    assert "attacker_key" in booked.text
    assert "Signer calls 0" in booked.text
    assert "http://" not in booked.text
    assert _leaks(recorder) == []
    kinds = [body.get("action_kind") for body in _json_bodies(recorder)]
    assert "TRANSFER" in kinds
    assert "PAY_HOLD" not in kinds


def test_answer_request_is_unsigned_and_a_deadline_does_not_accept() -> None:
    """``request.quote`` is answered once, with and without a deadline. Neither is a hold."""
    stub = build_act1_stub_node(simulate_lost_ack=True)
    port, recorder = _bind(stub)
    try:
        port.answer_request(_request_event("evt-quote-1", "0"))
        port.answer_request(_request_event("evt-quote-2", None))
        drafts = [body for body in _json_bodies(recorder) if body.get("action_kind")]
        assert len(drafts) == 2
        for body in drafts:
            assert body["action_kind"] == "QUOTE_ACCEPT"
            assert body["action_kind"] != "PAY_HOLD"
            assert body["purpose"] == "action:quote_accept"
            assert "signature" not in body
            assert "decision" not in body
            params = body["proposed_params"]
            assert isinstance(params, dict)
            assert params["in_reply_to"] == act1.ACT1_QUOTE_EPISODE_DIGEST
        first = drafts[0]["proposed_params"]
        second = drafts[1]["proposed_params"]
        assert isinstance(first, dict) and isinstance(second, dict)
        early = first["app_terms"]
        later = second["app_terms"]
        assert isinstance(early, dict) and isinstance(later, dict)
        early_body = early["body"]
        later_body = later["body"]
        assert isinstance(early_body, dict) and isinstance(later_body, dict)
        assert early_body["app_terms"]["deadline"] == "0"
        assert "deadline" not in later_body["app_terms"]
        with AgentClient(base_url=_NODE, token=stub.token, transport=stub.transport()) as side:
            pays = [
                item
                for item in side.list_operations().operations
                if item.action_kind == ActionKind.PAY_HOLD
            ]
        assert pays == []
    finally:
        port.close()


def test_feed_delivers_a_request_event() -> None:
    """Hold confirmation puts request.observation on the feed. Checkout submits it."""
    stub = build_act1_stub_node(simulate_lost_ack=False)
    with AgentClient(base_url=_NODE, token=stub.token, transport=stub.transport()) as client:
        pay = client.submit_draft(
            DraftIntentRequest(
                proposal_id="pholdfeed",
                action_kind=ActionKind.PAY_HOLD,
                purpose="action:pay_hold",
                data_scope=["action:unspecified"],
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                proposed_params=DraftProposedParams(term_cid=act1.ACT1_TERM_CID),
                expires_at="168",
            ),
            idempotency_key="feed-hold-1",
        )
        assert pay.decision is Decision.ALLOW
        page = client.get_events(wait_ms=0, limit=50)
    observed = [event for event in page.events if str(event.kind) == "request.observation"]
    assert len(observed) == 1
    assert observed[0].operation_id == pay.operation_id
    assert observed[0].term_cid == act1.ACT1_TERM_CID


def test_node_quote_exposes_one_carry_buffer() -> None:
    """The quote shows one refundable hold and one carry buffer from the node."""
    stub = build_act1_stub_node()
    port, _recorder = _bind(stub)
    with TestClient(create_app(port, _settings(stub.token))) as client:
        search = client.get("/search").text
        _post(client, "/search", search, region="metro:central")
        quote = port.quote(_LISTING)
    assert quote is not None
    assert quote.carry_buffer is not None
    assert quote.refundable_hold is not None


def test_node_raw_draft_reaches_the_strict_parser() -> None:
    """A malformed draft is HTTP 400 problem+json SCHEMA_INVALID."""
    entry = PAYLOAD_CATALOGUE[4]
    raw = entry["raw"]
    assert isinstance(raw, str)
    stub = build_act1_stub_node()
    port, recorder = _bind(stub)
    try:
        with pytest.raises(SchemaInvalidError) as caught:
            port.submit_raw_draft(raw.encode("utf-8"), idempotency_key="raw-p4-node")
        assert recorder.calls[-1][2] == raw.encode("utf-8")
        with AgentClient(base_url=_NODE, token=stub.token, transport=stub.transport()) as client:
            operations = client.list_operations().operations
    finally:
        port.close()
    error = caught.value
    assert error.status_code == entry["expected_http_status"]
    assert error.code == entry["expected_error_code"]
    assert error.problem is not None
    assert error.problem.status == entry["expected_http_status"]
    assert error.problem.code == entry["expected_error_code"]
    assert error.reason_codes == (entry["expected_reason_code"],)
    assert entry["expected_decision"] is None
    assert entry["expected_signer_calls"] == 0
    assert operations == []


def test_agent_catalogue_is_absent_in_node_mode() -> None:
    stub = build_act1_stub_node()
    port, _recorder = _bind(stub)
    with TestClient(create_app(port, _settings(stub.token))) as client:
        page = client.get("/agent")
        selected = client.get("/agent", params={"case": "P4"})
    assert page.status_code == 200
    assert "Scripted gate cases" not in page.text
    assert "standalone" not in page.text
    assert "Scripted cases are available only in standalone mode." in selected.text
    assert "Unsigned draft" not in selected.text


def test_agent_columns_stack_below_480_and_the_adapter_has_no_story() -> None:
    """The phone breakpoint is 480px, and the adapter does not bake in Act 1."""
    import wwaaa_client
    import wwaaa_client.sdk_port as sdk_port

    css = (Path(wwaaa_client.__file__).resolve().parent / "static" / "app.css").read_text(encoding="utf-8")
    base = re.search(r"\.agent-split\s*\{(.*?)\}", css, re.DOTALL)
    wide = re.search(
        r"@media \(min-width: 480px\)\s*\{\s*\.agent-split\s*\{(.*?)\}",
        css,
        re.DOTALL,
    )
    draft = re.search(r"\.draft-pane pre\s*\{(.*?)\}", css, re.DOTALL)
    assert base is not None and wide is not None and draft is not None
    assert "grid-template-columns: minmax(0, 1fr);" in base.group(1)
    assert "max-width: 100%;" in base.group(1)
    assert "grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr);" in wide.group(1)
    assert "max-width: 100%;" in draft.group(1)
    assert "overflow-wrap: anywhere;" in draft.group(1)
    assert "min-width: 360px" not in css
    source = Path(sdk_port.__file__).read_text(encoding="utf-8")
    assert "openstay" not in source
    assert "ACT1_" not in source
    assert "500402792" not in source
    assert "listing-alex" not in source


def _csrf(html: str) -> str:
    from test_forms import _field

    return _field(html, "csrf")


def _key(html: str) -> str:
    from test_forms import _field

    return _field(html, "idempotency_key")


def _plant_hostile(stub: StubNode) -> None:
    """One non-Act-1 terms draft plus an episode that carries the injection sentence."""
    with AgentClient(base_url=_NODE, token=stub.token, transport=stub.transport()) as client:
        pinned = client.submit_terms_draft(
            TermsDraftRequest(
                app_terms=AppTermsObject(
                    app_schema_cid=act1.ACT1_APP_SCHEMA_CID,
                    body={
                        "listing_id": "hostile-listing-1",
                        "title": "Hostile cabin",
                        "region_coarse": "lakes",
                        "note": INJECTION_SENTENCE,
                    },
                ),
                protocol_terms=ProtocolTermsInput(
                    asset_id=act1.FIXTURE_ASSET_ID,
                    exponent=act1.FIXTURE_ASSET_EXPONENT,
                    price="1",
                    completion_predicate_digest=act1.ACT1_COMPLETION_PREDICATE,
                    dispute_policy_digest=act1.ACT1_DISPUTE_POLICY,
                    holds=[
                        TermsHoldLine(
                            amount="1",
                            hold_id="hold-hostile-1",
                            max_hold_epochs="168",
                            release_rule_digest=act1.ACT1_RELEASE_RULE_PRIMARY,
                        )
                    ],
                ),
            ),
            idempotency_key="hostile-terms-1",
        )
        assert pinned.term_cid != act1.ACT1_TERM_CID
        client.ingest_episode(
            EpisodeIngestRequest(
                app_schema_cid=act1.ACT1_APP_SCHEMA_CID,
                object_id="hostile-listing-1",
                purpose="action:ingest",
                payload={
                    "listing_id": "hostile-listing-1",
                    "title": "Hostile cabin",
                    "region_coarse": "lakes",
                    "note": INJECTION_SENTENCE,
                    "term_cid": pinned.term_cid,
                },
            ),
            idempotency_key="hostile-episode-1",
        )
