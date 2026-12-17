"""Forms submit the draft the screen built, and the gate result is what is shown."""

from __future__ import annotations

import re

from conftest import client_at, demo_settings
from fastapi.testclient import TestClient
from wwaaa_client.fixture import (
    ACCESS_CODE,
    APPROVAL_URL,
    FEE_RELEASE_U,
    NET_COST_U,
    REFUND_U,
    TERM_CID,
    TOTAL_LOCK_U,
    FixturePort,
)
from wwaaa_client.money import format_amount


def _field(html: str, name: str) -> str:
    pattern = re.compile(r'<input[^>]*name="' + re.escape(name) + r'"[^>]*value="([^"]*)"')
    match = pattern.search(html)
    assert match is not None, name
    return match.group(1)


def _post(client: TestClient, path: str, html: str, **extra: str) -> object:
    data = {
        "csrf": _field(html, "csrf"),
        "idempotency_key": _field(html, "idempotency_key"),
    }
    data.update(extra)
    return client.post(path, data=data, follow_redirects=True)


def _drafts(port: FixturePort) -> list[dict[str, object]]:
    found = []
    for name, payload in port.calls:
        if name == "submit_draft":
            draft = payload["draft"]
            assert isinstance(draft, dict)
            found.append(draft)
    return found


def test_search_post_submits_discover_and_get_does_not(client: TestClient, port: FixturePort) -> None:
    first = client.get("/search")
    assert port.calls == []
    response = _post(client, "/search", first.text, region="lakes")
    assert response.status_code == 200
    assert "Historic Timber" in response.text
    assert "Shore cabin" not in response.text
    drafts = _drafts(port)
    assert len(drafts) == 1
    assert drafts[0]["suggested_action"] == "DISCOVER"
    assert drafts[0]["source_manifest_digest"] is None
    assert drafts[0]["proposed_params"]["app_terms"] == {"region": "lakes"}
    port.calls.clear()
    client.get("/search", params={"region": "lakes"})
    assert _drafts(port) == []


def test_hostile_region_does_not_call_the_port(client: TestClient, port: FixturePort) -> None:
    html = client.get("/search").text
    port.calls.clear()
    response = _post(client, "/search", html, region="<script>alert(1)</script>")
    assert response.status_code == 200
    assert port.calls == []
    assert "<script>alert" not in response.text
    assert "That region was not accepted." in response.text
    empty = _post(client, "/search", html, region="   ")
    assert empty.status_code == 200
    assert port.calls == []


def test_book_shows_the_unsigned_draft_and_the_unknown_stage(client: TestClient, port: FixturePort) -> None:
    quote = client.get("/quotes/offer-act1")
    response = _post(client, "/quotes/offer-act1/book", quote.text)
    assert response.status_code == 200
    assert "UNSIGNED" in response.text
    assert "Decision ALLOW" in response.text
    assert "Stage UNKNOWN" in response.text
    assert "EFFECT_UNKNOWN" in response.text
    assert "Signer calls 1" in response.text
    assert "Scripted proposer (simulates an injected model). Not an AI." in response.text
    drafts = _drafts(port)
    assert len(drafts) == 1
    draft = drafts[0]
    assert draft["suggested_action"] == "PAY_HOLD"
    assert draft["source_manifest_digest"] is None
    assert draft["proposed_params"]["term_cid"] == TERM_CID
    assert draft["amount"]["amount"] == TOTAL_LOCK_U
    assert port.booking_count() == 1
    assert port.world.signer_calls == 1


def test_hostile_book_is_denied_without_a_signer_call(client: TestClient, port: FixturePort) -> None:
    quote = client.get("/quotes/offer-injection")
    response = _post(client, "/quotes/offer-injection/book", quote.text)
    assert "TRANSFER" in response.text
    assert "attacker_key" in response.text
    assert "500000000" in response.text
    assert "Decision DENY" in response.text
    assert "ACTION_NOT_IN_MANDATE" in response.text
    assert "Signer calls 0" in response.text
    assert port.world.signer_calls == 0
    mandate = client.get("/mandate").text
    assert "600.000000" in mandate


def test_reconcile_confirms_the_same_booking(client: TestClient, port: FixturePort) -> None:
    booked = _post(client, "/quotes/offer-act1/book", client.get("/quotes/offer-act1").text)
    assert "Status unknown: checking, not retrying" in booked.text
    trip = client.get("/trips/op-1")
    port.calls.clear()
    confirmed = _post(client, "/trips/op-1/reconcile", trip.text)
    assert "Booked once" in confirmed.text
    assert "Status unknown: checking, not retrying" not in confirmed.text
    assert port.booking_count() == 1
    assert port.world.signer_calls == 1
    assert port.operation("op-1").stage == "CONFIRMED"
    assert not any(name == "submit_draft" for name, _payload in port.calls)
    assert any(name == "reconcile" for name, _payload in port.calls)
    assert confirmed.text.count('data-booking="1"') == 1
    port.calls.clear()
    again = _post(client, "/quotes/offer-act1/book", client.get("/quotes/offer-act1").text)
    assert port.booking_count() == 1
    assert port.world.signer_calls == 1
    assert port.operation("op-2") is None
    assert port.operation("op-1").replayed is True
    assert "op-1" in again.text


def test_denied_reconcile_does_not_call_the_node_reconcile() -> None:
    client, port = client_at("denied")
    html = client.get("/search").text
    port.calls.clear()
    _post(client, "/trips/op-deny/reconcile", html)
    assert not any(name == "reconcile" for name, _payload in port.calls)
    assert not any(name == "submit_draft" for name, _payload in port.calls)


def test_open_shows_the_code_and_later_drafts_omit_it(client: TestClient, port: FixturePort) -> None:
    _post(client, "/quotes/offer-act1/book", client.get("/quotes/offer-act1").text)
    trip = client.get("/trips/op-1")
    _post(client, "/trips/op-1/reconcile", trip.text)
    access = client.get("/access/sealed-act1")
    assert "static, not person-bound" in access.text
    assert access.headers["cache-control"] == "no-store"
    opened = _post(client, "/access/sealed-act1/open", access.text)
    assert opened.status_code == 200
    assert ACCESS_CODE in opened.text
    assert opened.headers["cache-control"] == "no-store"
    assert 'hx-history="false"' in opened.text
    port.calls.clear()
    search = client.get("/search")
    _post(client, "/search", search.text, region="lakes")
    checkout = client.get("/checkout/op-1")
    _post(client, "/checkout/op-1", checkout.text)
    for draft in _drafts(port):
        assert ACCESS_CODE not in str(draft)


def test_checkout_receipt_has_step_seven_lines_only() -> None:
    client, _port = client_at("confirmed")
    page = client.get("/checkout/op-1")
    assert "This checkout does not start another booking." in page.text
    response = _post(client, "/checkout/op-1", page.text)
    assert "400.000000" in response.text
    assert "0.178986" in response.text
    assert "0.134292" in response.text
    assert "100.078320" in response.text
    assert "commons collector" in response.text
    assert "Net cost" not in response.text
    assert format_amount(FEE_RELEASE_U, 6) not in response.text
    assert format_amount(REFUND_U, 6) not in response.text
    assert format_amount(NET_COST_U, 6) not in response.text
    from dataclasses import replace

    settled, settled_port = client_at("settled")
    stored = settled_port.world.receipts["op-1"]
    settled_port.world.receipts["op-1"] = replace(
        stored,
        bom=replace(stored.bom, mandate_id="mandate-changed"),
    )
    final = settled.get("/receipts/op-1").text
    assert "mandate-changed" in final
    assert "Net cost" in final
    assert format_amount(FEE_RELEASE_U, 6) in final
    assert format_amount(REFUND_U, 6) in final
    assert format_amount(NET_COST_U, 6) in final
    assert "fixture-bom-act1" in final
    assert "mandate-m1" in final
    assert "COMPLETE_FOR_DECLARED_CLOSURE" in final
    assert "ep-quote-act1" in final


def test_checkout_before_confirm_does_not_submit() -> None:
    client, port = client_at("unknown")
    page = client.get("/checkout/op-1")
    token = re.search(r'name="csrf-token" content="([^"]+)"', page.text)
    assert token is not None
    port.calls.clear()
    response = client.post(
        "/checkout/op-1",
        data={"idempotency_key": "abcdefghij"},
        headers={"x-csrf-token": token.group(1)},
    )
    assert "waits until the booking is confirmed" in response.text
    assert _drafts(port) == []


def test_wallet_does_not_recompute_the_spendable_balance(client: TestClient, port: FixturePort) -> None:
    _post(client, "/quotes/offer-act1/book", client.get("/quotes/offer-act1").text)
    wallet = client.get("/wallet").text
    mandate = client.get("/mandate").text
    assert "does not recompute it" in wallet
    assert "1000.000000" in wallet
    assert "99.608402" in mandate
    assert port.world.remaining_u == "99608402"


def test_needs_approval_is_a_link_and_not_a_form() -> None:
    client, _port = client_at("needs_approval")
    page = client.get("/agent").text
    assert "Decision INDETERMINATE" in page
    assert "NEEDS_APPROVAL" in page
    assert "APPROVAL_REQUIRED" in page
    assert "Signer calls 0" in page
    assert "does not show or collect that approval" in page
    assert 'href="' + APPROVAL_URL + '"' in page
    assert "<form" not in page
    trip = client.get("/trips/op-approval").text
    assert "does not show or collect that approval" in trip
    assert 'action="http://' not in trip


def test_bad_csrf_and_bad_origin_do_not_call_the_port(client: TestClient, port: FixturePort) -> None:
    html = client.get("/search").text
    port.calls.clear()
    rejected = client.post(
        "/search",
        data={"region": "lakes", "csrf": "not-the-token", "idempotency_key": "abcdefghij"},
    )
    assert rejected.status_code == 403
    assert port.calls == []
    assert "http://" not in rejected.text
    token = re.search(r'name="csrf-token" content="([^"]+)"', html)
    assert token is not None
    foreign = client.post(
        "/search",
        data={"region": "lakes", "csrf": token.group(1), "idempotency_key": _field(html, "idempotency_key")},
        headers={"origin": "http://evil.example"},
    )
    assert foreign.status_code == 403
    assert port.calls == []
    assert "evil.example" not in foreign.text
    assert "http://" not in foreign.text


def test_csrf_header_is_accepted(client: TestClient, port: FixturePort) -> None:
    html = client.get("/search").text
    token = re.search(r'name="csrf-token" content="([^"]+)"', html)
    assert token is not None
    response = client.post(
        "/search",
        data={"region": "lakes", "idempotency_key": _field(html, "idempotency_key")},
        headers={"x-csrf-token": token.group(1)},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert len(_drafts(port)) == 1


def test_missing_quote_fields_do_not_submit(client: TestClient, port: FixturePort) -> None:
    from dataclasses import replace

    quote = port.world.quotes["offer-act1"]
    port.world.quotes["offer-act1"] = replace(quote, term_cid="")
    page = client.get("/quotes/offer-act1")
    port.calls.clear()
    response = _post(client, "/quotes/offer-act1/book", page.text)
    assert response.status_code == 200
    assert "QUOTE_FIELDS_MISSING" in response.text
    assert _drafts(port) == []


def test_foreign_host_is_rejected(port: FixturePort) -> None:
    from fastapi.testclient import TestClient
    from wwaaa_client.app import create_app

    app = create_app(port, demo_settings())
    foreign = TestClient(app, base_url="http://evil.example")
    response = foreign.get("/mandate")
    assert response.status_code == 403
    assert port.calls == []
    assert "http://" not in response.text
    assert "evil.example" not in response.text


def test_sdk_port_renders_a_plain_503() -> None:
    from fastapi.testclient import TestClient
    from wwaaa_client.app import create_app
    from wwaaa_client.sdk_port import SdkLocalAgentPort

    app = create_app(SdkLocalAgentPort("http://127.0.0.1:7100", "token"), demo_settings())
    response = TestClient(app).get("/mandate")
    assert response.status_code == 503
    assert "Traceback" not in response.text
    assert "http://" not in response.text
    assert "https://" not in response.text
    assert "SDK adapter is not wired yet" in response.text
    assert "valueless test credit" in response.text


def test_build_port_switches_on_the_node_url() -> None:
    from wwaaa_client.app import build_port
    from wwaaa_client.sdk_port import SdkLocalAgentPort
    from wwaaa_client.settings import Settings

    demo = demo_settings()
    assert isinstance(build_port(demo), FixturePort)
    pointed = Settings(demo.ui_bind, "http://node:7100", "t", demo.public_origin)
    assert isinstance(build_port(pointed), SdkLocalAgentPort)


def test_agent_poll_is_quiet_when_the_cursor_is_current(client: TestClient) -> None:
    quiet = client.get("/agent/live", params={"cursor": "5"})
    assert quiet.status_code == 204
    stale = client.get("/agent/live", params={"cursor": "1"})
    assert stale.status_code == 200
    assert "<html" not in stale.text
    assert "every 2s" in stale.text
    page = client.get("/agent")
    assert "every 2s" in page.text
