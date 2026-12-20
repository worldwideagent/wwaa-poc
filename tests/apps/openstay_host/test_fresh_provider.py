"""Fresh provider start: mandate request, authored offer, and HTML errors.

These tests run against 0S's fresh provider stub (no mandate, no terms, no
Episodes). The host request shape is the one NODE's
``test_r11_act1_app_shapes.py`` is specified to pin; that file is not on this
branch yet, so the shape is copied from the round brief.
"""

import json
import os
import re
from typing import Any

import httpx
import pytest
from conftest import ClientFactory, csrf_token
from fastapi.testclient import TestClient
from openstay_host import FixtureState, InMemoryHostDataPort
from openstay_host.app import _templates
from openstay_host.sdk_adapter import SdkHostDataPort
from wwaa_app_sdk import AgentClient

from tests.stubnode import build_act1_provider_stub_node

PUBLIC_ORIGIN = "http://testserver"
_EPOCHS_DEFAULT = "720"
_AMOUNTS = ("400.000000 KNC", "100.000000 KNC", "500.391598 KNC")


class RecordingTransport(httpx.BaseTransport):
    """Record JSON bodies and idempotency keys, then forward to the stub."""

    def __init__(self, stub: Any) -> None:
        self.delegate = stub.transport()
        self.requests: list[dict[str, Any]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.requests.append(
            {
                "method": request.method,
                "path": request.url.path,
                "body": body,
                "idempotency_key": request.headers.get("idempotency-key"),
            }
        )
        return self.delegate.handle_request(request)


def _fresh_client(
    client_factory: ClientFactory,
) -> tuple[Any, RecordingTransport, TestClient]:
    stub = build_act1_provider_stub_node(start_mode="fresh")
    transport = RecordingTransport(stub)
    port = SdkHostDataPort("http://alex-node:7100", stub.token, transport=transport)
    return stub, transport, client_factory(port=port)


def _node_snapshot(stub: Any) -> tuple[Any, Any, Any]:
    with AgentClient("http://alex-node:7100", stub.token, transport=stub.transport()) as node:
        balances = node.get_balances().balances
        principal = node.get_principal()
        peers = node.list_peers()
    row = next(item for item in balances if item.kind in {"bond_free", "bond_frozen"})
    return row, principal, peers


def _epochs() -> str:
    return os.environ.get("WWAA_PROVIDER_MANDATE_EPOCHS", _EPOCHS_DEFAULT).strip()


def test_fresh_listing_has_no_published_offer(client_factory: ClientFactory) -> None:
    _stub, _transport, client = _fresh_client(client_factory)
    response = client.get("/listings")
    assert response.status_code == 200
    assert "No published offer" in response.text
    assert "Listing editor" in response.text
    assert "Request provider mandate" in response.text


def test_request_provider_mandate_matches_pinned_shape(
    client_factory: ClientFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WWAA_PROVIDER_MANDATE_EPOCHS", "48")
    stub, transport, client = _fresh_client(client_factory)
    row, principal, peers = _node_snapshot(stub)
    epochs = _epochs()
    response = client.post(
        "/listings/mandate",
        data={
            "csrf_token": csrf_token(client, "/listings"),
            "operation_key": "mandate-key",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Approval requested" in response.text
    mandate = next(
        item["body"] for item in transport.requests if item["path"] == "/agent/v1/mandate-requests"
    )
    assert mandate == {
        "allowed_actions": [
            "PUBLISH",
            "QUOTE_OFFER",
            "DELIVER_SEALED",
            "OBSERVE",
            "HOLD_RELEASE",
            "DISPUTE_SUBMIT",
        ],
        "budget_authority_id": None,
        "data_scope": ["app:opaque_terms"],
        "expires_at": f"{int(principal.watermark) + int(epochs)}",
        "fee_limits": [],
        "per_action_limits": [],
        "per_asset_limits": [{"asset_id": row.asset_id, "max_amount": "0"}],
        "purpose_rules": ["app:draft", "action:observe"],
        "recipient_rules": [peer.account_id for peer in peers.peers],
        "window_epochs": epochs,
    }
    assert "alex" not in mandate["recipient_rules"]
    assert "http://owner.localhost:8088/approve/" in response.text


def test_fresh_publish_authors_terms_for_peers_only(client_factory: ClientFactory) -> None:
    monkeypatch_absent = os.environ.get("WWAA_PROVIDER_MANDATE_EPOCHS")
    os.environ.pop("WWAA_PROVIDER_MANDATE_EPOCHS", None)
    try:
        stub, transport, client = _fresh_client(client_factory)
        _row, principal, peers = _node_snapshot(stub)
        token = csrf_token(client, "/listings")
        requested = client.post(
            "/listings/mandate",
            data={"csrf_token": token, "operation_key": "mandate-key"},
            headers={"Origin": PUBLIC_ORIGIN},
        )
        assert requested.status_code == 200
        stub.approve_mandate_request()
        title = "Timber loft by the water"
        region = "lakes"
        published = client.post(
            "/listings/publish",
            data={
                "csrf_token": token,
                "operation_key": "publish-key",
                "title": title,
                "description": "A quiet loft with a static access code.",
                "coarse_region": region,
            },
            headers={"Origin": PUBLIC_ORIGIN},
        )
    finally:
        if monkeypatch_absent is not None:
            os.environ["WWAA_PROVIDER_MANDATE_EPOCHS"] = monkeypatch_absent

    assert published.status_code == 200
    assert "Published ·" in published.text
    assert title in published.text
    for amount in _AMOUNTS:
        assert re.search(
            rf'data-wwaa-amount="{re.escape(amount)}" '
            rf'data-wwaa-node-route="GET /agent/v1/terms/[^"]+" '
            rf'data-wwaa-node-pointer="[^"]+"',
            published.text,
        ), amount

    terms = next(item["body"] for item in transport.requests if item["path"] == "/agent/v1/terms-drafts")
    protocol = terms["protocol_terms"]
    assert protocol["bond_ref"] is None
    assert protocol["price"] == "400000000"
    assert protocol["observation_slots"] == ["openstay:checkout_v1"]
    holds = {hold["hold_id"]: hold for hold in protocol["holds"]}
    assert holds["h1"]["amount"] == "400000000"
    assert holds["h1"]["max_hold_epochs"] == "168"
    assert holds["h1"]["default_action"] == "settle"
    assert holds["h1"]["settle_slot"] == "openstay:checkout_v1"
    assert holds["h2"]["amount"] == "100000000"
    assert holds["h2"]["max_hold_epochs"] == "168"
    assert holds["h2"]["default_action"] == "release"
    assert holds["h2"]["claim_window_epochs"] == "24"
    assert holds["h2"]["settle_slot"] is None
    assert terms["app_terms"]["body"]["region_coarse"] == region
    assert terms["app_terms"]["body"]["title"] == title

    schema_keys = [
        item["idempotency_key"]
        for item in transport.requests
        if item["path"] == "/agent/v1/app-schemas"
    ]
    for key in ("release-rule-v1", "completion-predicate-v1", "dispute-policy-v1"):
        assert key in schema_keys
    for item in transport.requests:
        if item["idempotency_key"] in {
            "release-rule-v1",
            "completion-predicate-v1",
            "dispute-policy-v1",
        }:
            assert "openstay" not in json.dumps(item["body"])

    publishes = [item["body"] for item in transport.requests if item["path"] == "/agent/v1/drafts"]
    assert [body["action_kind"] for body in publishes] == ["PUBLISH", "PUBLISH"]
    assert [body["recipient_authority_id"] for body in publishes] == ["sam", "maya"]
    assert all(body["recipient_authority_id"] != "alex" for body in publishes)
    assert [peer.account_id for peer in peers.peers] == ["sam", "maya"]
    assert principal.mandates == []


def test_conflict_renders_html_and_a_fragment(client_factory: ClientFactory) -> None:
    client = client_factory()
    data = {
        "csrf_token": csrf_token(client, "/listings"),
        "operation_key": "quote-key",
        "episode_id": "episode-quote-request-1",
        "recipient_authority_id": "fixture:authority:sam",
    }
    page = client.post("/stays/op-quote-request-1/quote", data=data)
    assert page.status_code == 409
    assert page.headers["content-type"].startswith("text/html")
    assert "Publish the offer before issuing a quote" in page.text
    assert "Back" in page.text
    assert "<html" in page.text.lower()

    fragment = client.post(
        "/stays/op-quote-request-1/quote",
        data=data,
        headers={"hx-request": "true"},
    )
    assert fragment.status_code == 409
    assert fragment.headers["content-type"].startswith("text/html")
    assert "Publish the offer before issuing a quote" in fragment.text
    assert "<html" not in fragment.text.lower()


def test_request_error_detail_is_autoescaped() -> None:
    rendered = _templates().env.get_template("request_error.html").render(
        layout="_bare.html",
        detail="<script>alert('x')</script>",
        back_href="/listings",
    )
    assert "<script>" not in rendered
    assert "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;" in rendered
    assert 'href="/listings"' in rendered


def test_fixture_empty_start_requests_then_authors(client_factory: ClientFactory) -> None:
    assert FixtureState.EMPTY.value == "empty"
    port = InMemoryHostDataPort(FixtureState.EMPTY)
    client = client_factory(port=port)
    page = client.get("/listings")
    assert page.status_code == 200
    assert "No published offer" in page.text
    assert "Request provider mandate" in page.text
    assert "400.000000 KNC" not in page.text
    token = csrf_token(client, "/listings")
    requested = client.post(
        "/listings/mandate",
        data={"csrf_token": token, "operation_key": "mandate-key"},
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert requested.status_code == 200
    assert "Approval requested" in requested.text
    port.approve_provider_mandate()
    published = client.post(
        "/listings/publish",
        data={
            "csrf_token": token,
            "operation_key": "publish-key",
            "title": "Timber loft",
            "description": "A quiet loft.",
            "coarse_region": "lakes",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert published.status_code == 200
    assert "Published ·" in published.text
    assert "Timber loft" in published.text
    for amount in _AMOUNTS:
        assert amount in published.text
    terms_draft, terms_key = port.terms_requests[0]
    assert terms_key == "publish-key:terms"
    assert terms_draft.protocol_terms.bond_ref is None
    assert terms_draft.protocol_terms.holds[0].settle_slot == "openstay:checkout_v1"
    assert terms_draft.protocol_terms.holds[1].settle_slot is None
    assert terms_draft.app_terms.body["region_coarse"] == "lakes"
    recipients = [draft.recipient_authority_id for draft, _key in port.draft_requests]
    assert recipients == ["sam", "maya"]
    assert "alex" not in recipients
