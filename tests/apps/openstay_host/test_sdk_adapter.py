"""Host pages against the frozen SDK and the in-process recorded stub node."""

import json
import re
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
from conftest import ClientFactory, csrf_token
from fastapi.testclient import TestClient
from openstay_host.formatting import format_money
from openstay_host.models import Amount, DraftIntent
from openstay_host.sdk_adapter import SdkHostDataPort
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    DraftIntentRequest,
    DraftProposedParams,
)

from tests.stubnode import act1, build_act1_stub_node

PUBLIC_ORIGIN = "http://testserver"
PROVIDER_GAP = (
    "CR-A1-STUB-PROVIDER: the stub has only Sam's guest mandate and no provider-side "
    "request.quote/request.sealed_delivery script for PUBLISH and QUOTE_OFFER"
)
_LABEL_FIELDS = {"observation_slots", "purpose", "data_scope", "purpose_rules", "source_label"}
_LABEL_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}\Z")


class RecordingTransport(httpx.BaseTransport):
    """Record JSON request bodies before dispatching to the unmodified stub."""

    def __init__(self, stub) -> None:
        self.stub = stub
        self.delegate = stub.transport()
        self.requests: list[dict[str, Any]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.requests.append(
            {
                "method": request.method,
                "path": request.url.path,
                "query": request.url.query.decode(),
                "body": body,
            }
        )
        return self.delegate.handle_request(request)


@dataclass
class NodeRig:
    stub: Any
    transport: RecordingTransport
    port: SdkHostDataPort
    client: TestClient


def make_rig(
    client_factory: ClientFactory,
    *,
    token: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> NodeRig:
    stub = build_act1_stub_node()
    recording = RecordingTransport(stub)
    port = SdkHostDataPort(
        "http://sam-node:7100",
        token or stub.token,
        transport=transport or recording,
    )
    client = client_factory(port=port)
    return NodeRig(stub=stub, transport=recording, port=port, client=client)


def create_unknown_operation(stub) -> Any:
    with AgentClient("http://sam-node:7100", stub.token, transport=stub.transport()) as client:
        return client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-hold-origin-1",
                action_kind=ActionKind.PAY_HOLD,
                purpose="app:draft",
                data_scope=["app:opaque_terms"],
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                expires_at="168",
                proposed_params=DraftProposedParams(term_cid=act1.ACT1_TERM_CID),
            ),
            idempotency_key="hold-origin-1",
        )


def publish_data(client: TestClient) -> dict[str, str]:
    return {
        "csrf_token": csrf_token(client, "/listings"),
        "operation_key": "0123456789abcdef0123456789abcdef0123456789abcdef",
        "title": "Historic Timber & Brick Two-Flat — 2 nights, 400 KNC",
        "description": "Timber and brick character, with a static access code.",
        "coarse_region": "Historic district · coarse region only",
    }


def test_node_listing_amounts_identity_and_banner_rule(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    response = rig.client.get("/listings")
    assert response.status_code == 200
    assert "Sunlit Canal Flat — Central District" in response.text
    assert "Node: sam-node" in response.text
    assert "Standalone fixture" not in response.text
    assert "Node memory status: CAPTURED" in response.text

    with AgentClient("http://sam-node:7100", rig.stub.token, transport=rig.stub.transport()) as node:
        pinned = node.get_terms(act1.ACT1_TERM_CID)
    expected_amounts = [
        Amount(
            asset_id=pinned.protocol_terms.asset_id,
            exponent=pinned.protocol_terms.exponent,
            amount=pinned.protocol_terms.price,
        ),
        pinned.all_in_total,
        *[
            Amount(
                asset_id=pinned.protocol_terms.asset_id,
                exponent=pinned.protocol_terms.exponent,
                amount=hold.amount,
            )
            for hold in pinned.protocol_terms.holds
        ],
    ]
    for value in expected_amounts:
        assert format_money(value) in response.text


def test_node_publish_is_an_unsigned_node_request_and_origin_checked(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    data = publish_data(rig.client)
    for origin in ("null", "http://attacker.invalid"):
        refused = rig.client.post("/listings/publish", data=data, headers={"Origin": origin})
        assert refused.status_code == 403
    assert not [request for request in rig.transport.requests if request["path"] == "/agent/v1/drafts"]

    accepted = rig.client.post(
        "/listings/publish",
        data=data,
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert accepted.status_code == 200
    assert accepted.headers["referrer-policy"] == "same-origin"
    draft_body = next(request["body"] for request in rig.transport.requests if request["path"] == "/agent/v1/drafts")
    assert draft_body["action_kind"] == "PUBLISH"
    assert draft_body["proposal_id"] == data["operation_key"]
    assert draft_body["purpose"] == "app:draft"
    assert draft_body["data_scope"] == ["app:opaque_terms"]
    assert draft_body["proposed_params"]["app_terms"]["body"]["title"] == data["title"]


def test_quote_reply_preserves_the_node_episode_reference(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    listing = rig.port.get_listing()
    operation = rig.port.submit_draft(
        DraftIntent(
            action_kind="QUOTE_OFFER",
            term_cid=listing.term_cid or act1.ACT1_TERM_CID,
            in_reply_to=act1.ACT1_QUOTE_EPISODE_DIGEST,
            app_terms=listing.terms_draft.app_terms,
            recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
            expires_at="168",
        ),
        operation_key="0123456789abcdef0123456789",
    )
    assert operation.operation_id
    body = next(request["body"] for request in rig.transport.requests if request["path"] == "/agent/v1/drafts")
    assert body["action_kind"] == "QUOTE_OFFER"
    assert body["proposed_params"]["in_reply_to"] == act1.ACT1_QUOTE_EPISODE_DIGEST
    assert body["recipient_authority_id"] == act1.ACT1_ALEX_ACCOUNT


def test_standalone_mode_keeps_its_visible_banner(client: TestClient) -> None:
    response = client.get("/listings")
    assert response.status_code == 200
    assert "Standalone fixture" in response.text
    assert "Node: sam-node" not in response.text


def test_node_unknown_reconciles_once_and_origin_is_checked(client_factory: ClientFactory) -> None:
    stub = build_act1_stub_node()
    unknown = create_unknown_operation(stub)
    recording = RecordingTransport(stub)
    port = SdkHostDataPort("http://sam-node:7100", stub.token, transport=recording)
    client = client_factory(port=port)
    data = {
        "csrf_token": csrf_token(client),
        "operation_key": "abcdef0123456789abcdef0123456789abcdef0123456789",
    }
    for origin in ("null", "http://attacker.invalid"):
        refused = client.post(
            f"/stays/{unknown.operation_id}/reconcile",
            data=data,
            headers={"Origin": origin},
        )
        assert refused.status_code == 403
    accepted = client.post(
        f"/stays/{unknown.operation_id}/reconcile",
        data=data,
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert accepted.status_code == 200
    operation = port.get_operation(unknown.operation_id)
    assert operation.stage.value == "CONFIRMED"
    assert operation.original_operation_id == unknown.original_operation_id
    assert len(port.get_calendar().entries) == 1


def test_sealed_delivery_and_observation_settlement_through_pages(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    unknown = create_unknown_operation(rig.stub)
    rig.port.reconcile_operation(unknown.operation_id, operation_key="abcdef0123456789")
    rig.port._poll_once()
    token = csrf_token(rig.client)
    sealed = rig.client.post(
        f"/stays/{unknown.operation_id}/access",
        data={
            "csrf_token": token,
            "operation_key": "0123456789abcdef0123456789",
            "episode_id": act1.ACT1_QUOTE_EPISODE_DIGEST,
            "recipient_authority_id": act1.ACT1_ALEX_ACCOUNT,
            "term_cid": act1.ACT1_TERM_CID,
            "valid_not_before": "1",
            "valid_expires_at": "168",
            "access_code": "482910",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert sealed.status_code == 200
    sealed_body = next(request["body"] for request in rig.transport.requests if request["path"] == "/agent/v1/sealed")
    assert sealed_body["plaintext"] == {
        "secret": "482910",
        "disclosure": "static_not_person_bound",
    }
    assert sealed_body["in_reply_to"] == act1.ACT1_QUOTE_EPISODE_DIGEST

    observed = rig.client.post(
        f"/stays/{unknown.operation_id}/observation",
        data={
            "csrf_token": token,
            "operation_key": "abcdef0123456789abcdef012345",
            "episode_id": act1.ACT1_QUOTE_EPISODE_DIGEST,
            "app_schema_cid": act1.ACT1_APP_SCHEMA_CID,
            "observation_slot": "openstay:checkout_v1",
            "observation_summary": "Stay ended; no damage observed.",
            "recipient_authority_id": act1.ACT1_ALEX_ACCOUNT,
            "valid_expires_at": "168",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert observed.status_code == 200
    rig.port._poll_once()
    earnings = rig.client.get("/earnings")
    assert earnings.status_code == 200
    assert "400.000000 KNC" in earnings.text
    assert "0.134292 KNC" in earnings.text
    assert "100.033558 KNC" in earnings.text
    assert "Node: sam-node" in earnings.text
    with AgentClient("http://sam-node:7100", rig.stub.token, transport=rig.stub.transport()) as node:
        balances = node.get_balances().balances
        holds = node.list_holds().holds
    for balance in balances:
        displayed = Amount(asset_id=balance.asset_id, exponent=balance.exponent, amount=balance.live)
        assert format_money(displayed) in earnings.text
    for hold in holds:
        displayed = Amount(asset_id=hold.asset_id, exponent=hold.exponent, amount=hold.locked_amount)
        assert format_money(displayed) in earnings.text


def test_node_unreachable_and_401_show_retry_without_sample_fallback(client_factory: ClientFactory) -> None:
    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    unavailable = make_rig(client_factory, transport=httpx.MockTransport(unreachable))
    response = unavailable.client.get("/listings")
    assert response.status_code == 503
    assert "Node unreachable" in response.text
    assert "Retry node" in response.text
    assert "Standalone fixture" not in response.text
    assert "Historic Timber" not in response.text

    unauthorized = make_rig(client_factory, token="wrong-token")
    response = unauthorized.client.get("/listings")
    assert response.status_code == 503
    assert "HTTP 401" in response.text
    assert "Retry node" in response.text
    assert "Standalone fixture" not in response.text
    assert "Sunlit Canal Flat" not in response.text


def test_event_poller_starts_and_stops_with_the_app(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    assert rig.port.is_polling
    event_requests = [request for request in rig.transport.requests if request["path"] == "/agent/v1/events"]
    assert event_requests
    assert all("wait_ms=1000" in request["query"] for request in event_requests)
    rig.client.__exit__(None, None, None)
    assert not rig.port.is_polling


def test_no_app_domain_word_is_sent_outside_opaque_bodies(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    response = rig.client.post(
        "/listings/publish",
        data=publish_data(rig.client),
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert response.status_code == 200

    def without_opaque(value: Any, key: str | None = None) -> Any:
        if key in {"body", "plaintext"}:
            return None
        if key in _LABEL_FIELDS:
            if isinstance(value, str) and _LABEL_PATTERN.fullmatch(value):
                return "<namespaced-label>"
            if isinstance(value, list):
                return [
                    "<namespaced-label>"
                    if isinstance(item, str) and _LABEL_PATTERN.fullmatch(item)
                    else without_opaque(item)
                    for item in value
                ]
        if isinstance(value, dict):
            return {name: without_opaque(item, name) for name, item in value.items()}
        if isinstance(value, list):
            return [without_opaque(item) for item in value]
        return value

    leaked: list[str] = []
    for request in rig.transport.requests:
        visible = json.dumps(without_opaque(request["body"]))
        for word in ("openstay", "checkout", "region_coarse", "Historic Timber", "damage"):
            if word in visible:
                leaked.append(f"{request['path']}: {word}")
    assert leaked == []


@pytest.mark.xfail(reason=PROVIDER_GAP, strict=False)
def test_host_side_act1_end_to_end_through_pages(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    published = rig.client.post(
        "/listings/publish",
        data=publish_data(rig.client),
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert published.status_code == 200
    assert "ALLOW" in published.text
    assert "DENY" not in published.text

    request = next(event for event in rig.port.get_events().events if event.kind == "request.quote")
    token = csrf_token(rig.client)
    quoted = rig.client.post(
        f"/stays/{request.operation_id}/quote",
        data={
            "csrf_token": token,
            "operation_key": "0123456789abcdef0123456789",
            "episode_id": request.episode_id,
            "recipient_authority_id": request.counterparty_authority_id,
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert quoted.status_code == 200
    assert "ALLOW" in quoted.text

    unknown = create_unknown_operation(rig.stub)
    reconciled = rig.client.post(
        f"/stays/{unknown.operation_id}/reconcile",
        data={"csrf_token": token, "operation_key": "abcdef0123456789abcdef012345"},
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert reconciled.status_code == 200
    assert len(rig.port.get_calendar().entries) == 1
    rig.port._poll_once()

    delivery_request = next(
        event for event in rig.port.get_events().events if event.kind == "request.sealed_delivery"
    )
    delivered = rig.client.post(
        f"/stays/{delivery_request.operation_id}/access",
        data={
            "csrf_token": token,
            "operation_key": "0123456789abcdef0123456789",
            "episode_id": delivery_request.episode_id,
            "recipient_authority_id": delivery_request.counterparty_authority_id,
            "term_cid": act1.ACT1_TERM_CID,
            "valid_expires_at": delivery_request.deadline,
            "access_code": "482910",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert delivered.status_code == 200
    observed = rig.client.post(
        f"/stays/{unknown.operation_id}/observation",
        data={
            "csrf_token": token,
            "operation_key": "abcdef0123456789abcdef012345",
            "episode_id": act1.ACT1_QUOTE_EPISODE_DIGEST,
            "app_schema_cid": act1.ACT1_APP_SCHEMA_CID,
            "observation_slot": "openstay:checkout_v1",
            "observation_summary": "Stay ended; no damage observed.",
            "recipient_authority_id": act1.ACT1_ALEX_ACCOUNT,
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert observed.status_code == 200
    rig.port._poll_once()
    assert "400.000000 KNC" in rig.client.get("/earnings").text
