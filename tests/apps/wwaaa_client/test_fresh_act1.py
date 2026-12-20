"""Fresh-stub Act 1: empty mandate, peer recipients, discover, accept, then book.

The stub starts with no mandate, no terms, and no episodes. Amounts on the
page are the display strings that stub returns. This file does not format
them and does not add them.
"""

from __future__ import annotations

import json
import re

import httpx
from fastapi.testclient import TestClient
from test_forms import _field, _post
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    ProtocolTermsInput,
    TermsDraftRequest,
    TermsHoldLine,
)
from wwaaa_client.app import create_app
from wwaaa_client.fixture import FixturePort
from wwaaa_client.money import ASSET_ID
from wwaaa_client.sdk_port import SdkLocalAgentPort
from wwaaa_client.settings import Settings

from tests.stubnode import act1, build_act1_provider_stub_node, build_act1_stub_node

_NODE = "http://sam-node:7100"
_HOST = "http://alex-node:7100"
_OFFER = "advert-offer-alex"
_LOCKED = "500.391598 KNC"
_LIMIT = "600.000000 KNC"


class _Recorder(httpx.BaseTransport):
    """Remember method, path, body, and the idempotency key. The stub does the work."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner
        self.calls: list[tuple[str, str, bytes, str]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if isinstance(path, bytes):
            path = path.decode("utf-8")
        key = request.headers.get("idempotency-key", "")
        self.calls.append((request.method.upper(), path, request.content, key))
        return self._inner.handle_request(request)


def _settings(token: str) -> Settings:
    return Settings("127.0.0.1:8081", _NODE, token, "http://testserver")


def _bind(stub: object) -> tuple[SdkLocalAgentPort, _Recorder]:
    recorder = _Recorder(stub.transport())
    port = SdkLocalAgentPort(_NODE, stub.token, transport=recorder)
    return port, recorder


def _visible(html: str) -> str:
    text = re.sub(r"<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", text)


def _bodies(recorder: _Recorder, action: str) -> list[tuple[dict[str, object], str]]:
    found: list[tuple[dict[str, object], str]] = []
    for method, path, body, key in recorder.calls:
        if method != "POST" or path != "/agent/v1/drafts" or not body:
            continue
        parsed = json.loads(body)
        if isinstance(parsed, dict) and parsed.get("action_kind") == action:
            found.append((parsed, key))
    return found


def _mandate_body(recorder: _Recorder) -> dict[str, object]:
    for method, path, body, _key in recorder.calls:
        if method == "POST" and path == "/agent/v1/mandate-requests" and body:
            parsed = json.loads(body)
            assert isinstance(parsed, dict)
            return parsed
    raise AssertionError("no mandate request was sent")


def _hold(hold_id: str, amount: str, rule: str) -> TermsHoldLine:
    return TermsHoldLine(
        hold_id=hold_id,
        amount=amount,
        release_rule_digest=rule,
        max_hold_epochs="168",
    )


def _draft(action: ActionKind, proposal_id: str, term_cid: str) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=action,
        purpose="app:draft",
        data_scope=["action:unspecified"],
        recipient_authority_id="sam",
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="168",
    )


def _publish(payer: object, *, quote: bool) -> None:
    """Provider pins the two-hold Act 1 terms and records the advert on the payer."""
    provider = build_act1_provider_stub_node(start_mode="fresh")
    provider.link_peer(payer)
    body = dict(act1.ACT1_DEFAULT_APP_TERMS["body"])
    with AgentClient(_HOST, provider.token, transport=provider.transport()) as host:
        schema = host.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object"}),
            idempotency_key="fresh-schema",
        )
        pinned = host.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput(
                    asset_id=act1.FIXTURE_ASSET_ID,
                    exponent=act1.FIXTURE_ASSET_EXPONENT,
                    price=act1.ACT1_PRIMARY_PRINCIPAL,
                    holds=[
                        _hold(act1.ACT1_HOLD_PRIMARY_ID, act1.ACT1_PRIMARY_PRINCIPAL, act1.ACT1_RELEASE_RULE_PRIMARY),
                        _hold(
                            act1.ACT1_HOLD_SECONDARY_ID,
                            act1.ACT1_SECONDARY_PRINCIPAL,
                            act1.ACT1_RELEASE_RULE_SECONDARY,
                        ),
                    ],
                    completion_predicate_digest=act1.ACT1_COMPLETION_PREDICATE,
                    dispute_policy_digest=act1.ACT1_DISPUTE_POLICY,
                    bond_ref=None,
                ),
                app_terms=AppTermsObject(app_schema_cid=schema.app_schema_cid, body=body),
            ),
            idempotency_key="fresh-terms",
        )
        requested = host.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.PUBLISH, ActionKind.QUOTE_OFFER],
                recipient_rules=["sam", "maya"],
                purpose_rules=["app:draft"],
                data_scope=["action:unspecified"],
                per_asset_limits=[AssetLimitView(asset_id=act1.FIXTURE_ASSET_ID, max_amount="0")],
                window_epochs="720",
                expires_at="720",
            ),
            idempotency_key="host-mandate",
        )
        provider.approve_mandate_request(requested.approval.approval_request_digest)
        host.submit_draft(_draft(ActionKind.PUBLISH, "prop-pub", pinned.term_cid), idempotency_key="adv-pub")
        if quote:
            host.submit_draft(
                _draft(ActionKind.QUOTE_OFFER, "prop-quote", pinned.term_cid),
                idempotency_key="adv-quote",
            )
        assert pinned.all_in_total.amount_display == _LOCKED
        assert pinned.term_cid == act1.ACT1_TERM_CID


def _approve(stub: object, client: TestClient) -> None:
    page = client.get("/mandate")
    asked = _post(client, "/mandate", page.text)
    assert asked.status_code == 200
    assert "Approval requested" in asked.text
    stub.approve_mandate_request()


def test_fresh_mandate_page_is_an_empty_state() -> None:
    """A fresh node has no mandate. The page says so and shows no amounts."""
    stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    port, _recorder = _bind(stub)
    with TestClient(create_app(port, _settings(stub.token))) as client:
        page = client.get("/mandate")
    assert page.status_code == 200
    assert "No mandate yet" in page.text
    assert "Request mandate" in page.text
    assert "data-wwaa-amount" not in page.text
    assert "600.000000" not in page.text
    assert "0.000000" not in page.text
    assert "AI training" not in page.text
    port.close()


def test_fresh_mandate_request_matches_the_pinned_shape() -> None:
    """One selected provider gets the booking mandate. The publisher receives no authority."""
    stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    port, recorder = _bind(stub)
    with AgentClient(_NODE, stub.token, transport=stub.transport()) as side:
        peers = [peer.account_id for peer in side.list_peers().peers]
        assert side.get_principal().watermark == "1"
    assert peers == ["alex", "maya"]
    assert act1.FIXTURE_ASSET_ID == ASSET_ID
    with TestClient(create_app(port, _settings(stub.token))) as client:
        page = client.get("/mandate")
        asked = _post(client, "/mandate", page.text)
    assert asked.status_code == 200
    assert _mandate_body(recorder) == {
        "allowed_actions": ["DISCOVER", "QUOTE_ACCEPT", "PAY_HOLD", "OBSERVE"],
        "budget_authority_id": None,
        "data_scope": ["action:unspecified"],
        "expires_at": "169",
        "fee_limits": [],
        "per_action_limits": [],
        "per_asset_limits": [{"asset_id": ASSET_ID, "max_amount": "600000000"}],
        "purpose_rules": [
            "action:discover",
            "action:quote_accept",
            "action:pay_hold",
            "action:observe",
        ],
        "recipient_rules": ["alex"],
        "window_epochs": "168",
    }
    port.close()


def test_approved_mandate_shows_the_node_limit_and_denies_ai_training() -> None:
    """After the stub records the approval, the page shows the node's limit line."""
    stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    port, _recorder = _bind(stub)
    with TestClient(create_app(port, _settings(stub.token))) as client:
        _approve(stub, client)
        page = client.get("/mandate")
    with AgentClient(_NODE, stub.token, transport=stub.transport()) as side:
        shown = side.get_principal().budgets[0].limit_amount_display
    assert shown == _LIMIT
    assert "Limit 600.000000" in _visible(page.text)
    assert f'data-wwaa-amount="{shown}"' in page.text
    assert "AI training denied" in page.text
    assert "AI training permitted" not in page.text
    port.close()


def test_search_without_a_mandate_is_a_conflict_page() -> None:
    """Discovery is refused until a mandate exists. The page is 409, not 503."""
    stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    port, recorder = _bind(stub)
    with TestClient(create_app(port, _settings(stub.token))) as client:
        search = client.get("/search")
        denied = _post(client, "/search", search.text, region="metro:central")
    assert denied.status_code == 409
    assert "Request a mandate first" in denied.text
    assert _bodies(recorder, "DISCOVER") == []
    port.close()


def test_discover_once_per_recipient_and_the_card_uses_the_terms_preview() -> None:
    """Only the chosen provider receives a region. The total waits for a quote."""
    stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    _publish(stub, quote=False)
    port, recorder = _bind(stub)
    title = act1.ACT1_DEFAULT_APP_TERMS["body"]["title"]
    region = act1.ACT1_DEFAULT_APP_TERMS["body"]["region_coarse"]
    with TestClient(create_app(port, _settings(stub.token))) as client:
        _approve(stub, client)
        search = client.get("/search")
        form_key = _field(search.text, "idempotency_key")
        found = _post(client, "/search", search.text, region=region)
    assert found.status_code == 200
    discovers = _bodies(recorder, "DISCOVER")
    assert [body["recipient_authority_id"] for body, _key in discovers] == ["alex"]
    assert [key for _body, key in discovers] == [form_key + ":alex"]
    for body, _key in discovers:
        params = body["proposed_params"]
        assert isinstance(params, dict)
        assert params.get("term_cid") is None
        wrapped = params["app_terms"]
        assert isinstance(wrapped, dict)
        inner = wrapped["body"]["app_terms"]
        assert inner == {"region": region}
    assert title in found.text
    visible = _visible(found.text)
    assert "Total to be locked" not in visible
    assert _LOCKED not in visible
    assert 'href="/listings/' + _OFFER + '"' in found.text
    port.close()


def test_book_is_offered_only_after_the_quote_is_accepted() -> None:
    """Accept quote confirms first. Ask my agent to book is the next step."""
    stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    _publish(stub, quote=True)
    port, recorder = _bind(stub)
    quote_path = "/quotes/" + _OFFER
    with TestClient(create_app(port, _settings(stub.token))) as client:
        _approve(stub, client)
        quote_page = client.get(quote_path)
        assert quote_page.status_code == 200
        assert "Accept quote" in quote_page.text
        assert "Ask my agent to book" not in quote_page.text
        early = _post(client, quote_path + "/book", quote_page.text)
        assert "TERMS_NOT_PINNED" not in early.text
        assert _bodies(recorder, "PAY_HOLD") == []
        accepted = _post(client, quote_path + "/accept", quote_page.text)
        assert "Decision ALLOW" in accepted.text
        assert "Stage CONFIRMED" in accepted.text
        again = client.get(quote_path)
        assert "Ask my agent to book" in again.text
        assert "Accept quote" not in again.text
        booked = _post(client, quote_path + "/book", again.text)
    assert "TERMS_NOT_PINNED" not in booked.text
    assert "Decision ALLOW" in booked.text
    pays = _bodies(recorder, "PAY_HOLD")
    assert len(pays) == 1
    body, _key = pays[0]
    params = body["proposed_params"]
    assert isinstance(params, dict)
    assert params["term_cid"] == act1.ACT1_TERM_CID
    with AgentClient(_NODE, stub.token, transport=stub.transport()) as side:
        quoted = [
            event
            for event in side.get_events(wait_ms=0, limit=50).events
            if isinstance(event.payload, dict) and event.payload.get("envelope_type") == "commerce.quote"
        ]
    assert len(quoted) == 1
    assert params["in_reply_to"] == quoted[0].episode_id
    accepts = _bodies(recorder, "QUOTE_ACCEPT")
    assert len(accepts) == 1
    assert accepts[0][0]["proposed_params"]["term_cid"] == act1.ACT1_TERM_CID
    port.close()


def test_fixture_accept_then_book_and_the_ready_quote_stays_one_tap() -> None:
    """A ready quote can book immediately. An unaccepted quote accepts first."""
    from dataclasses import replace

    from wwaaa_client.fixture import OFFER_ID

    demo = Settings("127.0.0.1:8081", "", "", "http://testserver")
    ready = FixturePort.at("ready")
    with TestClient(create_app(ready, demo)) as client:
        page = client.get("/quotes/" + OFFER_ID)
    assert "Ask my agent to book" in page.text
    assert "Accept quote" not in page.text

    port = FixturePort.at("ready")
    current = port.world.quotes[OFFER_ID]
    port.world.quotes[OFFER_ID] = replace(current, accepted=False)
    with TestClient(create_app(port, demo)) as client:
        page = client.get("/quotes/" + OFFER_ID)
        assert "Accept quote" in page.text
        assert "Ask my agent to book" not in page.text
        accepted = _post(client, "/quotes/" + OFFER_ID + "/accept", page.text)
        assert "Decision ALLOW" in accepted.text
        assert "Stage CONFIRMED" in accepted.text
        again = client.get("/quotes/" + OFFER_ID)
        assert "Ask my agent to book" in again.text
        booked = _post(client, "/quotes/" + OFFER_ID + "/book", again.text)
    assert "Decision INDETERMINATE" in booked.text
    assert "Sub-state PENDING" in booked.text
    assert "Stage UNKNOWN" in booked.text


def test_fixture_unissued_mandate_is_empty_and_search_conflicts() -> None:
    """World.mandate_issued false is the fixture's empty start, not a funded sample."""
    port = FixturePort.at("ready")
    port.world.mandate_issued = False
    app = create_app(port, Settings("127.0.0.1:8081", "", "", "http://testserver"))
    with TestClient(app) as client:
        page = client.get("/mandate")
        assert page.status_code == 200
        assert "No mandate yet" in page.text
        assert "Request mandate" in page.text
        assert "data-wwaa-amount" not in page.text
        search = client.get("/search")
        denied = _post(client, "/search", search.text, region="lakes")
    assert denied.status_code == 409
    assert "Request a mandate first" in denied.text


def test_separate_booking_mandates_do_not_share_permissions_or_budget() -> None:
    for profile in ("consultation", "portable"):
        stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
        port, recorder = _bind(stub)
        try:
            with TestClient(create_app(port, _settings(stub.token))) as client:
                page = client.get("/mandate")
                result = _post(client, "/mandate", page.text, profile=profile)
                assert "Approval requested" in result.text
                rejected = _post(client, "/mandate", page.text, profile="arbitrary")
                assert rejected.status_code == 422
            body = _mandate_body(recorder)
            assert body.get("budget_authority_id") is None
            assert body["recipient_rules"] == ["alex"]
            if profile == "consultation":
                assert body["fee_limits"] == [{"asset_id": ASSET_ID, "max_amount": "10000000"}]
                assert "DISPUTE_SUBMIT" not in body["allowed_actions"]
            else:
                assert not body.get("fee_limits")
                assert "EXPORT_STATE" in body["allowed_actions"]
                assert body["per_action_limits"] == [
                    {"asset_id": ASSET_ID, "action_kind": "DISPUTE_SUBMIT", "max_amount": "50000000"}
                ]
        finally:
            port.close()


def test_only_a_directory_provider_can_be_named_for_the_booking() -> None:
    stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    port, recorder = _bind(stub)
    with TestClient(create_app(port, _settings(stub.token))) as client:
        page = client.get("/mandate")
        assert _field(page.text, "provider_account") == "alex"
        for account in ("sam", "maya", "missing-provider"):
            rejected = _post(client, "/mandate", page.text, provider_account=account)
            assert rejected.status_code == 409
        assert not any(path == "/agent/v1/mandate-requests" for _, path, _, _ in recorder.calls)
    port.close()


def test_legacy_broad_mandate_cannot_broadcast_a_search() -> None:
    stub = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    port, recorder = _bind(stub)
    with TestClient(create_app(port, _settings(stub.token))) as client:
        _approve(stub, client)
        stub._mandates[0]["recipient_rules"] = ["alex", "maya"]
        response = _post(client, "/search", client.get("/search").text, region="lakes")
        assert response.status_code == 409 and "naming one provider" in response.text
        assert not _bodies(recorder, "DISCOVER")
    port.close()
