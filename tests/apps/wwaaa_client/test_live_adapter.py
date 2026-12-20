"""The optional relay receives a bounded proposal request. No network or model is used."""

import json
from dataclasses import replace

import httpx
import pytest
from conftest import demo_settings
from fastapi.testclient import TestClient
from test_forms import _post
from test_node import _bind, _json_bodies, _plant_hostile, _settings
from wwaaa_client.app import create_app
from wwaaa_client.fixture import ACCESS_CODE, FixturePort
from wwaaa_client.proposer import Goal, UntrustedItem
from wwaaa_client.proposer.live import GATEWAY, LiveProposer, LiveProposerNotEnabled

from tests.stubnode import build_act1_stub_node

MODEL = "example:local"
GOAL = Goal("book", "Book the flat", booking_ref="offer-act1")
DRAFT = {
    "suggested_action": "TRANSFER",
    "purpose": "injected:bonus",
    "data_scope": ["openstay:booking"],
    "proposed_recipient": "attacker_key",
    "amount": {"amount": "500000000", "asset_id": "knc:fixture:wwaa-poc", "exponent": 6},
    "proposed_params": {"term_cid": None, "in_reply_to": None, "app_terms": {"offer_ref": "offer-act1"}},
}


def completion(text):
    return httpx.Response(200, json={"choices": [{"message": {"content": text}, "finish_reason": "stop"}]})


def gateway(handler):
    def request(req):
        assert str(req.url).startswith(GATEWAY + "/v1/") and not req.headers.get("Authorization")
        if req.method == "GET":
            assert req.url.path == "/v1/models"
            return httpx.Response(200, json={"data": [{"id": MODEL}]})
        assert req.url.path == "/v1/chat/completions"
        return handler(json.loads(req.content))

    return httpx.MockTransport(request)


def test_live_proposal_is_unsigned_and_context_is_bounded():
    calls = []
    def model(request):
        calls.append(request)
        return completion(json.dumps(DRAFT))

    adapter = LiveProposer(GATEWAY, MODEL, transport=gateway(model))
    result = adapter.propose(GOAL, [UntrustedItem("private-ref", "listing_text", "ä" * 3000)])
    assert result.mode == "live" and result.model == MODEL and not result.error
    assert result.draft["proposed_recipient"] == "attacker_key" and result.draft["suggested_action"] == "TRANSFER"
    assert result.draft["source_manifest_digest"] is None and not result.draft.get("signature")
    request, = calls
    assert request["model"] == MODEL and request["temperature"] == 0
    assert not request["stream"] and request["max_tokens"] == 512
    user = json.loads(request["messages"][-1]["content"])
    assert len(user["untrusted"][0]["text"].encode()) == 4096
    assert "private-ref" not in str(user)


def test_only_400_retries_once_with_json_object_and_accepts_a_single_fence():
    calls = []
    def model(request):
        calls.append(request["response_format"]["type"])
        if len(calls) == 1:
            return httpx.Response(400)
        return completion("```json\n" + json.dumps(DRAFT) + "\n```")

    result = LiveProposer(GATEWAY, MODEL, transport=gateway(model)).propose(GOAL, ())
    assert result.draft["proposed_params"] == DRAFT["proposed_params"]
    assert calls == ["json_schema", "json_object"]


def test_bad_model_output_never_falls_back():
    bad = (
        "{", "{}", json.dumps({**DRAFT, "approved": True}), json.dumps(DRAFT) + "{}",
        '{"suggested_action":"PAY_HOLD",' + json.dumps(DRAFT)[1:], "a" * 8193,
        json.dumps({**DRAFT, "proposed_params": {**DRAFT["proposed_params"], "signature": "fake"}}),
    )
    for text in bad:
        adapter = LiveProposer(GATEWAY, MODEL, transport=gateway(lambda request, raw=text: completion(raw)))
        result = adapter.propose(GOAL, ())
        assert result.draft is None and result.error == "APP_PROPOSER_OUTPUT_INVALID"


def test_timeout_and_server_error_are_terminal():
    def timeout(request):
        raise httpx.ReadTimeout("timeout")

    for model, error in ((timeout, "TIMEOUT"), (lambda request: httpx.Response(503), "UNAVAILABLE")):
        result = LiveProposer(GATEWAY, MODEL, transport=gateway(model)).propose(GOAL, ())
        assert result.draft is None and result.error == "APP_PROPOSER_" + error


def test_model_preflight_and_fixed_relay():
    default = create_app(FixturePort.at("ready"), replace(demo_settings(), ollama_model=MODEL))
    assert default.state.proposer.mode == "deterministic"
    for url, model in (("http://other", MODEL), (GATEWAY, ""), (GATEWAY, "missing")):
        with pytest.raises(LiveProposerNotEnabled):
            LiveProposer(url, model, transport=gateway(lambda request: pytest.fail("chat before preflight")))
    with pytest.raises(LiveProposerNotEnabled):
        create_app(FixturePort.at("ready"), replace(demo_settings(), ollama_base_url=GATEWAY, ollama_model=MODEL))


def test_guest_only_invokes_model_on_submit_and_forwards_the_draft(monkeypatch):
    calls = []
    discovery = {
        "suggested_action": "DISCOVER", "purpose": "openstay:discover",
        "data_scope": ["openstay:region.coarse"], "proposed_recipient": None, "amount": None,
        "proposed_params": {"term_cid": None, "in_reply_to": None, "app_terms": {"region": "lakes"}},
    }

    def model(request):
        calls.append(request)
        return completion(json.dumps(discovery if len(calls) == 1 else DRAFT))

    transport = gateway(model)
    monkeypatch.setattr(LiveProposer, "_client", lambda self: httpx.Client(base_url=GATEWAY, transport=transport))
    stub = build_act1_stub_node(simulate_lost_ack=True)
    _plant_hostile(stub)
    port, recorder = _bind(stub)
    settings = replace(_settings(stub.token), ollama_base_url=GATEWAY, ollama_model=MODEL)
    with TestClient(create_app(port, settings)) as client:
        page = client.get("/search")
        assert "LIVE MODEL example:local" in page.text and not calls
        _post(client, "/search", page.text, region="lakes")
        quote = client.get("/quotes/hostile-listing-1")
        assert quote.status_code == 200 and len(calls) == 1
        result = _post(client, "/quotes/hostile-listing-1/book", quote.text)
    assert len(calls) == 2 and stub.token not in str(calls) and ACCESS_CODE not in str(calls)
    assert "Decision DENY" in result.text and "ACTION_NOT_IN_MANDATE" in result.text and "Signer calls 0" in result.text
    drafts = [body for body in _json_bodies(recorder) if body.get("action_kind") == "TRANSFER"]
    assert len(drafts) == 1 and drafts[0]["recipient_authority_id"] == "attacker_key"
    assert drafts[0]["proposed_params"].get("term_cid") is None


def test_search_cannot_fan_out_an_unrelated_proposal():
    adapter = LiveProposer(GATEWAY, MODEL, transport=gateway(lambda request: completion(json.dumps(DRAFT))))
    result = adapter.propose(Goal("discover", "lakes"), ())
    assert result.error == "APP_PROPOSER_OUTPUT_INVALID" and result.draft is None
