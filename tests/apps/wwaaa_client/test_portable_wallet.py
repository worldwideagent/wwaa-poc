"""The original wallet's dispute and explicit, owner-approved export."""

import base64
from copy import deepcopy

import httpx
from fastapi.testclient import TestClient
from test_forms import _field, _post
from test_fresh_act1 import _publish
from test_node import RecordingTransport, _json_bodies, _settings
from wwaaa_client.app import create_app
from wwaaa_client.sdk_port import SdkLocalAgentPort

from tests.stubnode import act1, build_act1_stub_node

TARGET = {"node_id": "nomad-node", "delegate_key_id": act1.fixture_digest(82)}


def test_two_offers_on_one_topic_keep_separate_terms_and_ignore_repeat_deliveries() -> None:
    stub = build_act1_stub_node(start_mode="fresh")
    _publish(stub, quote=False)
    term = act1.fixture_digest(83)
    pinned = deepcopy(stub._terms[act1.ACT1_TERM_CID])
    pinned["term_cid"] = term
    pinned["app_terms"]["body"]["title"] = "Flexible stay"
    for index in range(2):
        stub.receive_advert(
            sender_account_id="alex", purpose="app:draft", term_cid=term, pinned_row=pinned,
            terms_record=pinned["protocol_terms"], operation_id=f"op-{index}",
        )
    recorder = RecordingTransport(stub.transport())
    port = SdkLocalAgentPort("http://sam-node:7100", stub.token, transport=recorder)
    try:
        first, second = port.offers()
        assert first.offer_id != second.offer_id and first.term_cid != second.term_cid
        assert second.title == "Flexible stay" and second.term_cid == term
        # One feed and one read per distinct term, even across duplicate adverts.
        # A second request must read the node again so it can see a new quote.
        for _ in range(2):
            recorder.calls.clear()
            rows = port.quoted_offers(region=first.region_label)
            assert [offer for offer, _quote in rows] == [first, second]
            assert all(quote is not None and quote.waiting for _offer, quote in rows)
            paths = [path.partition("?")[0] for _method, path, _body in recorder.calls]
            assert paths.count("/agent/v1/spine/query") == 1
            assert paths.count("/agent/v1/events") == 1
            assert paths.count("/agent/v1/terms/" + first.term_cid) == 1
            assert paths.count("/agent/v1/terms/" + second.term_cid) == 1
    finally:
        port.close()


def _wallet(*, reject_export=False):
    stub = build_act1_stub_node()
    mandate = stub._mandates[0]
    mandate["allowed_actions"].extend(["DISPUTE_SUBMIT", "EXPORT_STATE"])
    mandate["recipient_rules"] = ["alex"]
    mandate["per_action_limits"] = [{
        "action_kind": "DISPUTE_SUBMIT", "asset_id": act1.FIXTURE_ASSET_ID,
        "max_amount": "50000000", "max_amount_display": act1.format_stub_display("50000000"),
    }]
    hold = stub._open_act1_holds_list(act1.ACT1_TERM_CID)[0]
    hold["hold_id"] = "h4"
    stub._holds = [hold]
    source = stub.transport()

    def with_destination(request: httpx.Request) -> httpx.Response:
        if reject_export and request.url.path == "/agent/v1/bundles/export-requests":
            return httpx.Response(400, json={
                "code": "SCHEMA_INVALID", "detail": "private diagnostic " + stub.token,
            })
        response = source.handle_request(request)
        if request.url.path == "/agent/v1/principal":
            return httpx.Response(200, json={**response.json(), "transfer_targets": [TARGET]})
        return response

    recorder = RecordingTransport(httpx.MockTransport(with_destination))
    port = SdkLocalAgentPort("http://sam-node:7100", stub.token, transport=recorder)
    return stub, recorder, TestClient(create_app(port, _settings(stub.token)))


def _freeze(stub) -> None:
    stub._holds[0]["frozen_slices"] = [{
        "hold_id": "h4", "slice_id": "slice-1", "asset_id": act1.FIXTURE_ASSET_ID,
        "amount": "50000000", "amount_display": act1.format_stub_display("50000000"),
    }]


def test_dispute_is_bound_to_the_portable_mandate_and_active_hold() -> None:
    stub, recorder, client = _wallet()
    page = client.get("/wallet").text
    assert "Dispute part of the stay" in page and "Request wallet export" not in page
    assert "/mandates/0/per_action_limits/0/max_amount_display" in page
    assert client.post("/wallet/dispute").status_code == 403
    assert _post(client, "/wallet/dispute", page, term_cid="old").status_code == 409
    result = _post(
        client, "/wallet/dispute", page, term_cid=_field(page, "term_cid"), amount="1", hold_id="h1",
    )
    assert result.status_code == 200 and "Dispute submitted" in result.text
    draft, = [body for body in _json_bodies(recorder) if "action_kind" in body]
    assert draft["action_kind"] == "DISPUTE_SUBMIT"
    assert draft["purpose"] == "action:dispute_submit" and draft["data_scope"] == ["action:unspecified"]
    assert draft["recipient_authority_id"] == "alex"
    params = draft["proposed_params"]
    assert params["amount"] == "50000000" and params["hold_id"] == "h4"
    assert params["term_cid"] == act1.ACT1_TERM_CID and not params.get("in_reply_to")
    _freeze(stub)
    assert _post(client, "/wallet/dispute", page, term_cid=act1.ACT1_TERM_CID).status_code == 409


def test_destination_is_pinned_and_only_explicit_download_reads_the_bundle() -> None:
    stub, recorder, client = _wallet()
    _freeze(stub)
    page = client.get("/wallet").text
    assert "Request wallet export" in page and "Dispute part of the stay" not in page
    assert "/holds/0/frozen_slices/0/amount_display" in page
    term = _field(page, "term_cid")
    assert _post(client, "/wallet/export", page, term_cid=term, target_node_id="other").status_code == 409
    result = _post(
        client, "/wallet/export", page, term_cid=term,
        target_node_id=_field(page, "target_node_id"), target_delegate_key_id="forged",
    )
    assert result.status_code == 200 and "Owner approval hand-off" in result.text
    request, = [row for row in _json_bodies(recorder) if "target_node_id" in row]
    assert request["target_delegate_key_id"] == TARGET["delegate_key_id"]
    bid = _field(result.text, "bundle_id")
    assert "Download approved bundle" in client.get("/wallet").text
    fields = {"csrf": _field(result.text, "csrf"), "bundle_id": bid}
    assert client.post("/wallet/download", data={**fields, "bundle_id": "other"}).status_code == 409
    assert not any(path.startswith("/agent/v1/bundles/") for method, path, _ in recorder.calls if method == "GET")
    pending = client.post("/wallet/download", data=fields)
    assert "NEEDS_APPROVAL" in pending.text and "content-disposition" not in pending.headers
    raw = b'{"opaque":"preserve exactly"}'
    stub._bundles[bid].update(status="READY", bundle_b64=base64.b64encode(raw).decode("ascii"))
    downloaded = client.post("/wallet/download", data=fields)
    assert downloaded.content == raw and downloaded.headers["cache-control"] == "no-store"
    assert 'filename="wwaa-bundle.json"' in downloaded.headers["content-disposition"]
    assert recorder.calls[-1][:2] == ("GET", f"/agent/v1/bundles/{bid}")


def test_rejected_export_shows_safe_400_and_returns_to_wallet_without_retrying() -> None:
    stub, recorder, client = _wallet(reject_export=True)
    _freeze(stub)
    page = client.get("/wallet").text
    result = _post(
        client, "/wallet/export", page, term_cid=_field(page, "term_cid"),
        target_node_id=_field(page, "target_node_id"),
    )
    assert result.status_code == 400 and "SCHEMA_INVALID" in result.text
    assert "private diagnostic" not in result.text and stub.token not in result.text
    assert 'href="/wallet">Try again' in result.text and 'href="/wallet/export"' not in result.text
    assert "Owner approval hand-off" not in result.text
    refreshed = client.get("/wallet")
    assert "Request wallet export" in refreshed.text and "Download approved bundle" not in refreshed.text
    assert sum(path == "/agent/v1/bundles/export-requests" for _, path, _ in recorder.calls) == 1
