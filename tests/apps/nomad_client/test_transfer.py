"""Exercise the transfer forms through the SDK with the receiving node initially unmandated."""

from __future__ import annotations

import base64
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from nomad_client import create_app
from nomad_client.app import DEFAULT_PUBLIC_ORIGIN

from tests.apps.nomad_client.conftest import extract_csrf_and_op_key
from tests.apps.nomad_client.test_sdk_node_mode import RecordingTransport, _port, _prepare_unknown, _submit
from tests.stubnode import act1, build_act1_stub_node

pytestmark = pytest.mark.apps


class TransferTransport(RecordingTransport):
    """Add an imported frozen slice and the two permitted drafts to the existing node stub."""

    imported = False
    approved = False

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/bundles/import-requests"):
            self.imported = True
        if self.imported and path.endswith("/drafts"):
            body = json.loads(request.content)
            self.requests.append(("POST", path, body))
            return httpx.Response(200, json={
                "operation_id": "followup", "original_operation_id": "followup",
                "proposal_id": body["proposal_id"], "decision": "ALLOW", "stage": "CONFIRMED",
                "reason_codes": [], "signer_invoked": True, "term_cid": act1.ACT1_TERM_CID,
            })
        response = super().handle_request(request)
        if self.imported and path.endswith("/principal"):
            principal = response.json()
            mandate = act1.act1_mandate_summary()
            mandate.update(
                allowed_actions=["OBSERVE", "DISPUTE_SUBMIT"],
                purpose_rules=["action:observe", "action:dispute_submit"],
                recipient_rules=["alex"], data_scope=["action:unspecified"],
            )
            principal["mandates"] = [mandate] if self.approved else []
            return httpx.Response(200, json=principal)
        if self.imported and path.endswith("/holds"):
            data = response.json()
            data["holds"] = [{
                "hold_id": "h4", "term_cid": act1.ACT1_TERM_CID, "asset_id": act1.FIXTURE_ASSET_ID,
                "exponent": 6, "max_hold_epochs": "96", "state": "FROZEN",
                "principal_amount": "400000000", "principal_amount_display": "400.000000 KNC",
                "carry_amount": "1000", "carry_amount_display": "0.001000 KNC",
                "locked_amount": "400001000", "locked_amount_display": "400.001000 KNC",
                "live_amount": "400000000", "live_amount_display": "400.000000 KNC",
                "frozen_slices": [{
                    "slice_id": "slice-4", "hold_id": "h4", "asset_id": act1.FIXTURE_ASSET_ID,
                    "amount": "50000000", "amount_display": "50.000000 KNC",
                }],
            }]
            return httpx.Response(200, json=data)
        return response


def test_resume_after_upload_reconciles_once_and_requests_only_remaining_actions():
    stub = build_act1_stub_node(simulate_lost_ack=True)
    transport = TransferTransport(stub)
    port = _port(stub, transport)
    original = _prepare_unknown(port)
    transport.requests.clear()
    with TestClient(create_app(port)) as client:
        csrf, key = extract_csrf_and_op_key(client.get("/import").text)
        raw = b'{"items":["' + b"a" * (1024 * 1024) + b'"]}'
        uploaded = client.post(
            "/import", headers={"Origin": DEFAULT_PUBLIC_ORIGIN},
            data={"csrf_token": csrf, "operation_key": key},
            files={"bundle_file": ("stay.json", raw, "application/json")},
        )
        assert uploaded.status_code == 200
        assert f"/operations/{original}/reconcile" in uploaded.text
        sent = next(b for _, path, b in transport.requests if path.endswith("/bundles/import-requests"))
        assert base64.b64decode(sent["bundle_b64"]) == raw
        result = _submit(client, "/stay", f"/operations/{original}/reconcile")
        assert result.status_code == 200 and "CONFIRMED" in result.text
        requested = _submit(client, "/mandate", "/mandate/request")
        assert requested.status_code == 200 and "Handoff ready" in requested.text
        mandate = next(b for _, path, b in transport.requests if path.endswith("/mandate-requests"))
        assert mandate["allowed_actions"] == ["OBSERVE", "DISPUTE_SUBMIT"]
        assert mandate["recipient_rules"] == ["alex"]
        assert mandate.get("budget_authority_id") is None
        assert mandate["per_asset_limits"][0]["max_amount"] == "600000000"
        assert mandate["per_action_limits"][0]["max_amount"] == "50000000"
        transport.approved = True
        assert _submit(client, "/stay/checkout", "/stay/checkout").status_code == 200
        fields = {"dispute_id": "slice-4", "term_cid": act1.ACT1_TERM_CID, "hold_id": "h4"}
        route = "/stay/dispute"
        assert _submit(client, route, route + "/accept", {**fields, "hold_id": "other"}).status_code == 409
        assert _submit(client, route, route + "/accept", fields).status_code == 200
        submitted = [b for _, path, b in transport.requests if path.endswith("/drafts")]
        assert [d["action_kind"] for d in submitted] == ["OBSERVE", "DISPUTE_SUBMIT"]
        for draft in submitted:
            assert draft["purpose"] == "action:" + draft["action_kind"].lower()
            assert draft["data_scope"] == ["action:unspecified"]
            assert draft["recipient_authority_id"] == "alex"
            assert draft["proposed_params"].get("app_terms") is None
            assert draft["proposed_params"]["term_cid"] == act1.ACT1_TERM_CID
        reply = submitted[-1]["proposed_params"]
        assert (reply["in_reply_to"], reply["amount"], reply["hold_id"]) == (act1.ACT1_TERM_CID, "50000000", "h4")
