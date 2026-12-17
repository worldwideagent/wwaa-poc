"""Real public-key verification and in-memory tamper detection."""

from __future__ import annotations

from conftest import FakeLedger, FakeNode, ProtocolState
from fastapi.testclient import TestClient
from wwaa_services.inspector import create_app


def test_block_view_reverifies_real_signatures_and_chain_link(client: TestClient) -> None:
    response = client.get("/blocks/1")
    assert response.status_code == 200
    assert "VERIFIED" in response.text
    assert "validator signatures and quorum: PASS" in response.text
    assert "previous checkpoint chain link: PASS" in response.text
    assert "slh-dsa-shake-128f" in response.text
    assert "17088 bytes" in response.text
    assert "test-128f" in response.text
    assert "Threshold" in response.text
    assert "validator-1" in response.text


def test_verify_view_passes_on_real_block(client: TestClient) -> None:
    response = client.get("/blocks/1/verify")
    assert response.status_code == 200
    assert "PASS · checkpoint and chain link verified" in response.text
    assert "2 valid distinct votes; threshold 2" in response.text


def test_tampered_copy_fails_and_names_cryptographic_check(client: TestClient) -> None:
    response = client.get("/blocks/1/verify?tampered=true")
    assert response.status_code == 200
    assert "Verify a tampered copy" in response.text
    assert "FAIL · at least one named check failed" in response.text
    assert "validator signatures and quorum" in response.text
    assert "cryptographic signature verification failed" in response.text
    assert "previous checkpoint chain link" in response.text


def test_missing_public_anchors_fail_closed(
    protocol_state: ProtocolState,
    ledger: FakeLedger,
    node: FakeNode,
) -> None:
    app = create_app(
        ledger,
        {"node-a": node},
        genesis_path="/tmp/no-public-anchors.json",
    )
    with TestClient(app) as client:
        response = client.get("/blocks/1/verify")
        assert response.status_code == 200
        assert "INDETERMINATE: public genesis anchors are unavailable" in response.text
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["status"] == "degraded"
