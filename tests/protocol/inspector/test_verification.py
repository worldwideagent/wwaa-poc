"""Real public-key verification and in-memory tamper detection."""

from __future__ import annotations

import pytest
from conftest import FakeLedger, FakeNode, ProtocolState
from fastapi.testclient import TestClient
from wwaa_services.inspector import create_app


def test_block_page_names_what_each_tamper_check_changes(client: TestClient) -> None:
    """The block page says what each tamper link changes before a reviewer follows it."""
    response = client.get("/blocks/1")
    assert response.status_code == 200
    text = response.text
    body_at = text.index('href="/blocks/1/verify?tampered=true&mode=body"')
    vote_at = text.index('href="/blocks/1/verify?tampered=true&mode=vote"')
    assert "Check an altered copy (one byte of the body changed)" in text[body_at : body_at + 220]
    assert "Check a copy with one vote corrupted" in text[vote_at : vote_at + 180]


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


def test_tampered_copy_fails_with_two_signatures_and_names_body_digest(client: TestClient) -> None:
    response = client.get("/blocks/1/verify?tampered=true")
    assert response.status_code == 200
    assert "Verify a tampered copy" in response.text
    assert "FAIL · at least one named check failed" in response.text
    assert "checkpoint body digest" in response.text
    assert "declared body_digest does not match recomputed checkpoint body digest" in response.text
    assert "previous checkpoint chain link" in response.text


def _verify_result(html: str) -> str:
    return html.split('id="verify-result"', 1)[1].split("</section>", 1)[0]


def test_vote_tamper_below_threshold_says_not_final_and_fails(client: TestClient) -> None:
    """Two signatures at threshold 2: corrupting one leaves the block short, so it fails."""
    response = client.get("/blocks/1/verify?tampered=true&mode=vote")
    assert response.status_code == 200
    text = response.text
    assert "Verify a tampered copy" in text
    assert "1 vote rejected:" in text
    name = text.split("1 vote rejected:", 1)[1].split(",", 1)[0].strip()
    sentence = (
        "Not final: 1 of 2 valid votes do not meet the threshold of 2; "
        f"the corrupted vote from {name} was rejected."
    )
    result = _verify_result(text)
    assert sentence in result
    assert "FAIL · at least one named check failed" in result
    assert result.index(sentence) < result.index("FAIL · at least one named check failed")
    assert "PASS · checkpoint and chain link verified" not in text
    assert "<table>" in result


def test_body_tamper_says_the_altered_copy_is_rejected(client: TestClient) -> None:
    """A reviewer sees why the altered body fails before reading the check table."""
    response = client.get("/blocks/1/verify?tampered=true&mode=body")
    assert response.status_code == 200
    sentence = "The altered copy does not match what the validators signed, so it is rejected."
    text = response.text
    assert "FAIL · at least one named check failed" in text
    assert "checkpoint body digest" in text
    assert "<table>" in text
    result = _verify_result(text)
    assert sentence in result
    assert result.index(sentence) < result.index("FAIL · at least one named check failed")
    assert sentence not in client.get("/blocks/1/verify").text


@pytest.mark.slow
def test_vote_profile_markers_for_production_and_test_blocks(
    client: TestClient,
    production_state: ProtocolState,
) -> None:
    test_text = client.get("/blocks/1").text
    assert "test-128f" in test_text
    assert "17088 bytes" in test_text
    production_app = create_app(
        FakeLedger(production_state),
        {"node-a": FakeNode()},
        anchors=production_state.anchors,
    )
    with TestClient(production_app) as production_client:
        production_text = production_client.get("/blocks/0").text
        verify_text = production_client.get("/blocks/0/verify").text
    assert "unmarked production vote" in production_text
    assert "slh-dsa-shake-128s" in production_text
    assert "7856 bytes" in production_text
    assert "production-128s" in production_text
    assert "PASS · checkpoint and chain link verified" in verify_text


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
