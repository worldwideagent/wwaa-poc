"""Inspector pages driven through the real in-process sequencer and validators."""

from __future__ import annotations

from conftest import FakeNode
from fastapi.testclient import TestClient
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.inspector import VerificationAnchors, create_app
from wwaa_services.ledger_node.core import InProcessLedger


def test_ledger_pages_use_real_finalized_journal_and_block(live_ledger: InProcessLedger) -> None:
    anchors = VerificationAnchors.from_genesis(live_ledger.genesis)
    app = create_app(live_ledger.client, {"node-a": FakeNode()}, anchors=anchors)
    with TestClient(app) as client:
        verify = client.get("/blocks/0/verify")
        assert verify.status_code == 200, verify.text
        assert "PASS · checkpoint and chain link verified" in verify.text
        assert "valid distinct votes; threshold 2" in verify.text
        assert "test-128f" in verify.text
        assert live_ledger.genesis.digest_text in verify.text
        assert live_ledger.genesis.validators.validator_set_digest in verify.text

        tampered = client.get("/blocks/0/verify?tampered=true")
        assert tampered.status_code == 200
        assert "FAIL · at least one named check failed" in tampered.text
        assert "validator signatures and quorum" in tampered.text
        assert "cryptographic signature verification failed" in tampered.text

        for path in ("/ledger/accounts", "/ledger/journal"):
            response = client.get(path)
            assert response.status_code == 200, response.text
            assert "SUM TO ZERO · PASS" in response.text
            assert live_ledger.genesis.digest_text in response.text
            assert live_ledger.genesis.validators.validator_set_digest in response.text

        blocks = client.get("/blocks/0")
        assert blocks.status_code == 200
        assert "test-128f" in blocks.text
        assert SigningProfile.TEST_128F.suite_id in blocks.text
