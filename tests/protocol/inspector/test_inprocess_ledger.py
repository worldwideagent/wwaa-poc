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
        assert "3 valid distinct votes; threshold 2" in verify.text
        assert "test-128f" in verify.text
        assert live_ledger.genesis.digest_text in verify.text
        assert live_ledger.genesis.validators.validator_set_digest in verify.text

        tampered = client.get("/blocks/0/verify?tampered=true")
        assert tampered.status_code == 200
        assert "FAIL · at least one named check failed" in tampered.text
        assert "checkpoint body digest" in tampered.text
        assert "declared body_digest does not match recomputed checkpoint body digest" in tampered.text

        rejected = client.get("/blocks/0/verify?tampered=true&mode=vote")
        assert rejected.status_code == 200
        assert "PASS · checkpoint and chain link verified" in rejected.text
        assert "2 valid distinct votes; threshold 2" in rejected.text
        assert "1 vote rejected: validator-" in rejected.text
        assert "cryptographic signature verification failed" in rejected.text
        name = rejected.text.split("1 vote rejected:", 1)[1].split(",", 1)[0].strip()
        still_final = (
            "Still final: 2 of 3 valid votes meet the threshold of 2; "
            f"the corrupted vote from {name} was rejected."
        )
        result = rejected.text.split('id="verify-result"', 1)[1].split("</section>", 1)[0]
        assert still_final in result
        assert result.index(still_final) < result.index("PASS · checkpoint and chain link verified")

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
