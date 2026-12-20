"""The inspector explains a stopped writer only after a verified cold transfer."""

from __future__ import annotations

from typing import Any, NoReturn

import pytest
from conftest import D1, D2, FakeNode, KeyMaterial, new_ledger
from fastapi.testclient import TestClient
from wwaa_core.canonical import dumps, format_hex
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import sign
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import prepare_signed_context
from wwaa_services.inspector import VerificationAnchors, create_app
from wwaa_services.ledger_node.contract import PolicyUpdateRequest
from wwaa_services.ledger_node.core import InProcessLedger


class StoppedNode(FakeNode):
    def _unreachable(self, **kwargs: Any) -> NoReturn:
        raise ConnectionRefusedError

    get_inspect_flow = get_inspect_spine = get_inspect_effects = get_inspect_hooks = _unreachable


def _client(ledger: InProcessLedger) -> TestClient:
    nodes = {"sam-node": StoppedNode(), "nomad-node": FakeNode()}
    return TestClient(create_app(ledger.client, nodes, anchors=VerificationAnchors.from_genesis(ledger.genesis)))


ROUTES = ("/flow/sam-node", "/spine/sam-node", "/effects")


def test_ordinary_outage(live_ledger: InProcessLedger) -> None:
    with _client(live_ledger) as client:
        for path in ROUTES:
            response = client.get(path)
            assert response.status_code == 503
            assert "Former writer" not in response.text


def test_retired_routes(key_material: KeyMaterial, monkeypatch: pytest.MonkeyPatch) -> None:
    with new_ledger(key_material) as ledger:
        genesis = ledger.genesis
        old = genesis.account("sam")
        target = genesis.runtimes["nomad"]
        body = {
            "schema": "wwaa-poc/client.rebind/1", "account_id": "sam",
            "expected_policy_epoch": "1", "policy_epoch": "2", "predecessor_update_digest": None,
            "new_delegate_key_id": target.delegate_key_id, "target_kem_key_id": target.kem_key.key_id,
            "writer_fence": D1, "unresolved_effects_digest": digest_text(digest(tag_for("ledger.transaction"), dumps([]))),
        }
        material = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128S, execution_domain_digest=genesis.ledger.execution_domain_digest,
            account_id="sam", policy_epoch=1, authority_id="sam", audience=genesis.ledger.issuer,
            operation_id="inspector-transfer", nonce=b"x" * 16, not_before=0, expires_at=100,
            keyset_commitment=old.keyset_commitment, payload_type="client.rebind", payload=body,
            writer_fence=D1, purpose=SignPurpose.POLICY_UPDATE.value,
        )
        sig = sign(SUITE_SLH_DSA_128S, key_material.cold_keypairs["sam"].secret_key, material.canonical_bytes)
        signature = {
            "schema": "wwaa-poc/signature.block/1", "alg": SUITE_SLH_DSA_128S,
            "key_id": old.cold_root_key.key_id, "sig": format_hex(sig), "ctx": material.context,
        }
        result = ledger.client.submit_policy_update(
            PolicyUpdateRequest(record_type="client.rebind", body=body, signature=signature, wait_ms=0),
            idempotency_key="inspector-transfer",
        )
        assert result.status == "FINAL"
        status = ledger.client.get_account_status("sam")
        with _client(ledger) as client:
            for path in ROUTES:
                response = client.get(path)
                assert response.status_code == 200, response.text
                assert "sam-node · Former writer" in response.text
                assert "Its local records and counters are unavailable" in response.text
                assert 'href="/flow/nomad-node"' in response.text
                if path == "/effects":
                    assert "active_state.summary" in response.text
            assert client.get("/flow/missing").status_code == 404

            def malformed(**kwargs: Any) -> NoReturn:
                raise ValueError("invalid flow")

            with monkeypatch.context() as patch:
                patch.setattr(client.app.state.nodes["sam-node"], "get_inspect_flow", malformed)
                assert client.get("/flow/sam-node").status_code == 503

            forged = status.model_copy(deep=True)
            attestation = forged.active_rebind["att"][0]
            attestation["sig"] = format_hex(bytes([sig[0] ^ 1]) + sig[1:])
            for invalid in (
                forged,
                status.model_copy(update={"active_writer_fence": D2}),
                status.model_copy(update={"checkpoint_digest": D2}),
            ):
                monkeypatch.setattr(client.app.state.ledger, "get_account_status", lambda account_id, row=invalid: row)
                assert client.get("/flow/sam-node").status_code == 503
