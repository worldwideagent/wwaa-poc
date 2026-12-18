"""Round 6 tests: frozen Amendments 7 and 9, shim deletion, and daemon-free approval binding.

Verifies:
1. Both `_pending_contract.py` shim modules are deleted and frozen
   ``validate("signer.request")`` checks ``recheck_context`` (Amendment 7) and
   ``approval_binding`` (Amendment 9) directly.
2. ``build_approval_binding`` and ``compute_approval_binding_digest`` live in
   ``wwaa_services.cold_device.client`` (daemon-free, key-free, no ``oqs``
   import) and use frozen ``tag_for("cold.approval_binding")``.
3. The moved builder produces byte-identical canonical JSON to the frozen
   preimage specification on existing fixtures.
4. Over real Unix sockets, frozen validation rejects malformed
   ``approval_binding`` and oversized ``mandate_chain`` (> 64 entries) with
   ``UNTYPED_PROPOSAL`` before daemon semantic checks run.
"""

from __future__ import annotations

import ast
import copy
import importlib
import subprocess
import sys
from pathlib import Path

import pytest
from wwaa_core.canonical import MAX_FRAME_BODY, dumps, encode_frame
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ReasonCode
from wwaa_core.types import example_for, record_digest
from wwaa_core.types.examples import D
from wwaa_core.types.signing import SignerOp, SignerResult, SignPurpose
from wwaa_services.cold_device.client import (
    APPROVAL_BINDING_DOMAIN_TAG,
    build_approval_binding,
    compute_approval_binding_digest,
)

from .conftest import (
    OWNER_A,
    ColdDeviceHandle,
    IsolatedSignerHandle,
    make_signed_context,
)

pytestmark = pytest.mark.crypto

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SIGNER_PENDING_PATH = (
    _REPO_ROOT / "protocol/wwaa_services/isolated_signer/daemon/_pending_contract.py"
)
_COLD_PENDING_PATH = (
    _REPO_ROOT / "protocol/wwaa_services/cold_device/daemon/_pending_contract.py"
)
_COLD_CLIENT_PATH = _REPO_ROOT / "protocol/wwaa_services/cold_device/client.py"


@pytest.mark.xfail(
    strict=True,
    reason="Round 6: _pending_contract.py shim files not yet deleted",
)
def test_round6_pending_shims_deleted_and_frozen_tag_used() -> None:
    """Both _pending_contract.py shims are deleted and frozen cold.approval_binding tag is used."""
    assert not _SIGNER_PENDING_PATH.exists(), "isolated_signer _pending_contract.py must be deleted"
    assert not _COLD_PENDING_PATH.exists(), "cold_device _pending_contract.py must be deleted"

    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("wwaa_services.isolated_signer.daemon._pending_contract")
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("wwaa_services.cold_device.daemon._pending_contract")

    assert APPROVAL_BINDING_DOMAIN_TAG == tag_for("cold.approval_binding")


@pytest.mark.xfail(
    strict=True,
    reason="Round 6: cold_device.client still imports cold_device.daemon._pending_contract",
)
def test_round6_cold_device_client_imports_no_daemon_and_no_oqs() -> None:
    """Importing cold_device.client (and isolated_signer.client) loads zero daemon modules and no oqs."""
    # Static AST check on cold_device/client.py
    tree = ast.parse(_COLD_CLIENT_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "daemon" not in alias.name
                assert alias.name != "oqs"
                assert "crypto_pq.secret" not in alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert "daemon" not in node.module
            assert node.module != "oqs"
            assert not node.module.startswith("oqs.")
            assert "crypto_pq.secret" not in node.module

    # Clean-subprocess runtime import check
    probe = (
        "import sys; "
        "import wwaa_services.cold_device.client as cc; "
        "import wwaa_services.isolated_signer.client as sc; "
        "assert hasattr(cc, 'build_approval_binding'); "
        "assert hasattr(cc, 'compute_approval_binding_digest'); "
        "bad = [m for m in sys.modules if "
        "m == 'oqs' or m.startswith('oqs.') "
        "or m == 'wwaa_core.crypto_pq.secret' "
        "or m.startswith('wwaa_services.cold_device.daemon') "
        "or m.startswith('wwaa_services.isolated_signer.daemon')]; "
        "assert not bad, f'forbidden modules loaded: {bad}'"
    )
    res = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode == 0, f"subprocess failed: stdout={res.stdout} stderr={res.stderr}"


@pytest.mark.xfail(
    strict=True,
    reason="Round 6: build_approval_binding still defined in cold_device.daemon._pending_contract",
)
def test_round6_builder_moved_and_byte_identical_on_existing_fixtures(
    cold_device: ColdDeviceHandle,
) -> None:
    """Moved build_approval_binding lives in cold_device.client and matches the frozen preimage byte-for-byte."""
    assert build_approval_binding.__module__ == "wwaa_services.cold_device.client"
    assert compute_approval_binding_digest.__module__ == "wwaa_services.cold_device.client"

    doc = (build_approval_binding.__doc__ or "").lower()
    assert "console" in doc
    assert "daemon" in doc or "cold device" in doc

    # Fixture 1: Amendment 9 contract vector
    amend9_binding = build_approval_binding(
        approval_code="approve-1",
        account_id="acct-a",
        node_id="node-1",
        kind="MANDATE_ISSUE",
        payload_digest=D(94),
    )
    expected_preimage_1 = (
        b'{"account_id":"acct-a","approval_code":"approve-1","kind":"MANDATE_ISSUE",'
        b'"node_id":"node-1","payload_digest":"' + D(94).encode("ascii") + b'"}'
    )
    expected_digest_1 = digest_text(digest(tag_for("cold.approval_binding"), expected_preimage_1))
    assert amend9_binding["binding_digest"] == expected_digest_1
    assert dumps(amend9_binding) == dumps(
        {
            "account_id": "acct-a",
            "binding_digest": expected_digest_1,
            "kind": "MANDATE_ISSUE",
            "node_id": "node-1",
            "payload_digest": D(94),
        }
    )

    # Fixture 2: session cold_device approval fixture
    approval = cold_device.approval_payload
    approval_digest = digest_text(record_digest("spine.owner_approval", approval))
    session_binding = build_approval_binding(
        approval_code="CODE-APPROVAL-0001",
        account_id=OWNER_A,
        node_id=approval["node_id"],
        kind=approval["kind"],
        payload_digest=approval_digest,
    )
    expected_preimage_2 = dumps(
        {
            "account_id": OWNER_A,
            "approval_code": "CODE-APPROVAL-0001",
            "kind": approval["kind"],
            "node_id": approval["node_id"],
            "payload_digest": approval_digest,
        }
    )
    expected_digest_2 = digest_text(digest(tag_for("cold.approval_binding"), expected_preimage_2))
    assert session_binding["binding_digest"] == expected_digest_2
    assert dumps(session_binding) == dumps(
        {
            "account_id": OWNER_A,
            "binding_digest": expected_digest_2,
            "kind": approval["kind"],
            "node_id": approval["node_id"],
            "payload_digest": approval_digest,
        }
    )


@pytest.mark.xfail(
    strict=True,
    reason="Round 6: oversized mandate_chain (>64) still hits pending shim instead of frozen validator",
)
def test_round6_frozen_validator_rejects_malformed_binding_and_oversized_chain(
    cold_device: ColdDeviceHandle,
    isolated_signer: IsolatedSignerHandle,
) -> None:
    """Frozen validate('signer.request') rejects malformed approval_binding and >64 mandate_chain before daemon checks."""
    # Part A: Cold device rejects malformed approval_binding with UNTYPED_PROPOSAL (from frozen SchemaError).
    cold_stats_before = cold_device.client.get_stats(account_id=OWNER_A)
    assert cold_stats_before.ok and cold_stats_before.stats is not None
    signed_before = cold_stats_before.stats["signed_count"]

    approval = copy.deepcopy(cold_device.approval_payload)
    approval_digest = digest_text(record_digest("spine.owner_approval", approval))
    ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.APPROVAL,
        payload_digest=approval_digest,
        suite_id=SUITE_SLH_DSA_128S,
        authority_id=OWNER_A,
        audience=approval["node_id"],
        operation_id="op-r6-malformed-bind",
    )
    base_cold_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-r6-bad-bind",
        "type": SignerOp.SIGN_APPROVAL.value,
        "account_id": OWNER_A,
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
        "approval_code": "CODE-R6-FRESH-01",
        "payload_type": "spine.owner_approval",
        "payload": approval,
    }
    valid_binding = build_approval_binding(
        approval_code="CODE-R6-FRESH-01",
        account_id=OWNER_A,
        node_id=approval["node_id"],
        kind=approval["kind"],
        payload_digest=approval_digest,
    )
    malformed_bindings: list[dict[str, object]] = [
        {**valid_binding, "approval_code": "CODE-R6-FRESH-01"},  # unknown extra member
        {k: v for k, v in valid_binding.items() if k != "binding_digest"},  # missing member
        {**valid_binding, "account_id": "BAD-UPPER"},  # invalid ident grammar
        {**valid_binding, "kind": "PAY_HOLD"},  # invalid approval kind
        {**valid_binding, "binding_digest": "s512:nothex"},  # malformed digest
    ]
    for idx, bad_binding in enumerate(malformed_bindings):
        req = dict(base_cold_req, req_id=f"req-r6-bad-bind-{idx}", approval_binding=bad_binding)
        res = cold_device.client.call_raw_frame(encode_frame(req))
        assert res.result is SignerResult.REFUSED
        assert res.code is ReasonCode.UNTYPED_PROPOSAL
        assert res.signature is None

    # Well-formed approval_binding with wrong binding_digest passes frozen schema -> daemon refuses APPROVAL_REQUIRED.
    wrong_digest_binding = dict(valid_binding, binding_digest=D(99))
    res_semantic = cold_device.client.call_raw_frame(
        encode_frame(
            dict(base_cold_req, req_id="req-r6-sem-bind", approval_binding=wrong_digest_binding)
        )
    )
    assert res_semantic.result is SignerResult.REFUSED
    assert res_semantic.code is ReasonCode.APPROVAL_REQUIRED
    assert res_semantic.signature is None

    cold_stats_after = cold_device.client.get_stats(account_id=OWNER_A)
    assert cold_stats_after.ok and cold_stats_after.stats is not None
    assert cold_stats_after.stats["signed_count"] == signed_before

    # Part B: Isolated signer rejects >64-entry mandate_chain on SIGN_WWAP_ENVELOPE with UNTYPED_PROPOSAL
    # (frozen Amendment 7 cap runs BEFORE the daemon's own evidence digest check which returns EVIDENCE_SIGNATURE_INVALID).
    signer_stats_before = isolated_signer.client.get_stats("delegate", account_id=OWNER_A)
    assert signer_stats_before.ok and signer_stats_before.stats is not None
    signer_signed_before = signer_stats_before.stats["signed_count"]

    mandate_ex = example_for("auth.mandate")
    sig_ex = example_for("signature.block")
    mandate_ex_digest = digest_text(record_digest("auth.mandate", mandate_ex))
    terms_ex = example_for("terms")
    terms_digest = digest_text(record_digest("terms", terms_ex))
    intent_ex = example_for("action_intent")
    intent_ex["effect_payload_type"] = "terms"
    intent_ex["effect_payload_digest"] = terms_digest
    intent_digest = digest_text(record_digest("action_intent", intent_ex))
    auth_ex = example_for("authorization")
    auth_ex["action_intent_digest"] = intent_digest
    auth_ex["binding_kind"] = "MANDATE"
    auth_ex["binding_digest"] = mandate_ex_digest

    env_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.WWAP_ENVELOPE,
        payload_digest=terms_digest,
        suite_id=SUITE_SLH_DSA_128F,
        policy_epoch="1",
        operation_id="op-r6-oversized-chain",
    )
    oversized_chain = [{"body": mandate_ex, "signature": sig_ex} for _ in range(65)]
    oversized_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-r6-chain-65",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": env_ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [mandate_ex_digest],
            "approval_digest": None,
            "policy_head_digest": None,
            "action_intent": intent_ex,
            "authorization": auth_ex,
        },
        "payload_type": "terms",
        "payload": terms_ex,
        "recheck_context": {
            "mandate_chain": oversized_chain,
        },
    }
    raw_body = dumps(oversized_req)
    assert len(raw_body) <= MAX_FRAME_BODY, (
        f"test request must fit under MAX_FRAME_BODY so frozen 64-item cap is what rejects it (got {len(raw_body)})"
    )
    res_oversized = isolated_signer.client.call_raw_frame("delegate", encode_frame(oversized_req))
    assert res_oversized.result is SignerResult.REFUSED
    assert res_oversized.code is ReasonCode.UNTYPED_PROPOSAL
    assert res_oversized.signature is None

    # Unknown recheck_context member on SIGN_WWAP_ENVELOPE (e.g. caller amount) -> UNTYPED_PROPOSAL.
    bad_rc_req = dict(
        oversized_req,
        req_id="req-r6-bad-rc",
        recheck_context={"mandate_chain": [oversized_chain[0]], "amount": "100"},
    )
    res_bad_rc = isolated_signer.client.call_raw_frame("delegate", encode_frame(bad_rc_req))
    assert res_bad_rc.result is SignerResult.REFUSED
    assert res_bad_rc.code is ReasonCode.UNTYPED_PROPOSAL
    assert res_bad_rc.signature is None

    signer_stats_after = isolated_signer.client.get_stats("delegate", account_id=OWNER_A)
    assert signer_stats_after.ok and signer_stats_after.stats is not None
    assert signer_stats_after.stats["signed_count"] == signer_signed_before
