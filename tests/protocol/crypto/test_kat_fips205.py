"""Known-answer tests for FIPS 205 SLH-DSA signature verification.

Loads ``protocol/schemas/vectors/fips205_sigver.v1.json`` when present (that
vector file is vendored by package Y1). Skips with a clear reason when absent.
Each vector is verified with its own ``context`` through the internal
``_verify_with_context`` helper rather than the project's ``SIGNING_CONTEXT``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.crypto_pq import (
    SIGNING_CONTEXT,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.crypto_pq.public import _verify_with_context
from wwaa_core.crypto_pq.secret import KeyPair, sign

REPO_ROOT = Path(__file__).resolve().parents[3]
VECTORS_PATH = REPO_ROOT / "protocol" / "schemas" / "vectors" / "fips205_sigver.v1.json"

PARAM_SET_TO_SUITE: dict[str, str] = {
    "SLH-DSA-SHAKE-128s": SUITE_SLH_DSA_128S,
    "SLH-DSA-SHAKE-128f": SUITE_SLH_DSA_128F,
}


def run_kat_cases(cases: list[dict[str, Any]]) -> None:
    """Verify every case in a FIPS 205 sigVer vector list against its expected outcome."""
    assert len(cases) > 0
    seen_true = False
    seen_false = False

    for case in cases:
        case_id = case["id"]
        param_set = case["parameter_set"]
        assert param_set in PARAM_SET_TO_SUITE, (
            f"unexpected parameter_set {param_set!r} in case {case_id}"
        )
        suite_id = PARAM_SET_TO_SUITE[param_set]

        pk = bytes.fromhex(case["pk"])
        message = bytes.fromhex(case["message"])
        context = bytes.fromhex(case["context"])
        signature = bytes.fromhex(case["signature"])
        expected = case["expected"]
        assert isinstance(expected, bool), f"non-bool expected in case {case_id}"

        got = _verify_with_context(suite_id, pk, message, signature, context)
        assert got is expected, (
            f"FIPS 205 KAT mismatch for case {case_id} ({param_set}, "
            f"reason={case.get('reason')!r}): got {got}, expected {expected}"
        )
        if expected:
            seen_true = True
        else:
            seen_false = True

    assert seen_true, "KAT suite must include at least one positive vector"
    assert seen_false, "KAT suite must include at least one negative vector"


@pytest.mark.kat
@pytest.mark.crypto
def test_fips205_sigver_known_answer_vectors() -> None:
    if not VECTORS_PATH.exists():
        pytest.skip(
            f"FIPS 205 KAT vector file {VECTORS_PATH.relative_to(REPO_ROOT)} is not present yet "
            "(vendored by work package Y1)"
        )

    payload = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert "cases" in payload and isinstance(payload["cases"], list)
    run_kat_cases(payload["cases"])


@pytest.mark.kat
@pytest.mark.crypto
def test_kat_runner_uses_case_context_not_project_context(kp_128f: KeyPair) -> None:
    """Exercise the KAT runner on real 128f vectors, proving case['context'] is honoured."""
    msg = b"fips205-kat-runner-probe"
    sig = sign(SUITE_SLH_DSA_128F, kp_128f.secret_key, msg)

    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x80

    # Because ``sig`` is valid under SIGNING_CONTEXT, the two non-matching-context
    # cases below would falsely return True if run_kat_cases ignored case['context'].
    synthetic_cases = [
        {
            "id": "synthetic-128f-matching-ctx-pass",
            "parameter_set": "SLH-DSA-SHAKE-128f",
            "pk": kp_128f.public_key.hex(),
            "message": msg.hex(),
            "context": SIGNING_CONTEXT.hex(),
            "signature": sig.hex(),
            "expected": True,
            "reason": "valid signature with matching context",
        },
        {
            "id": "synthetic-128f-empty-ctx-fail",
            "parameter_set": "SLH-DSA-SHAKE-128f",
            "pk": kp_128f.public_key.hex(),
            "message": msg.hex(),
            "context": b"".hex(),
            "signature": sig.hex(),
            "expected": False,
            "reason": "empty case context must not match SIGNING_CONTEXT",
        },
        {
            "id": "synthetic-128f-other-ctx-fail",
            "parameter_set": "SLH-DSA-SHAKE-128f",
            "pk": kp_128f.public_key.hex(),
            "message": msg.hex(),
            "context": b"other-vector-context".hex(),
            "signature": sig.hex(),
            "expected": False,
            "reason": "non-matching case context must fail",
        },
        {
            "id": "synthetic-128f-corrupted-sig-fail",
            "parameter_set": "SLH-DSA-SHAKE-128f",
            "pk": kp_128f.public_key.hex(),
            "message": msg.hex(),
            "context": SIGNING_CONTEXT.hex(),
            "signature": bytes(bad_sig).hex(),
            "expected": False,
            "reason": "corrupted signature byte must fail",
        },
    ]
    run_kat_cases(synthetic_cases)
