"""Tests for wwaa_verify2.slhdsa (clean-room FIPS 205 SLH-DSA verification)."""

from __future__ import annotations

from typing import Any

import pytest
from wwaa_verify2 import slhdsa


@pytest.mark.unit
def test_fips205_table2_parameter_invariants() -> None:
    """Confirm Table 2 parameter values satisfy the FIPS 205 closed-form formulas."""
    for name, expected_sig in (
        ("SLH-DSA-SHAKE-128s", 7856),
        ("SLH-DSA-SHAKE-128f", 17088),
    ):
        p = slhdsa.get_params(name)
        assert slhdsa.get_params(p.wire_id) == p
        assert p.pk_bytes == 2 * p.n == 32
        assert p.h == p.d * p.h_prime
        assert p.w == 16
        assert p.len1 == 32
        assert p.len2 == 3
        assert p.wots_len == 35
        expected_m = (
            ((p.k * p.a + 7) // 8)
            + (((p.h - p.h_prime) + 7) // 8)
            + ((p.h_prime + 7) // 8)
        )
        assert p.m == expected_m
        calc_sig = (1 + p.k * (1 + p.a) + p.h + p.d * p.wots_len) * p.n
        assert p.sig_bytes == calc_sig == expected_sig


@pytest.mark.kat
@pytest.mark.crypto
def test_acvp_fips205_sigver_vectors(fips205_vectors: dict[str, Any]) -> None:
    """Every vendored NIST ACVP FIPS 205 external/pure case matches its expected result."""
    assert fips205_vectors["format"] == "wwaa-poc.fips205-sigver/1"
    cases = fips205_vectors["cases"]
    counts = {"SLH-DSA-SHAKE-128s": 0, "SLH-DSA-SHAKE-128f": 0}
    pass_counts = {"SLH-DSA-SHAKE-128s": 0, "SLH-DSA-SHAKE-128f": 0}

    for case in cases:
        ps = case["parameter_set"]
        counts[ps] += 1
        pk = bytes.fromhex(case["pk"])
        msg = bytes.fromhex(case["message"])
        ctx = bytes.fromhex(case["context"])
        sig = bytes.fromhex(case["signature"])

        got = slhdsa.verify(ps, pk, msg, sig, ctx)
        assert got is case["expected"], f"ACVP mismatch on {case['id']} ({case['reason']})"
        if case["expected"]:
            pass_counts[ps] += 1
            # Also verify lookup via wwaa-poc wire suite id.
            wire_id = slhdsa.get_params(ps).wire_id
            assert slhdsa.verify(wire_id, pk, msg, sig, ctx) is True

    assert all(10 <= c <= 12 for c in counts.values())
    assert all(c >= 1 for c in pass_counts.values())


@pytest.mark.kat
@pytest.mark.crypto
@pytest.mark.parametrize("param_set", ["SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f"])
def test_tampered_signature_wrong_context_wrong_length_and_truncated_rejected(
    fips205_vectors: dict[str, Any],
    param_set: str,
) -> None:
    """Mutating any component of a real valid ACVP signature must fail verification."""
    valid_case = next(
        c for c in fips205_vectors["cases"] if c["parameter_set"] == param_set and c["expected"]
    )
    pk = bytes.fromhex(valid_case["pk"])
    msg = bytes.fromhex(valid_case["message"])
    ctx = bytes.fromhex(valid_case["context"])
    sig = bytes.fromhex(valid_case["signature"])

    # Baseline valid signature passes.
    assert slhdsa.verify(param_set, pk, msg, sig, ctx) is True

    # 1. Tampered signature in R, SIG_FORS, and SIG_HT (middle and last byte).
    for offset in (0, 16, len(sig) // 2, len(sig) - 1):
        bad_sig = bytearray(sig)
        bad_sig[offset] ^= 0x01
        assert slhdsa.verify(param_set, pk, msg, bytes(bad_sig), ctx) is False

    # 2. Tampered message.
    bad_msg = bytearray(msg)
    bad_msg[0] ^= 0x80
    assert slhdsa.verify(param_set, pk, bytes(bad_msg), sig, ctx) is False
    assert slhdsa.verify(param_set, pk, msg + b"\x00", sig, ctx) is False
    assert slhdsa.verify(param_set, pk, b"", sig, ctx) is False

    # 3. Wrong context (mutated, empty/non-empty mismatch, oversized > 255 bytes).
    if ctx:
        bad_ctx = bytearray(ctx)
        bad_ctx[0] ^= 0x01
        assert slhdsa.verify(param_set, pk, msg, sig, bytes(bad_ctx)) is False
        assert slhdsa.verify(param_set, pk, msg, sig, b"") is False
    else:
        assert slhdsa.verify(param_set, pk, msg, sig, b"wwaa-poc/v1") is False
    assert slhdsa.verify(param_set, pk, msg, sig, b"x" * 256) is False

    # 4. Tampered public key (seed and root).
    for pk_off in (0, 16):
        bad_pk = bytearray(pk)
        bad_pk[pk_off] ^= 0x01
        assert slhdsa.verify(param_set, bytes(bad_pk), msg, sig, ctx) is False

    # 5. Wrong length & truncated inputs (rejected immediately before parsing).
    assert slhdsa.verify(param_set, pk[:-1], msg, sig, ctx) is False
    assert slhdsa.verify(param_set, pk + b"\x00", msg, sig, ctx) is False
    assert slhdsa.verify(param_set, b"", msg, sig, ctx) is False
    assert slhdsa.verify(param_set, pk, msg, b"", ctx) is False
    assert slhdsa.verify(param_set, pk, msg, sig[:8], ctx) is False
    assert slhdsa.verify(param_set, pk, msg, sig[:-1], ctx) is False
    assert slhdsa.verify(param_set, pk, msg, sig + b"\x00", ctx) is False

    # 6. Cross-parameter-set rejection (128s sig as 128f and vice versa).
    other = "SLH-DSA-SHAKE-128f" if param_set == "SLH-DSA-SHAKE-128s" else "SLH-DSA-SHAKE-128s"
    assert slhdsa.verify(other, pk, msg, sig, ctx) is False


@pytest.mark.unit
def test_slhdsa_fail_closed_on_unknown_suite_and_bad_types() -> None:
    with pytest.raises(ValueError):
        slhdsa.verify("SLH-DSA-SHAKE-256s", b"\x00" * 32, b"m", b"\x00" * 7856)
    with pytest.raises(ValueError):
        slhdsa.verify("SPHINCS+-SHAKE-128s-simple", b"\x00" * 32, b"m", b"\x00" * 7856)
    with pytest.raises(TypeError):
        slhdsa.verify("SLH-DSA-SHAKE-128s", "not-bytes", b"m", b"s")  # type: ignore[arg-type]
