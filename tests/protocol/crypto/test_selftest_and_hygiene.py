"""Tests for the fail-closed start-up self-test and crypto_pq leaf/import hygiene."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest
from wwaa_core.crypto_pq import (
    EXPECTED_LIBOQS_VERSION,
    KEM_SUITES,
    SIG_SUITES,
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.crypto_pq.secret import get_sign_counts
from wwaa_core.crypto_pq.selftest import run_selftest

CRYPTO_DIR = Path(__file__).resolve().parents[3] / "protocol" / "wwaa_core" / "crypto_pq"

ALLOWED_CRYPTOGRAPHY_IMPORTS = {
    ("cryptography.hazmat.primitives.ciphers.aead", "ChaCha20Poly1305"),
    ("cryptography.exceptions", "InvalidTag"),
}


@pytest.mark.crypto
@pytest.mark.slow
def test_selftest_passes_and_does_not_touch_sign_counter() -> None:
    counts_before = get_sign_counts()
    summary = run_selftest()
    counts_after = get_sign_counts()

    assert summary["liboqs_version"] == EXPECTED_LIBOQS_VERSION
    assert summary["sig_suites"] == sorted(SIG_SUITES)
    assert summary["kem_suites"] == sorted(KEM_SUITES)
    assert counts_after == counts_before


@pytest.mark.unit
def test_selftest_fails_closed_on_version_mismatch(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        run_selftest(expected_liboqs_version="0.0.0-mismatch")
    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    assert "PQ SELF-TEST FAILED" in captured.err


@pytest.mark.unit
def test_suite_constants_match_frozen_table() -> None:
    assert SIG_SUITES[SUITE_SLH_DSA_128S].oqs_mechanism == "SLH_DSA_PURE_SHAKE_128S"
    assert SIG_SUITES[SUITE_SLH_DSA_128S].public_key_len == 32
    assert SIG_SUITES[SUITE_SLH_DSA_128S].secret_key_len == 64
    assert SIG_SUITES[SUITE_SLH_DSA_128S].signature_len == 7856

    assert SIG_SUITES[SUITE_SLH_DSA_128F].oqs_mechanism == "SLH_DSA_PURE_SHAKE_128F"
    assert SIG_SUITES[SUITE_SLH_DSA_128F].public_key_len == 32
    assert SIG_SUITES[SUITE_SLH_DSA_128F].secret_key_len == 64
    assert SIG_SUITES[SUITE_SLH_DSA_128F].signature_len == 17088

    assert KEM_SUITES[SUITE_FRODOKEM_640_SHAKE].oqs_mechanism == "FrodoKEM-640-SHAKE"
    assert KEM_SUITES[SUITE_FRODOKEM_640_SHAKE].public_key_len == 9616
    assert KEM_SUITES[SUITE_FRODOKEM_640_SHAKE].secret_key_len == 19888
    assert KEM_SUITES[SUITE_FRODOKEM_640_SHAKE].ciphertext_len == 9752
    assert KEM_SUITES[SUITE_FRODOKEM_640_SHAKE].shared_secret_len == 16


@pytest.mark.unit
def test_crypto_pq_is_a_leaf_package_with_strict_import_hygiene() -> None:
    """Verify leaf-package rules, ChaCha20Poly1305-only cryptography, and no secret leaks."""
    stdlib_names = set(sys.stdlib_module_names)
    non_secret_files = {"__init__.py", "public.py", "sealed.py", "selftest.py"}

    for path in sorted(CRYPTO_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top != "random", f"{path.name} must not import random"
                    assert top != "wwaa_core", f"{path.name} must not import other wwaa_core modules"
                    assert top in stdlib_names or top == "oqs", (
                        f"{path.name} imported forbidden module {alias.name!r}"
                    )
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    # Relative import inside crypto_pq: non-secret modules must never import secret.
                    if path.name in non_secret_files:
                        assert node.module != "secret", f"{path.name} must not import secret"
                        for alias in node.names:
                            assert alias.name != "secret", f"{path.name} must not import secret"
                    continue
                assert node.module is not None
                top = node.module.split(".")[0]
                assert top != "random", f"{path.name} must not import random"
                assert top != "wwaa_core", f"{path.name} must not import other wwaa_core modules"
                if top == "cryptography":
                    for alias in node.names:
                        assert (node.module, alias.name) in ALLOWED_CRYPTOGRAPHY_IMPORTS, (
                            f"{path.name} imported disallowed cryptography symbol "
                            f"{node.module}.{alias.name}"
                        )
                else:
                    assert top in stdlib_names or top == "oqs", (
                        f"{path.name} imported forbidden module {node.module!r}"
                    )
