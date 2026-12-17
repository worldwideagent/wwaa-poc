"""Fail-closed start-up self-test for the post-quantum cryptography module.

Services call ``run_selftest()`` before binding any network or socket listener.
Any mismatch in liboqs version, enabled mechanism names, exact key / signature /
ciphertext / shared-secret lengths, sign-verify round trip, tamper rejection,
KEM round trip, or sealed-box round trip writes an error to stderr and raises
``SystemExit(1)``.

Import contract note:
This module intentionally invokes ``oqs`` directly for its ephemeral throwaway
key pairs rather than importing ``wwaa_core.crypto_pq.secret``. That ensures:
1. Services forbidden from importing ``secret`` (agent nodes, inspector,
   watchtower, sequencer) can still run ``run_selftest()`` at start-up without
   violating the import-linter contract.
2. Start-up self-test signatures do not increment ``secret``'s process-wide
   signature audit counters.
"""

from __future__ import annotations

import os
import sys
from typing import NoReturn

from . import (
    EXPECTED_LIBOQS_VERSION,
    KEM_SUITES,
    SIG_SUITES,
    SIGNING_CONTEXT,
    SealedBoxError,
)
from .public import _verify_with_context, kem_encapsulate, verify
from .sealed import open_with_shared_secret, seal


def _fail(reason: str) -> NoReturn:
    sys.stderr.write(f"PQ SELF-TEST FAILED: {reason}\n")
    raise SystemExit(1)


def run_selftest(*, expected_liboqs_version: str | None = None) -> dict[str, object]:
    """Run the fail-closed PQ self-test and return a summary dict on success.

    Raises ``SystemExit(1)`` on any failure.
    """
    try:
        import oqs
    except BaseException as exc:  # liboqs-python raises SystemExit if liboqs is missing
        _fail(f"cannot import oqs: {exc!r}")

    want_version = (
        expected_liboqs_version
        if expected_liboqs_version is not None
        else os.environ.get("LIBOQS_VERSION", EXPECTED_LIBOQS_VERSION)
    )
    got_version = oqs.oqs_version()
    if want_version and got_version != want_version:
        _fail(f"liboqs version {got_version!r}, expected {want_version!r}")

    enabled_sigs = set(oqs.get_enabled_sig_mechanisms())
    enabled_kems = set(oqs.get_enabled_kem_mechanisms())

    for suite_id, spec in SIG_SUITES.items():
        if spec.oqs_mechanism not in enabled_sigs:
            _fail(f"signature mechanism not enabled: {spec.oqs_mechanism} ({suite_id})")
        if not oqs.sig_supports_context(spec.oqs_mechanism):
            _fail(f"signature mechanism lacks context support: {spec.oqs_mechanism}")

        with oqs.Signature(spec.oqs_mechanism) as signer:
            details = signer.details
            actual_lengths = (
                details["length_public_key"],
                details["length_secret_key"],
                details["length_signature"],
            )
            expected_lengths = (spec.public_key_len, spec.secret_key_len, spec.signature_len)
            if actual_lengths != expected_lengths:
                _fail(
                    f"unexpected lengths for {spec.oqs_mechanism}: "
                    f"got {actual_lengths}, expected {expected_lengths}"
                )
            pk = signer.generate_keypair()
            sk = signer.export_secret_key()
            msg = b"wwaa-poc-selftest:" + suite_id.encode("ascii")
            sig = signer.sign_with_ctx_str(msg, SIGNING_CONTEXT)

        if len(pk) != spec.public_key_len or len(sk) != spec.secret_key_len or len(sig) != spec.signature_len:
            _fail(f"produced key or signature lengths differ for {suite_id}")

        if not verify(suite_id, pk, msg, sig):
            _fail(f"valid signature rejected for {suite_id}")

        tampered_sig = bytearray(sig)
        tampered_sig[len(tampered_sig) // 2] ^= 0x01
        if verify(suite_id, pk, msg, bytes(tampered_sig)):
            _fail(f"tampered signature accepted for {suite_id}")

        tampered_msg = bytearray(msg)
        tampered_msg[0] ^= 0x01
        if verify(suite_id, pk, bytes(tampered_msg), sig):
            _fail(f"tampered message accepted for {suite_id}")

        if _verify_with_context(suite_id, pk, msg, sig, b"wwaa-poc/wrong-context"):
            _fail(f"wrong context accepted for {suite_id}")

        if verify(suite_id, pk, msg, sig[:-1]):
            _fail(f"truncated signature accepted for {suite_id}")

    for suite_id, spec in KEM_SUITES.items():
        if spec.oqs_mechanism not in enabled_kems:
            _fail(f"KEM mechanism not enabled: {spec.oqs_mechanism} ({suite_id})")

        with oqs.KeyEncapsulation(spec.oqs_mechanism) as receiver:
            details = receiver.details
            actual_lengths = (
                details["length_public_key"],
                details["length_secret_key"],
                details["length_ciphertext"],
                details["length_shared_secret"],
            )
            expected_lengths = (
                spec.public_key_len,
                spec.secret_key_len,
                spec.ciphertext_len,
                spec.shared_secret_len,
            )
            if actual_lengths != expected_lengths:
                _fail(
                    f"unexpected KEM lengths for {spec.oqs_mechanism}: "
                    f"got {actual_lengths}, expected {expected_lengths}"
                )
            pk = receiver.generate_keypair()
            sk = receiver.export_secret_key()
            if len(pk) != spec.public_key_len or len(sk) != spec.secret_key_len:
                _fail(f"produced KEM key lengths differ for {suite_id}")

            ct, ss_sender = kem_encapsulate(suite_id, pk)
            ss_receiver = receiver.decap_secret(ct)
            if len(ct) != spec.ciphertext_len or len(ss_receiver) != spec.shared_secret_len:
                _fail(f"produced KEM ciphertext/secret lengths differ for {suite_id}")
            if ss_sender != ss_receiver:
                _fail(f"KEM round trip mismatch for {suite_id}")

            # Sealed delivery box round trip + tamper rejection.
            probe_plain = b"wwaa-poc-sealed-selftest"
            probe_tag = b"wwaa-poc/v1/sealed.kdf"
            probe_binding = b"selftest-binding"
            box = seal(pk, probe_plain, probe_tag, probe_binding, suite=suite_id)
            box_ss = receiver.decap_secret(box.kem_ciphertext)
            opened = open_with_shared_secret(box, box_ss, probe_tag, probe_binding)
            if opened != probe_plain:
                _fail(f"sealed box round trip mismatch for {suite_id}")
            rejected = False
            try:
                open_with_shared_secret(box, box_ss, probe_tag, b"wrong-binding")
            except SealedBoxError:
                rejected = True
            if not rejected:
                _fail(f"sealed box accepted wrong binding for {suite_id}")

    return {
        "liboqs_version": got_version,
        "sig_suites": sorted(SIG_SUITES),
        "kem_suites": sorted(KEM_SUITES),
    }


def main() -> None:
    """CLI entry point: run self-test and print a short status line."""
    summary = run_selftest()
    suites = ", ".join(
        [*summary["sig_suites"], *summary["kem_suites"]]  # type: ignore[misc]
    )
    print(f"PQ self-test ok: liboqs {summary['liboqs_version']} ({suites})")


if __name__ == "__main__":
    main()


__all__ = [
    "main",
    "run_selftest",
]
