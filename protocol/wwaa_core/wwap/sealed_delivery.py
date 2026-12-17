"""Sealed delivery at the border.

``crypto_pq.sealed`` owns the KDF and the AEAD (FrodoKEM-640-SHAKE, SHAKE256,
ChaCha20-Poly1305, fixed single-use nonce). This module does not repeat those
steps. It sets the binding that module asks for.

The binding is the digest, under the reserved tag ``wwaa-poc/v1/sealed.kdf``,
of the canonical object ``{operation_id, recipient_key_id, term_cid}``. The
brief requires those three. Review U-12 also names the sender key, the
ciphertext hashes and a 44-byte key-and-nonce split. Those are not rebuilt
here: ``crypto_pq.sealed`` already mixes the KEM ciphertext and the suite into
its KDF, and the sender's SLH-DSA signature is on the enclosing envelope.

Opening verifies that envelope signature before it calls the caller-supplied
decapsulation function. The signer, not this module, holds the KEM secret
(spec p.444 CRY-015/017; plan). A rejected envelope never requests a shared
secret.

The plaintext is opaque bytes. A shared static code cannot claim person-bound
access (spec p.279). This PoC does not claim that.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from wwaa_core.canonical import dumps, format_hex, parse_hex
from wwaa_core.crypto_pq import SUITE_FRODOKEM_640_SHAKE
from wwaa_core.crypto_pq.sealed import (
    SEALED_NONCE,
    SealedBox,
    SealedBoxError,
    open_with_shared_secret,
    seal,
)
from wwaa_core.dst import AEAD_SUITE, digest, tag_for
from wwaa_core.errors import Decision
from wwaa_core.wwap._codec import as_index, schema
from wwaa_core.wwap.envelope import (
    AccountSnapshot,
    BorderResult,
    NonceStore,
    unsigned_envelope,
    verify_envelope,
)

_TAG = tag_for("sealed.kdf").encode("ascii")


class DeliveryError(Exception):
    """The box was not opened. ``result`` is set when the envelope itself was rejected.

    Binding failures use one message. Which of the three binding fields was
    wrong is not reported.
    """

    def __init__(self, message: str, result: BorderResult | None = None) -> None:
        super().__init__(message)
        self.result = result


def binding_for(term_cid: str, operation_id: str, recipient_key_id: str) -> bytes:
    """Digest of the three values that bind a box to one delivery.

    The preimage is JCS, so field order cannot change the digest. Any one of
    the three changing changes the binding.
    """
    preimage = dumps(
        {
            "operation_id": operation_id,
            "recipient_key_id": recipient_key_id,
            "term_cid": term_cid,
        }
    )
    return digest(tag_for("sealed.kdf"), preimage)


def seal_to_recipient(
    *,
    recipient_kem_public_key: bytes,
    plaintext: bytes,
    term_cid: str,
    operation_id: str,
    recipient_key_id: str,
) -> SealedBox:
    """Seal ``plaintext`` to one KEM public key under the delivery binding.

    Each call encapsulates a fresh shared secret (``crypto_pq.sealed.seal``).
    The caller signs the envelope that carries the resulting ciphertext.
    """
    return seal(
        recipient_kem_public_key,
        plaintext,
        _TAG,
        binding_for(term_cid, operation_id, recipient_key_id),
    )


def open_sealed(
    envelope: Mapping[str, Any] | bytes,
    *,
    snapshot: AccountSnapshot,
    audience: str,
    ledger_epoch: int,
    nonce_store: NonceStore,
    decapsulate: Callable[[bytes], bytes],
    term_cid: str,
    operation_id: str,
    recipient_key_id: str,
) -> bytes:
    """Verify the sender's envelope, then ask ``decapsulate`` for the shared secret.

    ``decapsulate`` is called only after ``verify_envelope`` returns ALLOW and
    the payload is an ``access.release`` box whose AEAD nonce is the frozen
    single-use nonce. The signature check therefore happens before any
    decapsulation request. ``decapsulate`` is what the node sends to the signer;
    this function does not import a secret key.
    """
    result = verify_envelope(
        envelope,
        snapshot=snapshot,
        audience=audience,
        ledger_epoch=ledger_epoch,
        nonce_store=nonce_store,
    )
    if result.decision is not Decision.ALLOW or result.envelope is None:
        raise DeliveryError(result.reason_code or "envelope rejected", result)
    body = result.envelope
    if body["type"] != "access.release":
        raise DeliveryError("not a sealed delivery", result)

    payload = body["payload"]
    if parse_hex(payload["aead_nonce"]) != SEALED_NONCE:
        raise DeliveryError("sealed box nonce is not the single-use nonce", result)
    box = SealedBox(
        suite=payload["kem_suite"],
        kem_ciphertext=parse_hex(payload["kem_ciphertext"]),
        aead_ciphertext=parse_hex(payload["aead_ciphertext"]),
    )
    # Signature, type and nonce have been checked. Only now is decapsulation requested.
    shared_secret = decapsulate(box.kem_ciphertext)
    try:
        return open_with_shared_secret(
            box,
            shared_secret,
            _TAG,
            binding_for(term_cid, operation_id, recipient_key_id),
        )
    except SealedBoxError as exc:
        raise DeliveryError("sealed box did not open") from exc


def release_payload(
    *,
    order_ref: str,
    sender_authority_id: str,
    recipient_authority_id: str,
    resource_ref: str,
    not_before: int | str,
    expires_at: int | str,
    revocation_rule_digest: str,
    box: SealedBox,
) -> dict[str, Any]:
    """The ``access.release`` record carried inside a sealed-delivery envelope.

    Ciphertext bytes come from ``seal_to_recipient``. The AEAD nonce is the
    frozen single-use nonce, not a caller-chosen value.
    """
    if box.suite != SUITE_FRODOKEM_640_SHAKE:
        raise ValueError("sealed box suite is not the frozen KEM suite")
    return {
        "schema": schema("access.release"),
        "order_ref": order_ref,
        "sender_authority_id": sender_authority_id,
        "recipient_authority_id": recipient_authority_id,
        "resource_ref": resource_ref,
        "valid_interval": {
            "not_before": as_index(not_before),
            "expires_at": as_index(expires_at),
        },
        "revocation_rule_digest": revocation_rule_digest,
        "kem_suite": SUITE_FRODOKEM_640_SHAKE,
        "kem_ciphertext": format_hex(box.kem_ciphertext),
        "aead_suite": AEAD_SUITE,
        "aead_nonce": format_hex(SEALED_NONCE),
        "aead_ciphertext": format_hex(box.aead_ciphertext),
    }


def unsigned_release_envelope(**kwargs: Any) -> dict[str, Any]:
    """Unsigned envelope whose payload is ``release_payload``. The sender still signs it.

    Today ``validate("wwap.envelope")`` rejects this payload: the opaque cap is
    8192 bytes and the ciphertext is larger (``_pending_contract``,
    WWAP-PAYLOAD-CAP). The call is still the real wrapper, so a raised cap
    makes this succeed without a second code path.
    """
    return unsigned_envelope("access.release", release_payload(**kwargs))
