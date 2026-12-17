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

The nonce is stored only after the checks that do not need the shared secret:
a valid signature, payload type ``access.release``, the operation id (it is a
signed-context field), and the frozen AEAD nonce. ``term_cid`` and the
recipient key id are not envelope fields. They are associated data inside the
box, so a mismatch is visible only after decapsulation has been requested, and
the nonce of that already-checked envelope is stored before the request.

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
from wwaa_core.errors import Decision, ReasonCode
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


class _StagingNonceStore:
    """Remembers pairs locally until ``commit`` writes them to the inner store.

    ``open_sealed`` uses this so a refusal that is visible after signature
    verification and before decapsulation does not consume the caller's nonce.
    ``seen`` includes pairs already in the inner store, so a replay is still a replay.
    """

    def __init__(self, inner: NonceStore) -> None:
        self._inner = inner
        self._staged: list[tuple[str, str]] = []

    def seen(self, signer_key_id: str, nonce: str) -> bool:
        pair = (signer_key_id, nonce)
        return pair in self._staged or self._inner.seen(signer_key_id, nonce)

    def remember(self, signer_key_id: str, nonce: str) -> bool:
        pair = (signer_key_id, nonce)
        if pair in self._staged or self._inner.seen(signer_key_id, nonce):
            return False
        self._staged.append(pair)
        return True

    def commit(self) -> bool:
        """Write staged pairs. False when the inner store already held one.

        ``remember`` on the inner store is the admission. A false result means
        another opener won that pair, and the caller must not open.
        """
        admitted = True
        for signer_key_id, nonce in self._staged:
            if not self._inner.remember(signer_key_id, nonce):
                admitted = False
        self._staged.clear()
        return admitted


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

    ``decapsulate`` is called only after the signature verifies, the payload is
    an ``access.release``, the signed operation id matches ``operation_id``,
    the AEAD nonce is the frozen single-use nonce, and this call recorded that
    nonce. Recording is the inner store's ``remember``: of two concurrent
    copies, the one whose ``remember`` returns false is ``NONCE_REPLAY`` and
    does not decapsulate. A wrong operation id is refused with no
    decapsulation request and no stored nonce. ``term_cid`` and
    ``recipient_key_id`` are checked only by opening the box, so a mismatch
    there consumes the nonce. ``decapsulate`` is what the node sends to the
    signer; this function does not import a secret key.
    """
    staged = _StagingNonceStore(nonce_store)
    result = verify_envelope(
        envelope,
        snapshot=snapshot,
        audience=audience,
        ledger_epoch=ledger_epoch,
        nonce_store=staged,
    )
    if result.decision is not Decision.ALLOW or result.envelope is None:
        reason = result.reason_code.value if result.reason_code is not None else "envelope rejected"
        raise DeliveryError(reason, result)
    body = result.envelope
    if body["type"] != "access.release":
        raise DeliveryError("not a sealed delivery", result)
    if result.operation_id != operation_id:
        raise DeliveryError("sealed box did not open")

    payload = body["payload"]
    if parse_hex(payload["aead_nonce"]) != SEALED_NONCE:
        raise DeliveryError("sealed box nonce is not the single-use nonce", result)
    if not staged.commit():
        raise DeliveryError(
            ReasonCode.NONCE_REPLAY.value,
            BorderResult(
                decision=Decision.DENY,
                reason_code=ReasonCode.NONCE_REPLAY,
                sub_state=None,
                operation_id=result.operation_id,
                envelope=None,
            ),
        )
    box = SealedBox(
        suite=payload["kem_suite"],
        kem_ciphertext=parse_hex(payload["kem_ciphertext"]),
        aead_ciphertext=parse_hex(payload["aead_ciphertext"]),
    )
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

    Validation goes through ``wwap.envelope``. The payload cap is 65,536
    canonical bytes, which admits this record.
    """
    return unsigned_envelope("access.release", release_payload(**kwargs))
