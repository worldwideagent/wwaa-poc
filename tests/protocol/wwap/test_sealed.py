"""Sealed delivery: binding, and signature-before-decapsulation once the envelope fits."""

from __future__ import annotations

import copy
import threading

import pytest
from wwaa_core.crypto_pq import SUITE_FRODOKEM_640_SHAKE
from wwaa_core.crypto_pq.sealed import SealedBoxError, open_with_shared_secret
from wwaa_core.crypto_pq.secret import kem_decapsulate
from wwaa_core.dst import tag_for
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import example_for, validate
from wwaa_core.wwap import (
    DeliveryError,
    MemoryNonceStore,
    binding_for,
    open_sealed,
    pin,
    sealed_delivery,
)

pytestmark = pytest.mark.crypto

_TAG = tag_for("sealed.kdf").encode("ascii")


class _Decaps:
    """Counts calls and decapsulates with one real KEM secret."""

    def __init__(self, secret: bytes) -> None:
        self.secret = secret
        self.calls = 0

    def __call__(self, ciphertext: bytes) -> bytes:
        self.calls += 1
        return kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, self.secret, ciphertext)


def _open(world, decaps: _Decaps, store: MemoryNonceStore | None = None, **kwargs) -> bytes:
    return open_sealed(
        kwargs.pop("envelope", world.sealed_envelope),
        snapshot=world.snapshot,
        audience=world.audience,
        ledger_epoch=world.ledger_epoch,
        nonce_store=store or MemoryNonceStore(),
        decapsulate=decaps,
        term_cid=kwargs.pop("term_cid", world.term_cid),
        operation_id=kwargs.pop("operation_id", world.sealed_operation_id),
        recipient_key_id=kwargs.pop("recipient_key_id", world.kem_key_id),
    )


def _other_terms(world) -> str:
    protocol = example_for("terms")
    app_terms = copy.deepcopy(protocol.pop("app_terms"))
    app_terms["body"] = {"marker": "other"}
    pinned = pin(protocol, app_terms)
    assert pinned.term_cid != world.term_cid
    return pinned.term_cid


def _open_box(world, *, term_cid: str, operation_id: str, recipient_key_id: str, secret: bytes) -> bytes:
    shared = kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, secret, world.box.kem_ciphertext)
    return open_with_shared_secret(
        world.box,
        shared,
        _TAG,
        binding_for(term_cid, operation_id, recipient_key_id),
    )


def test_release_record_and_its_envelope_validate(world) -> None:
    assert validate("access.release", world.sealed_envelope["payload"])["kem_suite"]
    checked = validate("wwap.envelope", world.sealed_envelope)
    assert checked["type"] == "access.release"


def test_binding_accepts_the_three_values_used_to_seal(world) -> None:
    opened = _open_box(
        world,
        term_cid=world.term_cid,
        operation_id=world.sealed_operation_id,
        recipient_key_id=world.kem_key_id,
        secret=world.kem_secret,
    )
    assert opened == world.plaintext == b"poc-static-code"


def test_binding_rejects_other_terms_operation_or_recipient(world) -> None:
    cases = [
        {"term_cid": _other_terms(world), "operation_id": world.sealed_operation_id, "recipient_key_id": world.kem_key_id, "secret": world.kem_secret},
        {"term_cid": world.term_cid, "operation_id": "op-sealed-2", "recipient_key_id": world.kem_key_id, "secret": world.kem_secret},
        {"term_cid": world.term_cid, "operation_id": world.sealed_operation_id, "recipient_key_id": world.other_kem_key_id, "secret": world.other_kem_secret},
    ]
    for case in cases:
        with pytest.raises(SealedBoxError):
            _open_box(world, **case)


def test_open_returns_the_plaintext_after_one_decapsulation(world) -> None:
    decaps = _Decaps(world.kem_secret)
    assert _open(world, decaps) == world.plaintext
    assert decaps.calls == 1


def test_bad_envelope_signature_never_asks_for_decapsulation(world) -> None:
    envelope = copy.deepcopy(world.sealed_envelope)
    signature = envelope["att"][0]["sig"]
    envelope["att"][0]["sig"] = signature[:-1] + ("1" if signature[-1] == "0" else "0")
    decaps = _Decaps(world.kem_secret)
    with pytest.raises(DeliveryError) as caught:
        _open(world, decaps, envelope=envelope)
    assert decaps.calls == 0
    assert caught.value.result is not None
    assert caught.value.result.decision is Decision.DENY
    assert caught.value.result.reason_code is ReasonCode.EVIDENCE_SIGNATURE_INVALID


def test_wrong_operation_id_does_not_consume_the_nonce(world) -> None:
    """The operation id is in the signed context, so the mismatch is known first."""
    decaps = _Decaps(world.kem_secret)
    store = MemoryNonceStore()
    with pytest.raises(DeliveryError) as caught:
        _open(world, decaps, store=store, operation_id="op-sealed-2")
    assert decaps.calls == 0
    assert caught.value.result is None
    assert str(caught.value) == "sealed box did not open"
    assert _open(world, decaps, store=store) == world.plaintext
    assert decaps.calls == 1


def test_wrong_terms_or_recipient_are_visible_only_after_decapsulation(world) -> None:
    """Those two binding values are not envelope fields.

    Opening has to decapsulate, and the nonce of the verified envelope is
    stored before that request. A second attempt is a replay.
    """
    cases = [
        {"term_cid": _other_terms(world)},
        {"recipient_key_id": world.other_kem_key_id, "secret": world.other_kem_secret},
    ]
    for case in cases:
        secret = case.pop("secret", world.kem_secret)
        decaps = _Decaps(secret)
        store = MemoryNonceStore()
        with pytest.raises(DeliveryError) as caught:
            _open(world, decaps, store=store, **case)
        assert decaps.calls == 1
        assert caught.value.result is None
        assert str(caught.value) == "sealed box did not open"
        with pytest.raises(DeliveryError) as replayed:
            _open(world, decaps, store=store, **case)
        assert decaps.calls == 1
        assert replayed.value.result is not None
        assert replayed.value.result.reason_code is ReasonCode.NONCE_REPLAY


def test_replay_of_an_opened_box_does_not_decapsulate_again(world) -> None:
    decaps = _Decaps(world.kem_secret)
    store = MemoryNonceStore()
    assert _open(world, decaps, store=store) == world.plaintext
    with pytest.raises(DeliveryError) as caught:
        _open(world, decaps, store=store)
    assert decaps.calls == 1
    assert caught.value.result is not None
    assert caught.value.result.reason_code is ReasonCode.NONCE_REPLAY


class _RendezvousNonceStore:
    """Lets two opens reach ``remember`` together, then records in the inner store."""

    def __init__(self) -> None:
        self._inner = MemoryNonceStore()
        self._gate = threading.Barrier(2)

    def seen(self, signer_key_id: str, nonce: str) -> bool:
        return self._inner.seen(signer_key_id, nonce)

    def remember(self, signer_key_id: str, nonce: str) -> bool:
        self._gate.wait(timeout=30)
        return self._inner.remember(signer_key_id, nonce)


@pytest.mark.xfail(strict=True, reason="finding 26")
def test_finding_26_two_concurrent_opens_admit_exactly_one(world) -> None:
    decaps = _Decaps(world.kem_secret)
    store = _RendezvousNonceStore()
    barrier = threading.Barrier(2)
    opened: list[bytes] = []
    refused: list[DeliveryError] = []
    lock = threading.Lock()

    def _run() -> None:
        barrier.wait(timeout=30)
        try:
            plaintext = _open(world, decaps, store=store)
        except DeliveryError as exc:
            with lock:
                refused.append(exc)
            return
        with lock:
            opened.append(plaintext)

    threads = [threading.Thread(target=_run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert all(not thread.is_alive() for thread in threads)
    assert opened == [world.plaintext]
    assert len(refused) == 1
    assert refused[0].result is not None
    assert refused[0].result.reason_code is ReasonCode.NONCE_REPLAY
    assert decaps.calls == 1


def test_sealed_delivery_constructor_returns_an_unsigned_envelope(world) -> None:
    body = sealed_delivery(
        order_ref=world.sealed_envelope["payload"]["order_ref"],
        sender_authority_id=world.sender,
        recipient_authority_id=world.audience,
        resource_ref=world.sealed_envelope["payload"]["resource_ref"],
        not_before=10,
        expires_at=20,
        revocation_rule_digest=world.sealed_envelope["payload"]["revocation_rule_digest"],
        box=world.box,
    )
    assert body["att"] == []
    assert body["type"] == "access.release"
