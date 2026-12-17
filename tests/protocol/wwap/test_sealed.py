"""Sealed delivery: binding, and signature-before-decapsulation once the envelope fits."""

from __future__ import annotations

import copy

import pytest
from wwaa_core.crypto_pq import SUITE_FRODOKEM_640_SHAKE
from wwaa_core.crypto_pq.sealed import SealedBoxError, open_with_shared_secret
from wwaa_core.crypto_pq.secret import kem_decapsulate
from wwaa_core.dst import tag_for
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import SchemaError, example_for, validate
from wwaa_core.wwap import (
    DeliveryError,
    MemoryNonceStore,
    PendingReason,
    binding_for,
    open_sealed,
    pin,
    sealed_delivery,
)

pytestmark = pytest.mark.crypto

_TAG = tag_for("sealed.kdf").encode("ascii")
_CAP = (
    "CHANGE REQUEST WWAP-PAYLOAD-CAP: wwap.envelope payload opaque cap is 8192 bytes, "
    "smaller than an access.release record"
)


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


def test_release_record_validates_and_the_envelope_wrapper_does_not(world) -> None:
    """The ciphertext fits the record. The envelope's opaque cap is the blocker."""
    assert validate("access.release", world.sealed_envelope["payload"])["kem_suite"]
    with pytest.raises(SchemaError):
        validate("wwap.envelope", world.sealed_envelope)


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


def test_oversized_envelope_never_asks_for_decapsulation(world) -> None:
    """Schema rejection happens inside verify, before the decapsulation callback."""
    decaps = _Decaps(world.kem_secret)
    with pytest.raises(SchemaError):
        _open(world, decaps)
    assert decaps.calls == 0
    bad = copy.deepcopy(world.sealed_envelope)
    signature = bad["att"][0]["sig"]
    bad["att"][0]["sig"] = signature[:-1] + ("1" if signature[-1] == "0" else "0")
    flipped = _Decaps(world.kem_secret)
    with pytest.raises(SchemaError):
        _open(world, flipped, envelope=bad)
    assert flipped.calls == 0


@pytest.mark.xfail(strict=False, reason=_CAP)
def test_open_returns_the_plaintext_after_one_decapsulation(world) -> None:
    decaps = _Decaps(world.kem_secret)
    assert _open(world, decaps) == world.plaintext
    assert decaps.calls == 1


@pytest.mark.xfail(strict=False, reason=_CAP)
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
    assert caught.value.result.reason_code == ReasonCode.EVIDENCE_SIGNATURE_INVALID.value


@pytest.mark.xfail(strict=False, reason=_CAP)
def test_open_sealed_rejects_other_terms_operation_or_recipient(world) -> None:
    cases = [
        {"term_cid": _other_terms(world)},
        {"operation_id": "op-sealed-2"},
        {"recipient_key_id": world.other_kem_key_id, "secret": world.other_kem_secret},
    ]
    for case in cases:
        secret = case.pop("secret", world.kem_secret)
        decaps = _Decaps(secret)
        with pytest.raises(DeliveryError) as caught:
            _open(world, decaps, **case)
        assert decaps.calls == 1
        assert caught.value.result is None


@pytest.mark.xfail(strict=False, reason=_CAP)
def test_replay_of_an_opened_box_does_not_decapsulate_again(world) -> None:
    decaps = _Decaps(world.kem_secret)
    store = MemoryNonceStore()
    assert _open(world, decaps, store=store) == world.plaintext
    with pytest.raises(DeliveryError) as caught:
        _open(world, decaps, store=store)
    assert decaps.calls == 1
    assert caught.value.result is not None
    assert caught.value.result.reason_code == PendingReason.NONCE_REPLAY.value


@pytest.mark.xfail(strict=False, reason=_CAP)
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
