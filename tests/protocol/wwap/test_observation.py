"""Co-signed observations: both signatures, a missing one, and two from one key."""

from __future__ import annotations

import copy

import pytest
from wwaa_core.errors import ReasonCode
from wwaa_core.types import example_for, validate
from wwaa_core.wwap import MemoryNonceStore, pin, verify_cosigned

pytestmark = pytest.mark.crypto


def _pinned_slots() -> tuple[str, ...]:
    protocol = example_for("terms")
    app_terms = protocol.pop("app_terms")
    return tuple(pin(protocol, app_terms).protocol_view["observation_slots"])


def _check(world, payload: dict, slot: str | None = None, *, declared_slots: tuple[str, ...] | None = None):
    return verify_cosigned(
        payload,
        slot=world.slot if slot is None else slot,
        expected_key_ids=(world.sender_key_id, world.other_key_id),
        keys=world.cosign_keys,
        ledger_epoch=world.ledger_epoch,
        verifier_id=world.audience,
        nonce_store=MemoryNonceStore(),
        declared_slots=declared_slots,
    )


def test_both_signatures_verify(world) -> None:
    assert world.statement["kind"] != world.statement["observation_slot"]
    assert world.slot in _pinned_slots()
    report = _check(world, world.cosigned, declared_slots=_pinned_slots())
    assert report.ok
    assert report.missing == ()
    assert report.reason_code is None
    assert report.present_key_ids == (world.sender_key_id, world.other_key_id)
    validate("obs.cosigned", world.cosigned)


def test_one_signature_names_the_missing_key(world) -> None:
    payload = {"statement": world.statement, "att": [world.cosigned["att"][0]]}
    report = _check(world, payload, declared_slots=_pinned_slots())
    assert not report.ok
    assert report.reason_code is ReasonCode.COSIGN_MISSING
    assert report.missing == (world.other_key_id,)
    assert report.present_key_ids == (world.sender_key_id,)


def test_two_signatures_by_the_same_key_are_refused(world) -> None:
    left, right = world.same_key["att"]
    assert left["key_id"] == right["key_id"] == world.sender_key_id
    assert left["sig"] != right["sig"]
    report = _check(world, world.same_key, declared_slots=_pinned_slots())
    assert not report.ok
    assert report.reason_code is ReasonCode.COSIGN_SAME_KEY
    assert world.sender_key_id in report.present_key_ids
    assert report.missing == (world.other_key_id,)


def test_wrong_slot_is_refused_before_it_can_count_as_signed(world) -> None:
    report = _check(world, world.cosigned, slot="poc:other")
    assert not report.ok
    assert report.reason_code is ReasonCode.SLOT_MISMATCH
    assert report.missing == (world.sender_key_id, world.other_key_id)
    assert report.present_key_ids == ()


def test_finding_17_window_audience_and_reuse_are_checked(world) -> None:
    """Whoever acts on a co-signature checks its window, audience and nonce."""
    slots = _pinned_slots()
    common = {
        "slot": world.slot,
        "expected_key_ids": (world.sender_key_id, world.other_key_id),
        "keys": world.cosign_keys,
        "declared_slots": slots,
    }
    expired = verify_cosigned(
        world.cosigned,
        ledger_epoch=500,
        verifier_id=world.audience,
        nonce_store=MemoryNonceStore(),
        **common,
    )
    assert not expired.ok
    assert expired.reason_code is ReasonCode.VALIDITY_EXPIRED
    early = verify_cosigned(
        world.cosigned,
        ledger_epoch=9,
        verifier_id=world.audience,
        nonce_store=MemoryNonceStore(),
        **common,
    )
    assert not early.ok
    assert early.reason_code is ReasonCode.NOT_YET_VALID
    outsider = verify_cosigned(
        world.cosigned,
        ledger_epoch=world.ledger_epoch,
        verifier_id="acct-c",
        nonce_store=MemoryNonceStore(),
        **common,
    )
    assert not outsider.ok
    assert outsider.reason_code is ReasonCode.RECIPIENT_NOT_ALLOWED
    store = MemoryNonceStore()
    first = verify_cosigned(
        world.cosigned,
        ledger_epoch=world.ledger_epoch,
        verifier_id=world.audience,
        nonce_store=store,
        **common,
    )
    assert first.ok
    replayed = verify_cosigned(
        world.cosigned,
        ledger_epoch=world.ledger_epoch,
        verifier_id=world.audience,
        nonce_store=store,
        **common,
    )
    assert not replayed.ok
    assert replayed.reason_code is ReasonCode.NONCE_REPLAY


def _verify_pair(world, payload: dict, verifier_id: str, store):
    return verify_cosigned(
        payload,
        slot=world.slot,
        expected_key_ids=(world.sender_key_id, world.other_key_id),
        keys=world.cosign_keys,
        ledger_epoch=world.ledger_epoch,
        verifier_id=verifier_id,
        nonce_store=store,
        declared_slots=_pinned_slots(),
    )


def test_ruling_19_peer_audiences_are_refused(world) -> None:
    """Blocks addressed to each other match no single verifier."""
    blocks = world.peer_cosigned["att"]
    assert blocks[0]["ctx"]["audience"] == world.audience
    assert blocks[1]["ctx"]["audience"] == world.sender
    for verifier_id in (world.sender, world.audience):
        report = _verify_pair(world, world.peer_cosigned, verifier_id, MemoryNonceStore())
        assert not report.ok
        assert report.reason_code is ReasonCode.RECIPIENT_NOT_ALLOWED


def test_ruling_19_ledger_audience_verifies_only_for_the_ledger(world) -> None:
    """Both blocks name the ledger. That verifier accepts; either party is refused.

    A party refusal records no nonce, so the same store still accepts the ledger.
    The successful check is what records the nonces.
    """
    assert {block["ctx"]["audience"] for block in world.ledger_cosigned["att"]} == {world.ledger_id}
    store = MemoryNonceStore()
    for party in (world.sender, world.audience):
        refused = _verify_pair(world, world.ledger_cosigned, party, store)
        assert not refused.ok
        assert refused.reason_code is ReasonCode.RECIPIENT_NOT_ALLOWED
    accepted = _verify_pair(world, world.ledger_cosigned, world.ledger_id, store)
    assert accepted.ok
    assert accepted.reason_code is None
    replayed = _verify_pair(world, world.ledger_cosigned, world.ledger_id, store)
    assert not replayed.ok
    assert replayed.reason_code is ReasonCode.NONCE_REPLAY


def test_slot_outside_pinned_terms_is_refused(world) -> None:
    declared = _pinned_slots()
    payload = copy.deepcopy(world.cosigned)
    payload["statement"]["observation_slot"] = "poc:other"
    assert "poc:other" not in declared
    report = _check(world, payload, slot="poc:other", declared_slots=declared)
    assert not report.ok
    assert report.reason_code is ReasonCode.SLOT_MISMATCH
    assert report.missing == (world.sender_key_id, world.other_key_id)
    assert report.present_key_ids == ()
