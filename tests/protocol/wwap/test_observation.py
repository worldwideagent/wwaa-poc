"""Co-signed observations: both signatures, a missing one, and two from one key."""

from __future__ import annotations

import pytest
from wwaa_core.types import validate
from wwaa_core.wwap import PendingReason, verify_cosigned

pytestmark = pytest.mark.crypto


def _check(world, payload: dict, slot: str | None = None):
    return verify_cosigned(
        payload,
        slot=world.slot if slot is None else slot,
        expected_key_ids=(world.sender_key_id, world.other_key_id),
        keys=world.cosign_keys,
    )


def test_both_signatures_verify(world) -> None:
    report = _check(world, world.cosigned)
    assert report.ok
    assert report.missing == ()
    assert report.reason_code is None
    assert report.present_key_ids == (world.sender_key_id, world.other_key_id)
    validate("obs.cosigned", world.cosigned)


def test_one_signature_names_the_missing_key(world) -> None:
    payload = {"statement": world.statement, "att": [world.cosigned["att"][0]]}
    report = _check(world, payload)
    assert not report.ok
    assert report.reason_code == PendingReason.COSIGN_MISSING.value
    assert report.missing == (world.other_key_id,)
    assert report.present_key_ids == (world.sender_key_id,)


def test_two_signatures_by_the_same_key_are_refused(world) -> None:
    left, right = world.same_key["att"]
    assert left["key_id"] == right["key_id"] == world.sender_key_id
    assert left["sig"] != right["sig"]
    report = _check(world, world.same_key)
    assert not report.ok
    assert report.reason_code == PendingReason.COSIGN_SAME_KEY.value
    assert world.sender_key_id in report.present_key_ids
    assert report.missing == (world.other_key_id,)


def test_wrong_slot_is_refused_before_it_can_count_as_signed(world) -> None:
    report = _check(world, world.cosigned, slot="poc:other")
    assert not report.ok
    assert report.reason_code == PendingReason.SLOT_MISMATCH.value
    assert report.missing == (world.sender_key_id, world.other_key_id)
    assert report.present_key_ids == ()
