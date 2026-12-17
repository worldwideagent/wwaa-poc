"""Digest function, text form, and the tag registry."""

from __future__ import annotations

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import (
    DOMAIN_TAGS,
    FIXTURE_ASSET_EXPONENT,
    FIXTURE_ASSET_ID,
    SIGNING_CONTEXT,
    SUITES,
    TAGS,
    DigestError,
    digest,
    digest_text,
    object_digest,
    parse_digest_text,
    tag_for,
)
from wwaa_core.types import example_for, record_digest

pytestmark = pytest.mark.unit

_EMPTY_INTENT = (
    "33eb2b94e9a23039d1c1699affea02edb1c4c9a18559f90913d5f592e2e38741"
    "a23d304d1767af50525b4ed92518e0480d2ccd0c0e8d8f6a2b502df0b940deb6"
)
_AB_X = (
    "582ba369417690fee9e3ce266d6e009a2e508fda957636e883a2a8edff17c369"
    "95a7d3b6fa8b8a2bf943a142b89e988cd13f8b7987d6162ca2be028b3a49f29c"
)


def test_known_vectors() -> None:
    assert digest("wwaa-poc/v1/action_intent", b"").hex() == _EMPTY_INTENT
    assert digest("ab", b"x").hex() == _AB_X
    text = digest_text(digest("ab", b"x"))
    assert text == "s512:" + _AB_X
    assert parse_digest_text(text) == digest("ab", b"x")


def test_digest_text_is_lower_case_and_fixed_width() -> None:
    with pytest.raises(DigestError):
        parse_digest_text("s512:" + _AB_X.upper())
    with pytest.raises(DigestError):
        parse_digest_text("s512:" + _AB_X[:-1])
    with pytest.raises(DigestError):
        digest("a", b"")
    with pytest.raises(DigestError):
        digest("a\x00b", b"")


def test_object_digest_uses_the_registered_tag() -> None:
    body = {"b": 1, "a": 2}
    raw = dumps(body)
    assert object_digest("key", body) == object_digest("key", {"a": 2, "b": 1})
    assert object_digest("key", body) == object_digest("key", raw)
    assert object_digest("key", body) == digest(TAGS["key"], raw)
    with pytest.raises(DigestError):
        object_digest("merkle.root", body)
    assert tag_for("merkle.root") == DOMAIN_TAGS["merkle.root"]
    with pytest.raises(DigestError):
        tag_for("no.such.type")


def test_signature_bytes_do_not_change_the_record_digest() -> None:
    left = example_for("signature.block")
    right = example_for("signature.block")
    right["sig"] = "ab" * 16
    assert record_digest("signature.block", left) == record_digest("signature.block", right)
    right["key_id"] = "s512:" + "ab" * 64
    assert record_digest("signature.block", left) != record_digest("signature.block", right)


def test_suite_table_and_fixture_asset() -> None:
    assert SUITES["slh-dsa-shake-128s"]["signature_bytes"] == 7856
    assert SUITES["slh-dsa-shake-128f"]["signature_bytes"] == 17088
    assert SUITES["frodokem-640-shake-salted"]["ciphertext_bytes"] == 9752
    assert SIGNING_CONTEXT == b"wwaa-poc/v1"
    assert FIXTURE_ASSET_ID == "knc:fixture:wwaa-poc"
    assert FIXTURE_ASSET_EXPONENT == 6
