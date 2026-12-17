"""Border checks for one signed envelope: tamper, window, audience, replay, snapshot."""

from __future__ import annotations

import copy
from dataclasses import replace

import pytest
from wwaa_core.canonical import CanonicalError, dumps
from wwaa_core.errors import Decision, ReasonCode, SubState
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.examples import D
from wwaa_core.wwap import (
    MemoryNonceStore,
    prepare_signed_context,
    signed_context_bytes,
    verify_envelope,
)
from wwaa_core.wwap._codec import schema

pytestmark = pytest.mark.crypto

# Every scalar the interest envelope carries. A walker that skips a nested
# object fails this set before any signature is checked.
_LEAVES = {
    "schema",
    "v",
    "type",
    "payload.schema",
    "payload.topic_prefix",
    "payload.coarse_scope",
    "payload.max_results",
    "att[0].schema",
    "att[0].alg",
    "att[0].key_id",
    "att[0].sig",
    "att[0].ctx.schema",
    "att[0].ctx.protocol_id",
    "att[0].ctx.profile_version",
    "att[0].ctx.suite_id",
    "att[0].ctx.execution_domain_digest",
    "att[0].ctx.account_id",
    "att[0].ctx.policy_epoch",
    "att[0].ctx.authority_id",
    "att[0].ctx.purpose",
    "att[0].ctx.audience",
    "att[0].ctx.operation_id",
    "att[0].ctx.nonce",
    "att[0].ctx.validity_and_fence.not_before",
    "att[0].ctx.validity_and_fence.expires_at",
    "att[0].ctx.validity_and_fence.writer_fence",
    "att[0].ctx.keyset_commitment",
    "att[0].ctx.payload_digest",
}


def _verify(world, envelope=None, **kwargs):
    return verify_envelope(
        world.envelope if envelope is None else envelope,
        snapshot=kwargs.pop("snapshot", world.snapshot),
        audience=kwargs.pop("audience", world.audience),
        ledger_epoch=kwargs.pop("ledger_epoch", world.ledger_epoch),
        nonce_store=kwargs.pop("store", MemoryNonceStore()),
    )


def _tokens(path: str) -> list[str | int]:
    out: list[str | int] = []
    buf = ""
    index = 0
    while index < len(path):
        char = path[index]
        if char == ".":
            if buf:
                out.append(buf)
                buf = ""
            index += 1
            continue
        if char == "[":
            if buf:
                out.append(buf)
                buf = ""
            end = path.index("]", index)
            out.append(int(path[index + 1 : end]))
            index = end + 1
            continue
        buf += char
        index += 1
    if buf:
        out.append(buf)
    return out


def _set(root: dict, path: str, value: object) -> None:
    cursor = root
    tokens = _tokens(path)
    for token in tokens[:-1]:
        cursor = cursor[token]
    cursor[tokens[-1]] = value


def _leaves(value: object, prefix: str = ""):
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            yield from _leaves(item, path)
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            yield from _leaves(item, f"{prefix}[{index}]")
        return
    yield prefix, value


def _mutate(value: object) -> object:
    """A different well-typed-looking value. Hex and digests remain lowercase."""
    if isinstance(value, str):
        if not value:
            return "x"
        return value[:-1] + ("1" if value[-1] == "0" else "0")
    if type(value) is int:
        return value + 1
    if value is None:
        return D(99)
    raise AssertionError(f"unexpected leaf type {type(value).__name__}")


def _flip_last(text: str) -> str:
    return text[:-1] + ("1" if text[-1] == "0" else "0")


def test_signed_context_bytes_are_canonical_and_repeatable() -> None:
    """The signer input is JCS of the context. Building it twice is the same bytes."""
    payload = {
        "schema": schema("route.interest"),
        "topic_prefix": "poc",
        "coarse_scope": "poc:summary",
        "max_results": "20",
    }
    kwargs = {
        "suite_id": "slh-dsa-shake-128f",
        "execution_domain_digest": D(1),
        "account_id": "acct-a",
        "policy_epoch": 1,
        "authority_id": "authority-a",
        "audience": "acct-b",
        "operation_id": "op-interest-1",
        "nonce": b"\x11" * 16,
        "not_before": 10,
        "expires_at": 20,
        "keyset_commitment": D(2),
        "payload_type": "route.interest",
        "payload": payload,
    }
    first = signed_context_bytes(**kwargs)
    second = signed_context_bytes(**kwargs)
    assert first == second
    assert first == prepare_signed_context(**kwargs).canonical_bytes
    assert first == dumps(prepare_signed_context(**kwargs).context)


def test_happy_path_allows_once(world) -> None:
    store = MemoryNonceStore()
    result = _verify(world, store=store)
    assert result.decision is Decision.ALLOW
    assert result.reason_code is None
    assert result.parsed_reason() is None
    assert result.operation_id == "op-interest-1"
    assert result.envelope is not None
    assert result.envelope["type"] == "route.interest"
    assert store.seen(world.sender_key_id, result.envelope["att"][0]["ctx"]["nonce"])


def test_every_leaf_tamper_is_rejected(world) -> None:
    found = dict(_leaves(world.envelope))
    assert set(found) == _LEAVES
    for path, original in found.items():
        tampered = copy.deepcopy(world.envelope)
        _set(tampered, path, _mutate(original))
        try:
            result = _verify(world, tampered)
        except (SchemaError, CanonicalError):
            continue
        assert result.decision is Decision.DENY, path
        assert result.envelope is None


def test_payload_tamper_is_digest_mismatch_even_though_the_signature_still_matches(world) -> None:
    """The signature covers the payload digest, not the payload bytes.

    Changing only the payload leaves a valid signature. The border has to
    recompute the digest or it would accept the altered body.
    """
    tampered = copy.deepcopy(world.envelope)
    tampered["payload"]["topic_prefix"] = "poc-other"
    result = _verify(world, tampered)
    assert result.decision is Decision.DENY
    assert result.parsed_reason() is ReasonCode.PAYLOAD_DIGEST_MISMATCH


def test_replay_is_rejected_and_keeps_the_first_admission(world) -> None:
    store = MemoryNonceStore()
    assert _verify(world, store=store).decision is Decision.ALLOW
    again = _verify(world, store=store)
    assert again.decision is Decision.DENY
    assert again.parsed_reason() is ReasonCode.NONCE_REPLAY


def test_wrong_audience_is_rejected_and_does_not_consume_the_nonce(world) -> None:
    store = MemoryNonceStore()
    wrong = _verify(world, store=store, audience="acct-c")
    assert wrong.decision is Decision.DENY
    assert wrong.parsed_reason() is ReasonCode.RECIPIENT_NOT_ALLOWED
    assert _verify(world, store=store).decision is Decision.ALLOW


def test_validity_window_is_inclusive_in_ledger_epochs(world) -> None:
    early = _verify(world, ledger_epoch=9)
    assert early.decision is Decision.DENY
    assert early.parsed_reason() is ReasonCode.NOT_YET_VALID
    late = _verify(world, ledger_epoch=21)
    assert late.decision is Decision.DENY
    assert late.parsed_reason() is ReasonCode.VALIDITY_EXPIRED
    for epoch in (10, 15, 20):
        assert _verify(world, ledger_epoch=epoch).decision is Decision.ALLOW


def test_expired_and_early_do_not_consume_the_nonce(world) -> None:
    store = MemoryNonceStore()
    assert _verify(world, store=store, ledger_epoch=9).decision is Decision.DENY
    assert _verify(world, store=store, ledger_epoch=21).decision is Decision.DENY
    assert _verify(world, store=store, ledger_epoch=15).decision is Decision.ALLOW


def test_stale_snapshot_is_indeterminate_and_does_not_consume_the_nonce(world) -> None:
    store = MemoryNonceStore()
    stale = _verify(world, store=store, snapshot=replace(world.snapshot, stale=True))
    assert stale.decision is Decision.INDETERMINATE
    assert stale.parsed_reason() is ReasonCode.STATUS_WATERMARK_STALE
    assert stale.sub_state is SubState.STALE
    assert stale.envelope is None
    assert _verify(world, store=store).decision is Decision.ALLOW


@pytest.mark.xfail(strict=True, reason="finding 27")
def test_finding_27_keyset_must_hash_to_the_attested_commitment(world) -> None:
    """An extra delegate under an unchanged commitment string is not that keyset."""
    keyset = copy.deepcopy(dict(world.snapshot.keyset))
    keyset["delegate_key_ids"] = [world.sender_key_id, world.other_key_id]
    keys = copy.deepcopy(dict(world.snapshot.keys))
    keys[world.other_key_id] = world.cosign_keys[world.other_key_id]
    result = _verify(world, snapshot=replace(world.snapshot, keyset=keyset, keys=keys))
    assert result.decision is Decision.DENY
    assert result.parsed_reason() is ReasonCode.KEY_NOT_IN_KEYSET
    assert result.envelope is None


@pytest.mark.xfail(strict=True, reason="finding 28")
def test_finding_28_epoch_above_the_snapshot_is_stale(world) -> None:
    """A higher policy epoch means this snapshot is behind, so the answer is not final."""
    policy = copy.deepcopy(dict(world.snapshot.policy_state))
    policy["policy_epoch"] = "0"
    store = MemoryNonceStore()
    result = _verify(world, store=store, snapshot=replace(world.snapshot, policy_state=policy))
    assert result.decision is Decision.INDETERMINATE
    assert result.parsed_reason() is ReasonCode.STATUS_WATERMARK_STALE
    assert result.sub_state is SubState.STALE
    assert result.envelope is None
    assert _verify(world, store=store).decision is Decision.ALLOW


def test_fresh_snapshot_with_a_newer_epoch_is_superseded(world) -> None:
    policy = copy.deepcopy(dict(world.snapshot.policy_state))
    policy["policy_epoch"] = "2"
    result = _verify(world, snapshot=replace(world.snapshot, policy_state=policy))
    assert result.decision is Decision.DENY
    assert result.parsed_reason() is ReasonCode.POLICY_EPOCH_SUPERSEDED


def test_key_absent_from_the_snapshot_keyset_is_denied(world) -> None:
    keyset = copy.deepcopy(dict(world.snapshot.keyset))
    keyset["delegate_key_ids"] = []
    result = _verify(world, snapshot=replace(world.snapshot, keyset=keyset))
    assert result.decision is Decision.DENY
    assert result.parsed_reason() is ReasonCode.KEY_NOT_IN_KEYSET


def test_public_key_comes_from_the_snapshot_not_the_envelope(world) -> None:
    public_key = world.snapshot.keys[world.sender_key_id]["public_key"]
    assert public_key not in dumps(world.envelope).decode("ascii")
    keys = copy.deepcopy(dict(world.snapshot.keys))
    record = copy.deepcopy(dict(keys[world.sender_key_id]))
    record["public_key"] = world.cosign_keys[world.other_key_id]["public_key"]
    keys[world.sender_key_id] = record
    result = _verify(world, snapshot=replace(world.snapshot, keys=keys))
    assert result.decision is Decision.DENY
    assert result.parsed_reason() is ReasonCode.KEY_NOT_IN_KEYSET


def test_bad_signature_is_rejected_and_does_not_consume_the_nonce(world) -> None:
    tampered = copy.deepcopy(world.envelope)
    tampered["att"][0]["sig"] = _flip_last(tampered["att"][0]["sig"])
    store = MemoryNonceStore()
    bad = _verify(world, tampered, store=store)
    assert bad.decision is Decision.DENY
    assert bad.parsed_reason() is ReasonCode.EVIDENCE_SIGNATURE_INVALID
    assert _verify(world, store=store).decision is Decision.ALLOW


def test_canonical_bytes_round_trip(world) -> None:
    result = _verify(world, dumps(world.envelope))
    assert result.decision is Decision.ALLOW


def test_noncanonical_and_duplicate_key_bytes_are_rejected(world) -> None:
    raw = dumps(world.envelope)
    with pytest.raises(CanonicalError):
        _verify(world, raw.replace(b"{", b"{ ", 1))
    with pytest.raises(CanonicalError):
        _verify(world, raw.replace(b"{", b'{"schema":"x",', 1))


def test_bool_ledger_epoch_is_rejected(world) -> None:
    store = MemoryNonceStore()
    with pytest.raises(TypeError):
        _verify(world, store=store, ledger_epoch=True)
    assert _verify(world, store=store).decision is Decision.ALLOW


def test_payload_one_byte_over_the_cap_is_refused() -> None:
    """131,072 canonical payload bytes pass the cap. 131,073 do not (ruling 11).

    ``{"pad":"<n a's>"}`` is n+10 bytes. The under-cap body is then refused as
    the wrong record type, which is a different error from the byte cap.
    """
    under = {"pad": "a" * (131072 - 10)}
    over = {"pad": "a" * (131073 - 10)}
    assert len(dumps(under)) == 131072
    assert len(dumps(over)) == 131073
    envelope = {
        "schema": schema("wwap.envelope"),
        "v": 1,
        "type": "route.interest",
        "payload": under,
        "att": [],
    }
    with pytest.raises(SchemaError) as under_err:
        validate("wwap.envelope", envelope)
    assert "byte cap" not in str(under_err.value)
    envelope["payload"] = over
    with pytest.raises(SchemaError) as over_err:
        validate("wwap.envelope", envelope)
    assert "byte cap" in str(over_err.value)


def test_missing_signature_block_is_rejected(world) -> None:
    unsigned = copy.deepcopy(world.envelope)
    unsigned["att"] = []
    result = _verify(world, unsigned)
    assert result.decision is Decision.DENY
    assert result.parsed_reason() is ReasonCode.EVIDENCE_SIGNATURE_INVALID
