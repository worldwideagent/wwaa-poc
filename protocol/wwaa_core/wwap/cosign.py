"""Co-signed observations: one statement, one declared slot, two signatures.

Spec p.497: several detached signatures over one body. This PoC requires
exactly two, from two distinct key ids the caller names. Verification reports
which of those key ids has no valid signature.

``observation_slot`` is the frozen field (contract amendment 1, ruling 7).
``kind`` is a separate label and is not the slot. When ``declared_slots`` is
passed, it is the pinned terms' ``observation_slots``; a statement whose slot
is outside that set is refused before any signature is checked.

Public keys come from the caller-supplied map, not from the signature block.
A block whose key id is absent, whose payload digest is not the statement
digest, or whose signature does not verify does not count as that signer.

Whoever acts on a block checks it here. ``ledger_epoch`` is that verifier's
ledger index. ``verifier_id`` is that verifier's own identity, and every
block's ``audience`` must name it. The inclusive validity window and the
nonce are checked on the block itself. There is no switch that turns those
checks off. A carrier envelope's own border check does not open these blocks.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import dumps, parse_hex, parse_index
from wwaa_core.crypto_pq.public import verify
from wwaa_core.errors import ReasonCode
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap.envelope import NonceStore, payload_digest_for

_WWAP_PURPOSE = SignPurpose.WWAP_ENVELOPE.value


@dataclass(frozen=True, slots=True)
class CosignReport:
    """Result of checking one co-signed observation.

    ``missing`` lists the expected key ids that did not have a valid signature,
    in the order they were declared. ``ok`` is true only when both declared
    keys signed this statement at this slot and no key signed twice.
    """

    ok: bool
    missing: tuple[str, ...]
    reason_code: ReasonCode | None
    present_key_ids: tuple[str, ...]


def verify_cosigned(
    payload: Mapping[str, Any],
    *,
    slot: str,
    expected_key_ids: tuple[str, str],
    keys: Mapping[str, Mapping[str, Any]],
    ledger_epoch: int,
    verifier_id: str,
    nonce_store: NonceStore,
    declared_slots: tuple[str, ...] | None = None,
) -> CosignReport:
    """Require two valid signatures on ``slot`` and name any key that is absent.

    ``slot`` is compared to ``statement["observation_slot"]``, not to ``kind``.
    ``declared_slots``, when omitted, is treated as ``(slot,)`` so a caller that
    already named the slot still verifies. When the caller passes the pinned
    terms' observation slots, a slot outside that set is ``SLOT_MISMATCH``
    before any signature check.

    ``ledger_epoch``, ``verifier_id`` and ``nonce_store`` are required. Each
    block must sit in the inclusive window at ``ledger_epoch``, must name
    ``verifier_id`` as its audience, and must present a new nonce. The nonces
    are stored only when both blocks pass. One signature is a refusal whose
    ``missing`` entry is the key that did not sign. Two signatures that verify
    under the same key are a refusal even when the signature bytes differ
    (hedged SLH-DSA).
    """
    if type(ledger_epoch) is not int:
        raise TypeError("ledger_epoch must be an int ledger index")
    if len(expected_key_ids) != 2:
        raise ValueError("co-signing declares exactly two key ids")
    if expected_key_ids[0] == expected_key_ids[1]:
        return _report(False, (), ReasonCode.COSIGN_SAME_KEY, ())

    try:
        statement = validate("obs.statement", payload["statement"])
    except (SchemaError, KeyError, TypeError):
        return _report(False, expected_key_ids, ReasonCode.COSIGN_MISSING, ())
    allowed = (slot,) if declared_slots is None else declared_slots
    if statement["observation_slot"] != slot or slot not in allowed:
        return _report(False, expected_key_ids, ReasonCode.SLOT_MISMATCH, ())

    statement_digest = payload_digest_for("obs.statement", statement)
    blocks = payload.get("att")
    if not isinstance(blocks, list):
        return _report(False, expected_key_ids, ReasonCode.COSIGN_MISSING, ())

    verified: list[str] = []
    refusal: ReasonCode | None = None
    accepted: list[tuple[str, str]] = []
    for block in blocks:
        signer, reason, nonce = _verified_signer(
            block,
            statement_digest,
            keys,
            ledger_epoch=ledger_epoch,
            verifier_id=verifier_id,
        )
        if signer is None:
            if reason is not None and refusal is None:
                refusal = reason
            continue
        verified.append(signer)
        if nonce is not None:
            accepted.append((signer, nonce))

    distinct = set(verified)
    missing = tuple(key_id for key_id in expected_key_ids if key_id not in distinct)
    if refusal is not None:
        return _report(False, missing, refusal, tuple(verified))
    if len(verified) != len(distinct):
        return _report(False, missing, ReasonCode.COSIGN_SAME_KEY, tuple(verified))
    if missing or distinct != set(expected_key_ids):
        return _report(False, missing, ReasonCode.COSIGN_MISSING, tuple(verified))
    for key_id, nonce in accepted:
        if not nonce_store.remember(key_id, nonce):
            return _report(False, (), ReasonCode.NONCE_REPLAY, expected_key_ids)
    return _report(True, (), None, expected_key_ids)


def _verified_signer(
    block: Any,
    statement_digest: str,
    keys: Mapping[str, Mapping[str, Any]],
    *,
    ledger_epoch: int,
    verifier_id: str,
) -> tuple[str | None, ReasonCode | None, str | None]:
    """Return ``(key id, refusal, nonce)``. A refusal is a window or audience miss.

    A block that does not verify returns ``(None, None, None)`` and does not
    count as a determined refusal.
    """
    try:
        checked = validate("signature.block", block)
    except (SchemaError, TypeError):
        return None, None, None
    context = checked["ctx"]
    if context["purpose"] != _WWAP_PURPOSE or context["payload_digest"] != statement_digest:
        return None, None, None
    window = context["validity_and_fence"]
    start = parse_index(window["not_before"])
    end = parse_index(window["expires_at"])
    if ledger_epoch < start:
        return None, ReasonCode.NOT_YET_VALID, None
    if ledger_epoch > end:
        return None, ReasonCode.VALIDITY_EXPIRED, None
    if context["audience"] != verifier_id:
        return None, ReasonCode.RECIPIENT_NOT_ALLOWED, None
    key_id = checked["key_id"]
    record = keys.get(key_id)
    if record is None:
        return None, None, None
    try:
        key_record = validate("key", record)
    except SchemaError:
        return None, None, None
    if checked["alg"] != key_record["suite_id"] or context["suite_id"] != key_record["suite_id"]:
        return None, None, None
    if not verify(
        key_record["suite_id"],
        parse_hex(key_record["public_key"]),
        dumps(context),
        parse_hex(checked["sig"]),
    ):
        return None, None, None
    return key_id, None, context["nonce"]


def _report(
    ok: bool,
    missing: tuple[str, ...],
    reason: ReasonCode | None,
    present: tuple[str, ...],
) -> CosignReport:
    return CosignReport(ok=ok, missing=missing, reason_code=reason, present_key_ids=present)
