"""Co-signed observations: one statement, one declared slot, two signatures.

Spec p.497: several detached signatures over one body. This PoC requires
exactly two, from two distinct key ids the caller names. Verification reports
which of those key ids has no valid signature.

The frozen ``obs.statement`` record has no ``observation_slot`` field
(see ``_pending_contract``). The declared slot is compared to ``kind``, which
uses the same namespaced-label grammar as ``terms.observation_slots``.

Public keys come from the caller-supplied map, not from the signature block.
A block whose key id is absent, whose payload digest is not the statement
digest, or whose signature does not verify does not count as that signer.
Epoch and audience of each context are the carrier envelope's border check,
not this function: a co-signed body can be carried inside one envelope.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import dumps, parse_hex
from wwaa_core.crypto_pq.public import verify
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap._pending_contract import PendingReason
from wwaa_core.wwap.envelope import payload_digest_for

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
    reason_code: str | None
    present_key_ids: tuple[str, ...]


def verify_cosigned(
    payload: Mapping[str, Any],
    *,
    slot: str,
    expected_key_ids: tuple[str, str],
    keys: Mapping[str, Mapping[str, Any]],
) -> CosignReport:
    """Require two valid signatures on ``slot`` and name any key that is absent.

    One signature is a refusal whose ``missing`` entry is the key that did not
    sign. Two signatures that verify under the same key are a refusal even
    when the signature bytes differ (hedged SLH-DSA).
    """
    if len(expected_key_ids) != 2:
        raise ValueError("co-signing declares exactly two key ids")
    if expected_key_ids[0] == expected_key_ids[1]:
        return _report(False, (), PendingReason.COSIGN_SAME_KEY.value, ())

    try:
        statement = validate("obs.statement", payload["statement"])
    except (SchemaError, KeyError, TypeError):
        return _report(False, expected_key_ids, PendingReason.COSIGN_MISSING.value, ())
    if statement["kind"] != slot:
        return _report(False, expected_key_ids, PendingReason.SLOT_MISMATCH.value, ())

    statement_digest = payload_digest_for("obs.statement", statement)
    blocks = payload.get("att")
    if not isinstance(blocks, list):
        return _report(False, expected_key_ids, PendingReason.COSIGN_MISSING.value, ())

    verified: list[str] = []
    for block in blocks:
        signer = _verified_signer(block, statement_digest, keys)
        if signer is not None:
            verified.append(signer)

    distinct = set(verified)
    missing = tuple(key_id for key_id in expected_key_ids if key_id not in distinct)
    if len(verified) != len(distinct):
        return _report(False, missing, PendingReason.COSIGN_SAME_KEY.value, tuple(verified))
    if missing or distinct != set(expected_key_ids):
        return _report(False, missing, PendingReason.COSIGN_MISSING.value, tuple(verified))
    return _report(True, (), None, expected_key_ids)


def _verified_signer(
    block: Any,
    statement_digest: str,
    keys: Mapping[str, Mapping[str, Any]],
) -> str | None:
    try:
        checked = validate("signature.block", block)
    except (SchemaError, TypeError):
        return None
    context = checked["ctx"]
    if context["purpose"] != _WWAP_PURPOSE or context["payload_digest"] != statement_digest:
        return None
    key_id = checked["key_id"]
    record = keys.get(key_id)
    if record is None:
        return None
    try:
        key_record = validate("key", record)
    except SchemaError:
        return None
    if checked["alg"] != key_record["suite_id"] or context["suite_id"] != key_record["suite_id"]:
        return None
    if not verify(
        key_record["suite_id"],
        parse_hex(key_record["public_key"]),
        dumps(context),
        parse_hex(checked["sig"]),
    ):
        return None
    return key_id


def _report(
    ok: bool,
    missing: tuple[str, ...],
    reason: str | None,
    present: tuple[str, ...],
) -> CosignReport:
    return CosignReport(ok=ok, missing=missing, reason_code=reason, present_key_ids=present)
