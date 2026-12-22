"""Signed WWAP envelopes and the border check that admits them.

The node builds an unsigned body and the canonical signed-context bytes, then
asks the isolated signer to sign those bytes. This module never holds a key.

Inbound checks, in order (a PoC reading of appendix B.1; the signature
preimage is the plan's, not that note's):

1. Strict parse. Bytes must be canonical. A dict is validated as ``wwap.envelope``.
2. A stale account snapshot stops the border: INDETERMINATE,
   ``STATUS_WATERMARK_STALE`` (spec pp.110-111, review U-09). No rejection
   and no acceptance is decided from a stale watermark.
3. One signature block, and its ``payload_digest`` equals the object digest
   of the payload (spec p.555: digests exclude signatures).
4. Audience, then the validity window against a caller-supplied ledger epoch.
   The window is inclusive. This is not a wall clock.
5. Sender account, policy epoch, keyset commitment and public key come from
   the snapshot, never from the envelope (spec p.576, review U-09).
6. Pure SLH-DSA verification via ``wwaa_core.crypto_pq.public.verify``.
7. Replay: the pair (signer key id, nonce) is stored only after the signature
   verifies (review U-13, spec p.471). A second presentation is a rejection.

A bad signature, a wrong audience or a replay is a rejection with its
``ReasonCode``. The seven border codes added in contract amendment 1 are
members of that registry.
"""

from __future__ import annotations

import threading
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from wwaa_core.canonical import dumps, format_hex, loads_strict, parse_hex, parse_index
from wwaa_core.crypto_pq.public import verify
from wwaa_core.dst import digest_text
from wwaa_core.errors import Decision, ReasonCode, SubState
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap._codec import as_index, schema

_WWAP_PURPOSE = SignPurpose.WWAP_ENVELOPE.value


class NonceStore(Protocol):
    """Durable replay set the border consults. Production storage is the node's.

    The pair is (signer key id, nonce), kept at least until the envelope's
    expiry (review U-13). This interface does not expire entries; the caller
    drops them when the ledger epoch passes the validity window.
    """

    def seen(self, signer_key_id: str, nonce: str) -> bool:
        """True when this signer key has already presented this nonce."""

    def remember(self, signer_key_id: str, nonce: str) -> bool:
        """Record the pair. Return True if it was new, False if it was already stored."""


class MemoryNonceStore:
    """Process-local nonce store for tests and a single-node dry run."""

    def __init__(self) -> None:
        self._seen: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    def seen(self, signer_key_id: str, nonce: str) -> bool:
        with self._lock:
            return (signer_key_id, nonce) in self._seen

    def remember(self, signer_key_id: str, nonce: str) -> bool:
        pair = (signer_key_id, nonce)
        with self._lock:
            if pair in self._seen:
                return False
            self._seen.add(pair)
            return True


@dataclass(frozen=True, slots=True)
class AccountSnapshot:
    """Checkpoint-attested account view supplied by the caller.

    ``policy_state`` is an ``account.policy_state`` record, ``keyset`` is a
    ``keyset`` record, and ``keys`` maps a key id (digest text) to a ``key``
    record. The public key bytes live only in ``keys``. ``stale`` is the
    caller's watermark judgement: when it is set, the border returns
    INDETERMINATE and stops (spec pp.110-111). A live receiver supplies its
    execution domain and the sender's current writer fence from trusted state.
    A key-only snapshot is insufficient for live peer admission.
    """

    policy_state: Mapping[str, Any]
    keyset: Mapping[str, Any]
    keys: Mapping[str, Mapping[str, Any]]
    stale: bool = False
    execution_domain_digest: str | None = None
    active_writer_fence: str | None = None


@dataclass(frozen=True, slots=True)
class BorderResult:
    """Outcome of one border check. ``decision`` is never implied by a missing field.

    ``reason_code`` is a ``ReasonCode``. It is None only when ``decision`` is
    ALLOW. ``envelope`` is the validated body on ALLOW and None otherwise.
    """

    decision: Decision
    reason_code: ReasonCode | None
    sub_state: SubState | None
    operation_id: str | None
    envelope: dict[str, Any] | None

    def parsed_reason(self) -> ReasonCode | None:
        """The reason code. None only when the decision is ALLOW."""
        return self.reason_code


@dataclass(frozen=True, slots=True)
class SigningMaterial:
    """Canonical bytes the signer signs, and the context object those bytes are.

    ``canonical_bytes`` is JCS of ``context``. The signer signs them with
    ``sign_with_ctx_str(..., b"wwaa-poc/v1")``. This object holds no key.
    """

    context: dict[str, Any]
    canonical_bytes: bytes


def key_id_for(key_record: Mapping[str, Any]) -> str:
    """Key id: object digest of the key record (see ``dst.py``).

    Review U-07's raw ``suite_id || public_key`` preimage is not used.
    """
    return digest_text(record_digest("key", dict(key_record)))


def keyset_commitment_for(keyset: Mapping[str, Any]) -> str:
    """Keyset commitment: object digest of the keyset record."""
    return digest_text(record_digest("keyset", dict(keyset)))


def payload_digest_for(type_id: str, payload: Mapping[str, Any]) -> str:
    """Typed object digest of a payload. Signature bytes are not an input."""
    return digest_text(record_digest(type_id, dict(payload)))


def unsigned_envelope(type_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate ``payload`` as ``type_id`` and wrap it in an unsigned envelope.

    ``att`` is empty. The signer has not been asked yet.
    """
    return validate(
        "wwap.envelope",
        {
            "schema": schema("wwap.envelope"),
            "v": 1,
            "type": type_id,
            "payload": payload,
            "att": [],
        },
    )


def prepare_signed_context(
    *,
    suite_id: str,
    execution_domain_digest: str,
    account_id: str,
    policy_epoch: int | str,
    authority_id: str,
    audience: str,
    operation_id: str,
    nonce: bytes,
    not_before: int | str,
    expires_at: int | str,
    keyset_commitment: str,
    payload_type: str,
    payload: Mapping[str, Any],
    writer_fence: str | None = None,
    purpose: str = _WWAP_PURPOSE,
) -> SigningMaterial:
    """Build the signed context and its canonical bytes.

    ``payload_digest`` is the object digest of ``payload`` under ``payload_type``.
    ``nonce`` is 16 to 64 raw bytes (review U-15); the wire form is lower-case hex.
    ``execution_domain_digest`` is supplied by the caller: its preimage is not
    frozen (CONTRACTS.md).
    """
    if not isinstance(nonce, bytes) or not 16 <= len(nonce) <= 64:
        raise ValueError("nonce must be 16 to 64 bytes")
    context = validate(
        "signed.context",
        {
            "schema": schema("signed.context"),
            "protocol_id": "wwaa-poc",
            "profile_version": "1",
            "suite_id": suite_id,
            "execution_domain_digest": execution_domain_digest,
            "account_id": account_id,
            "policy_epoch": as_index(policy_epoch),
            "authority_id": authority_id,
            "purpose": purpose,
            "audience": audience,
            "operation_id": operation_id,
            "nonce": format_hex(nonce),
            "validity_and_fence": {
                "not_before": as_index(not_before),
                "expires_at": as_index(expires_at),
                "writer_fence": writer_fence,
            },
            "keyset_commitment": keyset_commitment,
            "payload_digest": payload_digest_for(payload_type, payload),
        },
    )
    raw = dumps(context)
    return SigningMaterial(context=context, canonical_bytes=raw)


def signed_context_bytes(**kwargs: Any) -> bytes:
    """Canonical JCS bytes of the signed context. The signer signs these bytes."""
    return prepare_signed_context(**kwargs).canonical_bytes


def attach_signature(
    envelope: Mapping[str, Any],
    material: SigningMaterial,
    *,
    key_id: str,
    signature: bytes,
) -> dict[str, Any]:
    """Return the envelope with one detached signature block appended.

    Refuses to attach a context whose payload digest is not the digest of
    this envelope's payload. Still does not check the signature: the signer
    produced ``signature`` and the border checks it.
    """
    if not isinstance(signature, bytes) or not signature:
        raise ValueError("signature must be non-empty bytes")
    payload_digest = payload_digest_for(str(envelope["type"]), envelope["payload"])
    if material.context["payload_digest"] != payload_digest:
        raise ValueError("signed context does not bind this payload")
    block = {
        "schema": schema("signature.block"),
        "alg": material.context["suite_id"],
        "key_id": key_id,
        "sig": format_hex(signature),
        "ctx": material.context,
    }
    body = {
        "schema": schema("wwap.envelope"),
        "v": envelope["v"],
        "type": envelope["type"],
        "payload": envelope["payload"],
        "att": [*list(envelope["att"]), block],
    }
    return validate("wwap.envelope", body)


def verify_envelope(
    envelope: Mapping[str, Any] | bytes,
    *,
    snapshot: AccountSnapshot,
    audience: str,
    ledger_epoch: int,
    nonce_store: NonceStore,
    allowed_types: Collection[str] | None = None,
) -> BorderResult:
    """Admit one inbound envelope, or reject it, or stop on a stale snapshot.

    ``audience`` is this border's own account id. ``ledger_epoch`` is a ledger
    index, not a wall-clock time. The public key and the policy epoch are read
    from ``snapshot`` only. A channel-bound receiver supplies its local
    ``allowed_types``. An empty set denies every payload on that channel.
    """
    if type(ledger_epoch) is not int:
        raise TypeError("ledger_epoch must be an int ledger index")
    body = _parse_envelope(envelope)
    operation_id = _operation_id(body)
    if snapshot.stale:
        return _stop(ReasonCode.STATUS_WATERMARK_STALE, operation_id)

    if len(body["att"]) != 1:
        return _deny(ReasonCode.EVIDENCE_SIGNATURE_INVALID, operation_id)
    block = body["att"][0]
    context = block["ctx"]
    operation_id = context["operation_id"]

    if context["payload_digest"] != payload_digest_for(body["type"], body["payload"]):
        return _deny(ReasonCode.PAYLOAD_DIGEST_MISMATCH, operation_id)
    if context["audience"] != audience:
        return _deny(ReasonCode.RECIPIENT_NOT_ALLOWED, operation_id)
    if allowed_types is not None and body["type"] not in allowed_types:
        return _deny(ReasonCode.GRANT_RESTRICTED, operation_id)
    if (
        snapshot.execution_domain_digest is not None
        and context["execution_domain_digest"] != snapshot.execution_domain_digest
    ):
        return _deny(ReasonCode.EVIDENCE_SIGNATURE_INVALID, operation_id)

    window = context["validity_and_fence"]
    start = parse_index(window["not_before"])
    end = parse_index(window["expires_at"])
    if ledger_epoch < start:
        return _deny(ReasonCode.NOT_YET_VALID, operation_id)
    if ledger_epoch > end:
        return _deny(ReasonCode.VALIDITY_EXPIRED, operation_id)

    policy = validate("account.policy_state", snapshot.policy_state)
    keyset = validate("keyset", snapshot.keyset)
    if context["account_id"] != policy["account_id"]:
        return _deny(ReasonCode.PRINCIPAL_MISMATCH, operation_id)
    # A higher epoch means this snapshot is behind the signer. That is not a
    # final refusal. A lower epoch is a real supersession. The keyset record's
    # own policy_epoch is not compared: an epoch bump can leave it behind
    # while the keyset bytes remain the committed ones.
    envelope_epoch = parse_index(context["policy_epoch"])
    snapshot_epoch = parse_index(policy["policy_epoch"])
    if envelope_epoch > snapshot_epoch:
        return _stop(ReasonCode.STATUS_WATERMARK_STALE, operation_id)
    if envelope_epoch < snapshot_epoch:
        return _deny(ReasonCode.POLICY_EPOCH_SUPERSEDED, operation_id)
    attested = keyset_commitment_for(keyset)
    if (
        attested != policy["keyset_commitment"]
        or context["keyset_commitment"] != attested
        or keyset["account_id"] != policy["account_id"]
    ):
        return _deny(ReasonCode.KEY_NOT_IN_KEYSET, operation_id)
    if context["purpose"] != _WWAP_PURPOSE:
        return _deny(ReasonCode.GRANT_RESTRICTED, operation_id)

    key_id = block["key_id"]
    if key_id not in keyset["delegate_key_ids"] or key_id not in snapshot.keys:
        return _deny(ReasonCode.KEY_NOT_IN_KEYSET, operation_id)
    key_record = validate("key", snapshot.keys[key_id])
    if key_id_for(key_record) != key_id:
        return _deny(ReasonCode.KEY_NOT_IN_KEYSET, operation_id)
    if block["alg"] != key_record["suite_id"] or context["suite_id"] != key_record["suite_id"]:
        return _deny(ReasonCode.EVIDENCE_SIGNATURE_INVALID, operation_id)

    message = dumps(context)
    signature = parse_hex(block["sig"])
    public_key = parse_hex(key_record["public_key"])
    if not verify(key_record["suite_id"], public_key, message, signature):
        return _deny(ReasonCode.EVIDENCE_SIGNATURE_INVALID, operation_id)
    # Authenticate the epoch and key before reporting a stale writer. Refusal
    # must not spend a nonce that the current writer may still need.
    if snapshot.active_writer_fence is not None and window["writer_fence"] != snapshot.active_writer_fence:
        return _deny(ReasonCode.WRITER_FENCED, operation_id)
    if not nonce_store.remember(key_id, context["nonce"]):
        return _deny(ReasonCode.NONCE_REPLAY, operation_id)

    return BorderResult(
        decision=Decision.ALLOW,
        reason_code=None,
        sub_state=None,
        operation_id=operation_id,
        envelope=body,
    )


def _parse_envelope(envelope: Mapping[str, Any] | bytes) -> dict[str, Any]:
    if isinstance(envelope, bytes):
        parsed = loads_strict(envelope, reject_noncanonical=True)
        if not isinstance(parsed, dict):
            raise SchemaError("wwap.envelope", "expected an object")
        envelope = parsed
    elif not isinstance(envelope, Mapping):
        raise TypeError("envelope must be a mapping or canonical bytes")
    return validate("wwap.envelope", envelope)


def _operation_id(body: Mapping[str, Any]) -> str | None:
    att = body.get("att") or []
    if not att:
        return None
    context = att[0].get("ctx")
    if isinstance(context, dict) and isinstance(context.get("operation_id"), str):
        return context["operation_id"]
    return None


def _deny(reason: ReasonCode, operation_id: str | None) -> BorderResult:
    return BorderResult(
        decision=Decision.DENY,
        reason_code=reason,
        sub_state=None,
        operation_id=operation_id,
        envelope=None,
    )


def _stop(reason: ReasonCode, operation_id: str | None) -> BorderResult:
    return BorderResult(
        decision=Decision.INDETERMINATE,
        reason_code=reason,
        sub_state=SubState.STALE,
        operation_id=operation_id,
        envelope=None,
    )


