"""Validator signatures and threshold quorum finality for local checkpoints.

Honesty note:
- This module implements threshold finality (2-of-3 in the demo) over a
  genesis-pinned validator set on a local, permissioned chain run by one
  operator on one machine. It is NOT a public blockchain and NOT Byzantine-
  fault-tolerant: 2-of-3 tolerates one crashed validator, whereas one
  malicious validator colluding with the sequencer can produce a detectable
  fork (see ``wwaa_ledger.evidence``).
- The public WWAA v5.3 draft defines no native blockchain or validator set
  (p. 71); the closest construct is the internal-quorum verifier profile
  (p. 241), where common administrative control may remain. The 2-of-3
  validator design comes from the design brief.
- Each validator signs the canonical 14-field ``signed.context`` object
  (spec p. 443) under context string ``wwaa-poc/v1`` with purpose
  ``CHECKPOINT``, which is allow-listed exclusively for ``KeyRole.VALIDATOR``.
- Production checkpoints require ``slh-dsa-shake-128s`` (NIST category 1,
  a design-brief choice below the spec's p. 442 candidate tiers). Per plan
  ruling 9, a clearly labelled ``test-128f`` profile permits real
  ``slh-dsa-shake-128f`` signatures so multi-block unit tests execute rapidly;
  production verification always rejects ``test-128f`` votes.
- This module never imports ``wwaa_core.crypto_pq.secret`` so read-only
  protocol services (nodes, inspector, watchtower, sequencer) can verify
  quorums without pulling secret-key code into their import graph.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, format_hex, format_index, parse_hex, parse_index
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.dst import DigestError, digest_text, parse_digest_text
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import PURPOSE_ALLOWLIST, KeyRole, SignPurpose

SignFn = Callable[[str, bytes], bytes]
VerifyFn = Callable[[str, bytes, bytes, bytes], bool]

_VALIDATOR_VOTE_SCHEMA = "wwaa-poc/validator.signature/1"
_VALIDATOR_VOTE_KEYS = frozenset({"schema", "body_digest", "signature"})
_DEFAULT_VOTE_WINDOW_EPOCHS = 1000


class QuorumError(ValueError):
    """Raised when constructing a validator set, context, or vote fails."""


class SigningProfile(Enum):
    """Declared signature profile for a checkpoint block (plan ruling 9).

    ``PRODUCTION_128S`` is the mandatory profile for production, demo, and
    golden-chain checkpoints. ``TEST_128F`` is a clearly labelled test-only
    profile using real SLH-DSA-SHAKE-128f signatures.
    """

    PRODUCTION_128S = "production-128s"
    TEST_128F = "test-128f"

    @property
    def suite_id(self) -> str:
        """Return the frozen wire suite id required by this profile."""
        if self is SigningProfile.PRODUCTION_128S:
            return SUITE_SLH_DSA_128S
        return SUITE_SLH_DSA_128F

    @property
    def is_test_profile(self) -> bool:
        """True only for the labelled test profile."""
        return self is SigningProfile.TEST_128F

    @classmethod
    def parse(cls, value: SigningProfile | str) -> SigningProfile:
        """Coerce a profile enum or its wire string, failing closed on unknowns."""
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            for member in cls:
                if member.value == value:
                    return member
        raise QuorumError(f"unknown signing profile: {value!r}")

    @classmethod
    def from_suite(cls, suite_id: str) -> SigningProfile:
        """Map a signature suite id to its corresponding signing profile."""
        if suite_id == SUITE_SLH_DSA_128S:
            return cls.PRODUCTION_128S
        if suite_id == SUITE_SLH_DSA_128F:
            return cls.TEST_128F
        raise QuorumError(f"unsupported checkpoint signature suite: {suite_id!r}")


@dataclass(frozen=True, slots=True)
class VoteRejection:
    """Diagnostic record for one vote that did not count toward quorum."""

    index: int
    key_id: str | None
    reason: str


@dataclass(frozen=True, slots=True)
class VoteCheckResult:
    """Outcome of verifying a single validator vote."""

    valid: bool
    key_id: str | None
    suite_id: str | None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class QuorumResult:
    """Outcome of evaluating quorum finality for a checkpoint block."""

    finalized: bool
    signing_profile: SigningProfile
    threshold: int
    valid_count: int
    accepted_key_ids: tuple[str, ...]
    rejected: tuple[VoteRejection, ...]
    validator_set_digest: str
    reason: str | None = None


def key_id_for(key_record: Mapping[str, Any]) -> str:
    """Return ``s512:`` object digest of a validated ``key`` record."""
    validated = validate("key", dict(key_record))
    return digest_text(record_digest("key", validated))


def build_validator_set(
    key_records: Sequence[Mapping[str, Any]],
    *,
    threshold: int,
) -> dict[str, Any]:
    """Build and validate a ``validator_set`` record from enrolled validator key records."""
    if not key_records:
        raise QuorumError("validator set requires at least one key record")
    key_ids = [key_id_for(record) for record in key_records]
    return validate(
        "validator_set",
        {
            "schema": "wwaa-poc/validator_set/1",
            "threshold": threshold,
            "key_ids": key_ids,
        },
    )


def validator_set_digest(validator_set: Mapping[str, Any]) -> str:
    """Return the ``s512:`` object digest of a validated ``validator_set`` record."""
    validated = validate("validator_set", dict(validator_set))
    return digest_text(record_digest("validator_set", validated))


def checkpoint_slot_id(body: Mapping[str, Any]) -> str:
    """Derive the canonical operation id binding a vote to a checkpoint coordinate."""
    validated = validate("ledger.checkpoint", dict(body))
    return f"checkpoint:{validated['log_namespace']}:{validated['branch_id']}:{validated['sequence']}"


def build_checkpoint_signed_context(
    body: Mapping[str, Any],
    *,
    validator_id: str,
    execution_domain_digest: str,
    signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
    nonce: bytes | None = None,
    not_before: int | str | None = None,
    expires_at: int | str | None = None,
    audience: str | None = None,
) -> dict[str, Any]:
    """Construct the canonical 14-field ``signed.context`` for a validator vote.

    Purpose is pinned to ``SignPurpose.CHECKPOINT`` (the sole purpose allow-listed
    for ``KeyRole.VALIDATOR``). ``keyset_commitment`` binds the checkpoint's
    ``validator_set_digest`` and ``payload_digest`` binds the signature-free
    checkpoint body digest.
    """
    profile = SigningProfile.parse(signing_profile)
    if SignPurpose.CHECKPOINT not in PURPOSE_ALLOWLIST[KeyRole.VALIDATOR]:
        raise QuorumError("CHECKPOINT purpose is not allow-listed for validator keys")

    validated_body = validate("ledger.checkpoint", dict(body))
    body_digest = digest_text(record_digest("ledger.checkpoint", validated_body))
    issued_at_int = parse_index(validated_body["issued_at"])
    nb_str = _coerce_index(not_before, default=issued_at_int)
    exp_str = _coerce_index(expires_at, default=parse_index(nb_str) + _DEFAULT_VOTE_WINDOW_EPOCHS)

    raw_nonce = secrets.token_bytes(16) if nonce is None else nonce
    if not isinstance(raw_nonce, bytes) or not 16 <= len(raw_nonce) <= 64:
        raise QuorumError("nonce must be 16..64 bytes")

    ctx = {
        "schema": "wwaa-poc/signed.context/1",
        "protocol_id": "wwaa-poc",
        "profile_version": "1",
        "suite_id": profile.suite_id,
        "execution_domain_digest": execution_domain_digest,
        "account_id": validator_id,
        "policy_epoch": validated_body["epoch"],
        "authority_id": validated_body["issuer"],
        "purpose": SignPurpose.CHECKPOINT.value,
        "audience": validated_body["log_namespace"] if audience is None else audience,
        "operation_id": checkpoint_slot_id(validated_body),
        "nonce": format_hex(raw_nonce),
        "validity_and_fence": {
            "not_before": nb_str,
            "expires_at": exp_str,
            "writer_fence": None,
        },
        "keyset_commitment": validated_body["validator_set_digest"],
        "payload_digest": body_digest,
    }
    return validate("signed.context", ctx)


def create_validator_vote(
    body: Mapping[str, Any],
    *,
    key_record: Mapping[str, Any],
    sign_fn: SignFn,
    validator_id: str,
    execution_domain_digest: str,
    signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
    nonce: bytes | None = None,
    not_before: int | str | None = None,
    expires_at: int | str | None = None,
    audience: str | None = None,
) -> dict[str, Any]:
    """Sign a proposed checkpoint body with one validator key via ``sign_fn``.

    ``sign_fn(suite_id, canonical_ctx_bytes)`` must return raw SLH-DSA signature
    bytes produced over ``JCS(signed_context)`` under ``b"wwaa-poc/v1"``.
    """
    profile = SigningProfile.parse(signing_profile)
    validated_key = validate("key", dict(key_record))
    suite_id = validated_key["suite_id"]
    if suite_id != profile.suite_id:
        raise QuorumError(
            f"validator key suite {suite_id!r} does not match profile {profile.value!r} ({profile.suite_id!r})"
        )
    spec = SIG_SUITES.get(suite_id)
    if spec is None:
        raise QuorumError(f"unsupported signature suite: {suite_id!r}")
    if len(parse_hex(validated_key["public_key"])) != spec.public_key_len:
        raise QuorumError(f"public key length mismatch for {suite_id!r}")

    ctx = build_checkpoint_signed_context(
        body,
        validator_id=validator_id,
        execution_domain_digest=execution_domain_digest,
        signing_profile=profile,
        nonce=nonce,
        not_before=not_before,
        expires_at=expires_at,
        audience=audience,
    )
    ctx_bytes = dumps(ctx)
    sig_bytes = sign_fn(suite_id, ctx_bytes)
    if not isinstance(sig_bytes, bytes) or len(sig_bytes) != spec.signature_len:
        got = len(sig_bytes) if isinstance(sig_bytes, bytes) else type(sig_bytes).__name__
        raise QuorumError(f"sign_fn returned invalid signature length for {suite_id!r}: {got}")

    vote = {
        "schema": _VALIDATOR_VOTE_SCHEMA,
        "body_digest": ctx["payload_digest"],
        "signature": {
            "schema": "wwaa-poc/signature.block/1",
            "alg": suite_id,
            "key_id": key_id_for(validated_key),
            "sig": format_hex(sig_bytes),
            "ctx": ctx,
        },
    }
    return validate_validator_vote_shape(vote, signing_profile=profile)


def validate_validator_vote_shape(
    vote: Mapping[str, Any],
    *,
    signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
) -> dict[str, Any]:
    """Validate the wire shape of a ``validator.signature`` under ``signing_profile``.

    Under ``PRODUCTION_128S`` this delegates directly to the frozen contract
    ``validate("validator.signature", vote)``. Under ``TEST_128F`` (plan
    ruling 9), the frozen ``validator.signature`` check currently hardcodes
    ``slh-dsa-shake-128s`` (see change request CR-CHAIN-01), so this function
    validates the exact outer fields plus ``signature.block`` and enforces the
    ``slh-dsa-shake-128f`` suite id and ``CHECKPOINT`` purpose.
    """
    profile = SigningProfile.parse(signing_profile)
    if not isinstance(vote, Mapping):
        raise SchemaError("validator.signature", "expected an object")
    vote_dict = dict(vote)

    if profile is SigningProfile.PRODUCTION_128S:
        validated = validate("validator.signature", vote_dict)
        if validated["signature"]["ctx"]["suite_id"] != SUITE_SLH_DSA_128S:
            raise SchemaError("validator.signature.signature.ctx.suite_id", "must match slh-dsa-shake-128s")
        return validated

    # TEST_128F profile: mirror ValidatorSignature fields while allowing 128f.
    keys = set(vote_dict)
    unknown = sorted(keys - _VALIDATOR_VOTE_KEYS)
    if unknown:
        raise SchemaError("validator.signature", "unknown fields: " + ", ".join(unknown))
    missing = [name for name in ("schema", "body_digest", "signature") if name not in vote_dict]
    if missing:
        raise SchemaError("validator.signature", "missing fields: " + ", ".join(missing))
    if vote_dict["schema"] != _VALIDATOR_VOTE_SCHEMA:
        raise SchemaError("validator.signature.schema", f"expected {_VALIDATOR_VOTE_SCHEMA!r}")
    body_digest = vote_dict["body_digest"]
    if not isinstance(body_digest, str):
        raise SchemaError("validator.signature.body_digest", "expected a digest string")
    try:
        parse_digest_text(body_digest)
    except DigestError as exc:
        raise SchemaError("validator.signature.body_digest", str(exc)) from exc

    sig_block = validate("signature.block", vote_dict["signature"])
    if sig_block["alg"] != SUITE_SLH_DSA_128F:
        raise SchemaError("validator.signature.signature.alg", "test-128f profile requires slh-dsa-shake-128f")
    if sig_block["ctx"]["suite_id"] != SUITE_SLH_DSA_128F:
        raise SchemaError(
            "validator.signature.signature.ctx.suite_id",
            "test-128f profile requires slh-dsa-shake-128f",
        )
    if sig_block["ctx"]["purpose"] != SignPurpose.CHECKPOINT.value:
        raise SchemaError("validator.signature.signature.ctx.purpose", "checkpoint signatures use purpose CHECKPOINT")
    if sig_block["ctx"]["payload_digest"] != body_digest:
        raise SchemaError("validator.signature.signature.ctx.payload_digest", "payload digest does not match body digest")
    return {
        "schema": _VALIDATOR_VOTE_SCHEMA,
        "body_digest": body_digest,
        "signature": sig_block,
    }


def verify_validator_vote(
    vote: Mapping[str, Any],
    *,
    body_digest: str,
    validator_set: Mapping[str, Any],
    key_records: Mapping[str, Mapping[str, Any]],
    signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
    expected_slot_id: str | None = None,
    expected_execution_domain_digest: str | None = None,
    expected_policy_epoch: str | None = None,
    verify_fn: VerifyFn = pq_verify,
) -> VoteCheckResult:
    """Verify one validator vote against a pinned validator set and key directory.

    Fails closed on any schema, membership, purpose, set-digest, suite, length,
    or cryptographic signature error. Never raises on untrusted vote data.
    """
    try:
        profile = SigningProfile.parse(signing_profile)
    except QuorumError as exc:
        return VoteCheckResult(valid=False, key_id=None, suite_id=None, reason=str(exc))

    try:
        validated_set = validate("validator_set", dict(validator_set))
        pinned_set_digest = digest_text(record_digest("validator_set", validated_set))
    except (SchemaError, DigestError, CanonicalError) as exc:
        return VoteCheckResult(valid=False, key_id=None, suite_id=None, reason=f"invalid validator set: {exc}")

    raw_key_id = _extract_raw_key_id(vote)
    try:
        validated_vote = validate_validator_vote_shape(vote, signing_profile=profile)
    except SchemaError as exc:
        return VoteCheckResult(valid=False, key_id=raw_key_id, suite_id=None, reason=f"invalid vote shape: {exc}")

    sig_block = validated_vote["signature"]
    ctx = sig_block["ctx"]
    key_id: str = sig_block["key_id"]

    # Purpose must be on the validator key role's allow-list.
    try:
        purpose = SignPurpose(ctx["purpose"])
    except ValueError:
        return VoteCheckResult(valid=False, key_id=key_id, suite_id=sig_block["alg"], reason="unknown purpose")
    if purpose not in PURPOSE_ALLOWLIST[KeyRole.VALIDATOR]:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason=f"purpose {purpose.value!r} not allow-listed for validator keys",
        )

    if validated_vote["body_digest"] != body_digest or ctx["payload_digest"] != body_digest:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason="vote body digest does not match checkpoint body digest",
        )

    if ctx["keyset_commitment"] != pinned_set_digest:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason="vote keyset_commitment does not match pinned validator_set_digest",
        )

    if expected_slot_id is not None and ctx["operation_id"] != expected_slot_id:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason="vote operation_id does not match checkpoint coordinate",
        )

    if (
        expected_execution_domain_digest is not None
        and ctx["execution_domain_digest"] != expected_execution_domain_digest
    ):
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason="vote execution_domain_digest mismatch",
        )

    if expected_policy_epoch is not None and ctx["policy_epoch"] != expected_policy_epoch:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason="vote policy_epoch does not match checkpoint epoch",
        )

    # Membership in the pinned validator set.
    if key_id not in validated_set["key_ids"]:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason="signer key_id is not a member of the pinned validator set",
        )

    # Enrolled key record is authoritative for suite and public key (review U-07).
    raw_key_record = key_records.get(key_id)
    if raw_key_record is None:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason="enrolled key record missing for validator key_id",
        )
    try:
        validated_key = validate("key", dict(raw_key_record))
        derived_key_id = digest_text(record_digest("key", validated_key))
    except (SchemaError, DigestError, CanonicalError) as exc:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=sig_block["alg"],
            reason=f"invalid enrolled key record: {exc}",
        )
    if derived_key_id != key_id:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=validated_key["suite_id"],
            reason="enrolled key record digest does not match key_id",
        )

    suite_id: str = validated_key["suite_id"]
    if suite_id != profile.suite_id or sig_block["alg"] != suite_id or ctx["suite_id"] != suite_id:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=suite_id,
            reason=f"suite mismatch: enrolled={suite_id!r}, profile={profile.suite_id!r}, alg={sig_block['alg']!r}",
        )

    spec = SIG_SUITES.get(suite_id)
    if spec is None:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=suite_id,
            reason=f"unsupported signature suite {suite_id!r}",
        )

    try:
        public_key = parse_hex(validated_key["public_key"])
        sig_bytes = parse_hex(sig_block["sig"])
        ctx_bytes = dumps(ctx)
    except CanonicalError as exc:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=suite_id,
            reason=f"canonical or hex encoding error: {exc}",
        )

    # Exact length checks precede cryptographic verification (spec p. 442 CRY-011).
    if len(public_key) != spec.public_key_len:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=suite_id,
            reason=f"invalid public key length: expected {spec.public_key_len}, got {len(public_key)}",
        )
    if len(sig_bytes) != spec.signature_len:
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=suite_id,
            reason=f"invalid signature length: expected {spec.signature_len}, got {len(sig_bytes)}",
        )

    if not verify_fn(suite_id, public_key, ctx_bytes, sig_bytes):
        return VoteCheckResult(
            valid=False,
            key_id=key_id,
            suite_id=suite_id,
            reason="cryptographic signature verification failed",
        )

    return VoteCheckResult(valid=True, key_id=key_id, suite_id=suite_id)


def verify_quorum(
    votes: Sequence[Mapping[str, Any]],
    *,
    body: Mapping[str, Any],
    validator_set: Mapping[str, Any],
    key_records: Mapping[str, Mapping[str, Any]],
    signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
    expected_execution_domain_digest: str | None = None,
    verify_fn: VerifyFn = pq_verify,
) -> QuorumResult:
    """Verify threshold finality of detached validator votes over a checkpoint body.

    Counts only valid votes from DISTINCT members of the pinned validator set.
    Non-members, duplicates, votes over a different validator-set digest, wrong
    purpose, wrong profile/suite, or invalid signatures count for nothing.
    Fewer than ``threshold`` distinct valid votes fails closed.
    """
    profile = SigningProfile.parse(signing_profile)
    validated_set = validate("validator_set", dict(validator_set))
    pinned_set_digest = digest_text(record_digest("validator_set", validated_set))
    threshold: int = validated_set["threshold"]

    try:
        validated_body = validate("ledger.checkpoint", dict(body))
        body_digest = digest_text(record_digest("ledger.checkpoint", validated_body))
    except (SchemaError, DigestError, CanonicalError) as exc:
        return QuorumResult(
            finalized=False,
            signing_profile=profile,
            threshold=threshold,
            valid_count=0,
            accepted_key_ids=(),
            rejected=(),
            validator_set_digest=pinned_set_digest,
            reason=f"invalid checkpoint body: {exc}",
        )

    if validated_body["validator_set_digest"] != pinned_set_digest:
        return QuorumResult(
            finalized=False,
            signing_profile=profile,
            threshold=threshold,
            valid_count=0,
            accepted_key_ids=(),
            rejected=(),
            validator_set_digest=pinned_set_digest,
            reason="checkpoint validator_set_digest does not match pinned validator set",
        )

    if validated_body["threshold"] != threshold:
        return QuorumResult(
            finalized=False,
            signing_profile=profile,
            threshold=threshold,
            valid_count=0,
            accepted_key_ids=(),
            rejected=(),
            validator_set_digest=pinned_set_digest,
            reason=(
                f"checkpoint threshold {validated_body['threshold']} "
                f"does not match pinned validator set threshold {threshold}"
            ),
        )

    slot_id = checkpoint_slot_id(validated_body)
    accepted: list[str] = []
    seen: set[str] = set()
    rejected: list[VoteRejection] = []

    for idx, vote in enumerate(votes):
        check = verify_validator_vote(
            vote,
            body_digest=body_digest,
            validator_set=validated_set,
            key_records=key_records,
            signing_profile=profile,
            expected_slot_id=slot_id,
            expected_execution_domain_digest=expected_execution_domain_digest,
            expected_policy_epoch=validated_body["epoch"],
            verify_fn=verify_fn,
        )
        if not check.valid or check.key_id is None:
            rejected.append(VoteRejection(index=idx, key_id=check.key_id, reason=check.reason or "invalid vote"))
            continue
        if check.key_id in seen:
            rejected.append(
                VoteRejection(index=idx, key_id=check.key_id, reason="duplicate vote from validator already counted")
            )
            continue
        seen.add(check.key_id)
        accepted.append(check.key_id)

    finalized = len(accepted) >= threshold
    reason = (
        None
        if finalized
        else f"insufficient quorum: {len(accepted)} of {threshold} required distinct validator signatures"
    )
    return QuorumResult(
        finalized=finalized,
        signing_profile=profile,
        threshold=threshold,
        valid_count=len(accepted),
        accepted_key_ids=tuple(accepted),
        rejected=tuple(rejected),
        validator_set_digest=pinned_set_digest,
        reason=reason,
    )


def _coerce_index(value: int | str | None, *, default: int) -> str:
    if value is None:
        return format_index(default)
    if isinstance(value, int) and not isinstance(value, bool):
        return format_index(value)
    if isinstance(value, str):
        parse_index(value)
        return value
    raise QuorumError(f"invalid index value: {value!r}")


def _extract_raw_key_id(vote: Any) -> str | None:
    if isinstance(vote, Mapping):
        sig = vote.get("signature")
        if isinstance(sig, Mapping):
            key_id = sig.get("key_id")
            if isinstance(key_id, str):
                return key_id
    return None


__all__ = [
    "QuorumError",
    "QuorumResult",
    "SignFn",
    "SigningProfile",
    "VerifyFn",
    "VoteCheckResult",
    "VoteRejection",
    "build_checkpoint_signed_context",
    "build_validator_set",
    "checkpoint_slot_id",
    "create_validator_vote",
    "key_id_for",
    "validate_validator_vote_shape",
    "validator_set_digest",
    "verify_quorum",
    "verify_validator_vote",
]
