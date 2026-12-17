"""Mechanical equivocation predicate and evidence verification.

Honesty note:
- Follows the draft WWAA v5.3 equivocation predicate (spec pp. 104, 243):
  two cryptographically valid signatures produced by one key over different
  bodies for the same declared coordinate/slot.
- Everything else — identical bodies with two randomised (hedged) signatures
  (review U-06), signatures from different keys, signatures at different
  slots, mismatched purposes, missing proofs, or malformed signatures — is
  NOT equivocation and returns ``False`` (fail closed).
- Proves key use only, not who possessed the key or any downstream economic
  loss (spec p. 163; review U-16). The watchtower role and automated bond
  schedule are design-brief constructs; the spec defines no watchtower and
  forbids slashing without an established finding (spec pp. 63, 163).
- Under contract amendments 1 and 2, wire shape validation for both checkpoint
  and observation slots (including ``observation_slot`` and ``test-128f``
  markers) delegates directly to the frozen ``equivocation.evidence`` and
  ``validator.signature`` contracts; ``obs.statement`` binds
  ``observation_slot`` as part of its declared slot.
- This module never imports ``wwaa_core.crypto_pq.secret``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, parse_hex
from wwaa_core.crypto_pq import SIG_SUITES
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.dst import DigestError, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import REGISTRY, SchemaError, record_digest, validate
from wwaa_core.types.signing import SignPurpose

from wwaa_ledger.quorum import SigningProfile, VerifyFn, checkpoint_slot_id


class EvidenceError(ValueError):
    """Raised when constructing an ``equivocation.evidence`` record fails."""


@dataclass(frozen=True, slots=True)
class SignedStatement:
    """One signed statement submitted for equivocation checking.

    ``signature`` is a ``signature.block`` dict (or a ``validator.signature``
    dict wrapping one). When ``body`` is also supplied (such as a
    ``ledger.checkpoint`` or ``obs.statement`` record), its signature-free
    digest is verified against ``signature["ctx"]["payload_digest"]`` and its
    coordinate fields supply the cryptographically bound slot. When ``body`` is
    omitted, the slot is taken from the signed context itself
    ``(execution_domain_digest, authority_id, purpose, operation_id)``.

    If ``slot`` is supplied alongside ``signature`` (or ``body``), it must
    agree with the cryptographically bound slot; unsigned metadata can never
    override the signed slot.
    """

    signature: Mapping[str, Any]
    body: Mapping[str, Any] | None = None
    slot: tuple[str, ...] | str | None = None


@dataclass(frozen=True, slots=True)
class EquivocationResult:
    """Structured result of evaluating the equivocation predicate."""

    is_equivocation: bool
    reason_code: ReasonCode
    detail: str
    key_id: str | None = None
    slot: tuple[str, ...] | None = None
    first_body_digest: str | None = None
    second_body_digest: str | None = None


@dataclass(frozen=True, slots=True)
class _ParsedStatement:
    sig_block: dict[str, Any]
    body_digest: str
    slot: tuple[str, ...]
    purpose: str
    execution_domain_digest: str


def checkpoint_coordinate(body: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Extract the spec p. 104 checkpoint coordinate ``(issuer, log_namespace, branch_id, sequence)``."""
    validated = validate("ledger.checkpoint", dict(body))
    return (
        validated["issuer"],
        validated["log_namespace"],
        validated["branch_id"],
        validated["sequence"],
    )


def observation_coordinate(statement: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Extract the observation slot coordinate ``(subject_ref, role, kind, observation_slot)``."""
    validated = validate("obs.statement", dict(statement))
    return (
        validated["subject_ref"],
        validated["role"],
        validated["kind"],
        validated["observation_slot"],
    )


def evaluate_equivocation(
    a: SignedStatement | Mapping[str, Any],
    b: SignedStatement | Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    verify_fn: VerifyFn = pq_verify,
) -> EquivocationResult:
    """Evaluate whether ``(a, b)`` is valid equivocation evidence under ``key_record``.

    Returns an ``EquivocationResult`` with ``ReasonCode.EQUIVOCATION_PROVEN``
    only when both ``a`` and ``b`` carry cryptographically valid signatures by
    ``key_record`` over different bodies for the same declared slot. Never
    raises on malformed or untrusted evidence.
    """
    key_info = _parse_key_record(key_record)
    if isinstance(key_info, str):
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            detail=key_info,
        )
    expected_key_id, suite_id, public_key, expected_sig_len = key_info

    parsed_a = _parse_statement(a)
    if isinstance(parsed_a, str):
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail=f"statement a invalid: {parsed_a}",
            key_id=expected_key_id,
        )
    parsed_b = _parse_statement(b)
    if isinstance(parsed_b, str):
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail=f"statement b invalid: {parsed_b}",
            key_id=expected_key_id,
        )

    if parsed_a.execution_domain_digest != parsed_b.execution_domain_digest:
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail="statements belong to different execution domains",
            key_id=expected_key_id,
            first_body_digest=parsed_a.body_digest,
            second_body_digest=parsed_b.body_digest,
        )

    if parsed_a.purpose != parsed_b.purpose:
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail="statements have different signed purposes",
            key_id=expected_key_id,
            first_body_digest=parsed_a.body_digest,
            second_body_digest=parsed_b.body_digest,
        )

    if parsed_a.slot != parsed_b.slot:
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail="statements are for different declared slots",
            key_id=expected_key_id,
            first_body_digest=parsed_a.body_digest,
            second_body_digest=parsed_b.body_digest,
        )

    # Review U-06: two randomised signatures over the same body are NOT equivocation.
    if parsed_a.body_digest == parsed_b.body_digest:
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail="both statements commit to the same body digest",
            key_id=expected_key_id,
            slot=parsed_a.slot,
            first_body_digest=parsed_a.body_digest,
            second_body_digest=parsed_b.body_digest,
        )

    for label, parsed in (("a", parsed_a), ("b", parsed_b)):
        sig_err = _verify_statement_signature(
            parsed.sig_block,
            expected_key_id=expected_key_id,
            suite_id=suite_id,
            public_key=public_key,
            expected_sig_len=expected_sig_len,
            verify_fn=verify_fn,
        )
        if sig_err is not None:
            return EquivocationResult(
                is_equivocation=False,
                reason_code=ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                detail=f"statement {label}: {sig_err}",
                key_id=expected_key_id,
                slot=parsed_a.slot,
                first_body_digest=parsed_a.body_digest,
                second_body_digest=parsed_b.body_digest,
            )

    return EquivocationResult(
        is_equivocation=True,
        reason_code=ReasonCode.EQUIVOCATION_PROVEN,
        detail="two valid signatures by one key over different bodies at one declared slot",
        key_id=expected_key_id,
        slot=parsed_a.slot,
        first_body_digest=parsed_a.body_digest,
        second_body_digest=parsed_b.body_digest,
    )


def is_equivocation(
    a: SignedStatement | Mapping[str, Any],
    b: SignedStatement | Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    verify_fn: VerifyFn = pq_verify,
) -> bool:
    """Return ``True`` only for two valid signatures by one key over different bodies at one slot.

    Anything else returns ``False``. This is the sole predicate a watchtower
    may submit as equivocation evidence.
    """
    return evaluate_equivocation(a, b, key_record, verify_fn=verify_fn).is_equivocation


def build_equivocation_evidence(
    first_body: Mapping[str, Any],
    first_vote: Mapping[str, Any],
    second_body: Mapping[str, Any],
    second_vote: Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
    verify_fn: VerifyFn = pq_verify,
) -> dict[str, Any]:
    """Construct a frozen ``equivocation.evidence`` record after verifying the predicate.

    Supports both ``ledger.checkpoint`` (checkpoint slot) and ``obs.statement``
    (observation slot) bodies under contract amendment 1. Fails closed with
    ``EvidenceError`` if ``(first, second)`` is not proven equivocation under
    ``key_record``.
    """
    profile = SigningProfile.parse(signing_profile)
    stmt_a = SignedStatement(signature=first_vote, body=first_body)
    stmt_b = SignedStatement(signature=second_vote, body=second_body)
    result = evaluate_equivocation(stmt_a, stmt_b, key_record, verify_fn=verify_fn)
    if not result.is_equivocation:
        raise EvidenceError(f"not valid equivocation evidence: {result.detail}")

    sig_a = _unwrap_signature_block(first_vote)
    sig_b = _unwrap_signature_block(second_vote)
    if sig_a is None or sig_b is None:
        raise EvidenceError("could not extract signature blocks")

    body_schema = first_body.get("schema") if isinstance(first_body, Mapping) else None
    if body_schema == "wwaa-poc/ledger.checkpoint/1":
        if sig_a["alg"] != profile.suite_id or sig_b["alg"] != profile.suite_id:
            raise EvidenceError(f"signature algorithm does not match profile {profile.value!r}")
        first_ckpt = checkpoint_coordinate(first_body)
        second_ckpt = checkpoint_coordinate(second_body)
        if first_ckpt != second_ckpt:
            raise EvidenceError("checkpoint bodies do not share the same declared coordinate")
        issuer, log_namespace, branch_id, sequence = first_ckpt
        record: dict[str, Any] = {
            "schema": "wwaa-poc/equivocation.evidence/1",
            "issuer": issuer,
            "log_namespace": log_namespace,
            "branch_id": branch_id,
            "sequence": sequence,
            "key_id": result.key_id,
            "first_body_digest": result.first_body_digest,
            "second_body_digest": result.second_body_digest,
            "first_signature": sig_a,
            "second_signature": sig_b,
        }
        if profile is SigningProfile.TEST_128F:
            record["slot_type"] = "checkpoint"
            record["signing_profile"] = SigningProfile.TEST_128F.value
        try:
            return validate("equivocation.evidence", record)
        except SchemaError as exc:
            raise EvidenceError(f"invalid checkpoint equivocation.evidence: {exc}") from exc

    if body_schema == "wwaa-poc/obs.statement/1":
        first_obs = observation_coordinate(first_body)
        second_obs = observation_coordinate(second_body)
        if first_obs != second_obs:
            raise EvidenceError("observation bodies do not share the same declared slot")
        subject_ref, role, kind, observation_slot = first_obs
        record = {
            "schema": "wwaa-poc/equivocation.evidence/1",
            "issuer": None,
            "log_namespace": None,
            "branch_id": None,
            "sequence": None,
            "key_id": result.key_id,
            "first_body_digest": result.first_body_digest,
            "second_body_digest": result.second_body_digest,
            "first_signature": sig_a,
            "second_signature": sig_b,
            "slot_type": "observation",
            "subject_ref": subject_ref,
            "role": role,
            "kind": kind,
            "observation_slot": observation_slot,
        }
        try:
            return validate("equivocation.evidence", record)
        except SchemaError as exc:
            raise EvidenceError(f"invalid observation equivocation.evidence: {exc}") from exc

    raise EvidenceError(f"unsupported equivocation evidence body schema: {body_schema!r}")


def verify_equivocation_evidence(
    evidence: Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    first_body: Mapping[str, Any] | None = None,
    second_body: Mapping[str, Any] | None = None,
    allow_test_profile: bool = False,
    verify_fn: VerifyFn = pq_verify,
) -> EquivocationResult:
    """Verify a frozen wire ``equivocation.evidence`` record cryptographically.

    Delegates shape validation directly to ``validate("equivocation.evidence", ...)``
    for both ``checkpoint`` and ``observation`` slot types (contract amendment 1).
    Checkpoint evidence marked ``signing_profile: "test-128f"`` is refused unless
    ``allow_test_profile=True``.
    """
    if not isinstance(evidence, Mapping):
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail="evidence must be a mapping",
        )
    try:
        validated_ev = validate("equivocation.evidence", dict(evidence))
    except SchemaError as exc:
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail=f"invalid equivocation.evidence record: {exc}",
        )

    slot_type: str = validated_ev.get("slot_type", "checkpoint")
    declared_profile: str | None = validated_ev.get("signing_profile")

    if declared_profile == SigningProfile.TEST_128F.value and not allow_test_profile:
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.NOT_MECHANICAL,
            detail="test-128f equivocation evidence rejected when allow_test_profile is False",
            key_id=validated_ev["key_id"],
            first_body_digest=validated_ev["first_body_digest"],
            second_body_digest=validated_ev["second_body_digest"],
        )

    if slot_type == "checkpoint":
        if "observation_slot" in validated_ev:
            return EquivocationResult(
                is_equivocation=False,
                reason_code=ReasonCode.NOT_MECHANICAL,
                detail="checkpoint equivocation.evidence must not carry observation_slot",
                key_id=validated_ev["key_id"],
                first_body_digest=validated_ev["first_body_digest"],
                second_body_digest=validated_ev["second_body_digest"],
            )
        expected_op_id = (
            f"checkpoint:{validated_ev['log_namespace']}:"
            f"{validated_ev['branch_id']}:{validated_ev['sequence']}"
        )
        for label, sig in (
            ("first_signature", validated_ev["first_signature"]),
            ("second_signature", validated_ev["second_signature"]),
        ):
            ctx = sig["ctx"]
            if ctx["operation_id"] != expected_op_id or ctx["authority_id"] != validated_ev["issuer"]:
                return EquivocationResult(
                    is_equivocation=False,
                    reason_code=ReasonCode.NOT_MECHANICAL,
                    detail=f"{label} context does not bind the declared checkpoint coordinate",
                    key_id=validated_ev["key_id"],
                    first_body_digest=validated_ev["first_body_digest"],
                    second_body_digest=validated_ev["second_body_digest"],
                )

    key_info = _parse_key_record(key_record)
    if isinstance(key_info, str):
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            detail=key_info,
        )
    if key_info[0] != validated_ev["key_id"]:
        return EquivocationResult(
            is_equivocation=False,
            reason_code=ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            detail="evidence key_id does not match supplied key_record",
            key_id=validated_ev["key_id"],
        )

    stmt_a = SignedStatement(signature=validated_ev["first_signature"], body=first_body)
    stmt_b = SignedStatement(signature=validated_ev["second_signature"], body=second_body)
    result = evaluate_equivocation(stmt_a, stmt_b, key_record, verify_fn=verify_fn)
    if not result.is_equivocation:
        return result

    if slot_type == "checkpoint":
        declared_ckpt = (
            validated_ev["issuer"],
            validated_ev["log_namespace"],
            validated_ev["branch_id"],
            validated_ev["sequence"],
        )
        for name, body in (("first_body", first_body), ("second_body", second_body)):
            if body is not None:
                try:
                    coord = checkpoint_coordinate(body)
                except SchemaError as exc:
                    return EquivocationResult(
                        is_equivocation=False,
                        reason_code=ReasonCode.NOT_MECHANICAL,
                        detail=f"{name} is not a valid ledger.checkpoint: {exc}",
                        key_id=validated_ev["key_id"],
                    )
                if coord != declared_ckpt:
                    return EquivocationResult(
                        is_equivocation=False,
                        reason_code=ReasonCode.NOT_MECHANICAL,
                        detail=f"{name} coordinate does not match declared evidence coordinate",
                        key_id=validated_ev["key_id"],
                    )
    else:
        declared_obs = (
            validated_ev["subject_ref"],
            validated_ev["role"],
            validated_ev["kind"],
            validated_ev["observation_slot"],
        )
        for name, body in (("first_body", first_body), ("second_body", second_body)):
            if body is not None:
                try:
                    obs_coord = observation_coordinate(body)
                except SchemaError as exc:
                    return EquivocationResult(
                        is_equivocation=False,
                        reason_code=ReasonCode.NOT_MECHANICAL,
                        detail=f"{name} is not a valid obs.statement: {exc}",
                        key_id=validated_ev["key_id"],
                    )
                if obs_coord != declared_obs:
                    return EquivocationResult(
                        is_equivocation=False,
                        reason_code=ReasonCode.NOT_MECHANICAL,
                        detail=f"{name} coordinate does not match declared observation evidence coordinate",
                        key_id=validated_ev["key_id"],
                    )

    return result


def _parse_key_record(key_record: Any) -> tuple[str, str, bytes, int] | str:
    if not isinstance(key_record, Mapping):
        return "key_record must be a mapping"
    try:
        validated = validate("key", dict(key_record))
        key_id = digest_text(record_digest("key", validated))
        suite_id: str = validated["suite_id"]
    except (SchemaError, DigestError, CanonicalError) as exc:
        return f"invalid key record: {exc}"
    spec = SIG_SUITES.get(suite_id)
    if spec is None:
        return f"key record suite {suite_id!r} is not a signature suite"
    try:
        public_key = parse_hex(validated["public_key"])
    except CanonicalError as exc:
        return f"invalid public key hex: {exc}"
    if len(public_key) != spec.public_key_len:
        return f"public key length mismatch: expected {spec.public_key_len}, got {len(public_key)}"
    return key_id, suite_id, public_key, spec.signature_len


def _unwrap_signature_block(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    if raw.get("schema") == "wwaa-poc/validator.signature/1":
        try:
            validated_vote = validate("validator.signature", dict(raw))
        except SchemaError:
            return None
        return validated_vote["signature"]
    try:
        return validate("signature.block", dict(raw))
    except SchemaError:
        return None


def _parse_statement(raw: SignedStatement | Mapping[str, Any]) -> _ParsedStatement | str:
    if isinstance(raw, SignedStatement):
        sig_input = raw.signature
        body_input = raw.body
        declared_slot = raw.slot
    elif isinstance(raw, Mapping):
        sig_input = raw
        body_input = None
        declared_slot = None
    else:
        return f"unsupported statement type {type(raw).__name__}"

    sig_block = _unwrap_signature_block(sig_input)
    if sig_block is None:
        return "invalid signature.block or validator.signature"

    ctx = sig_block["ctx"]
    body_digest: str = ctx["payload_digest"]
    purpose: str = ctx["purpose"]
    exec_domain: str = ctx["execution_domain_digest"]

    if body_input is not None:
        slot_or_err = _bind_body_slot(body_input, sig_block)
        if isinstance(slot_or_err, str):
            return slot_or_err
        slot = slot_or_err
    else:
        slot = ("ctx", exec_domain, ctx["authority_id"], purpose, ctx["operation_id"])

    if declared_slot is not None:
        if isinstance(declared_slot, str):
            if declared_slot != ctx["operation_id"]:
                return "declared slot string does not match signed context operation_id"
        elif isinstance(declared_slot, tuple):
            if declared_slot != slot:
                return "declared slot tuple does not match cryptographically bound slot"
        else:
            return "declared slot must be a string or tuple of strings"

    return _ParsedStatement(
        sig_block=sig_block,
        body_digest=body_digest,
        slot=slot,
        purpose=purpose,
        execution_domain_digest=exec_domain,
    )


def _bind_body_slot(body: Mapping[str, Any], sig_block: dict[str, Any]) -> tuple[str, ...] | str:
    if not isinstance(body, Mapping):
        return "statement body must be a mapping"
    body_dict = dict(body)
    schema = body_dict.get("schema")
    if not isinstance(schema, str) or not schema.startswith("wwaa-poc/") or not schema.endswith("/1"):
        return "statement body must carry a registered wwaa-poc/<type>/1 schema"
    type_id = schema[len("wwaa-poc/") : -len("/1")]
    if type_id not in REGISTRY:
        return f"unregistered body type {type_id!r}"
    try:
        validated_body = validate(type_id, body_dict)
        computed_digest = digest_text(record_digest(type_id, validated_body))
    except (SchemaError, DigestError, CanonicalError) as exc:
        return f"invalid {type_id} body: {exc}"

    ctx = sig_block["ctx"]
    if computed_digest != ctx["payload_digest"]:
        return f"{type_id} body digest does not match signature payload_digest"

    if type_id == "ledger.checkpoint":
        if ctx["purpose"] != SignPurpose.CHECKPOINT.value:
            return "ledger.checkpoint body requires CHECKPOINT signature purpose"
        expected_op = checkpoint_slot_id(validated_body)
        if ctx["operation_id"] != expected_op or ctx["authority_id"] != validated_body["issuer"]:
            return "checkpoint signed context does not bind the body coordinate"
        return (
            "ledger.checkpoint",
            validated_body["issuer"],
            validated_body["log_namespace"],
            validated_body["branch_id"],
            validated_body["sequence"],
        )

    if type_id == "obs.statement":
        return (
            "obs.statement",
            validated_body["subject_ref"],
            validated_body["role"],
            validated_body["kind"],
            validated_body["observation_slot"],
        )

    return ("body", type_id, ctx["execution_domain_digest"], ctx["authority_id"], ctx["purpose"], ctx["operation_id"])


def _verify_statement_signature(
    sig_block: dict[str, Any],
    *,
    expected_key_id: str,
    suite_id: str,
    public_key: bytes,
    expected_sig_len: int,
    verify_fn: VerifyFn,
) -> str | None:
    if sig_block["key_id"] != expected_key_id:
        return "signature key_id does not match key_record"
    ctx = sig_block["ctx"]
    if sig_block["alg"] != suite_id or ctx["suite_id"] != suite_id:
        return f"signature suite mismatch (expected enrolled {suite_id!r})"
    try:
        sig_bytes = parse_hex(sig_block["sig"])
        ctx_bytes = dumps(ctx)
    except CanonicalError as exc:
        return f"signature or context encoding error: {exc}"
    if len(sig_bytes) != expected_sig_len:
        return f"signature length mismatch: expected {expected_sig_len}, got {len(sig_bytes)}"
    if not verify_fn(suite_id, public_key, ctx_bytes, sig_bytes):
        return "cryptographic signature verification failed"
    return None


__all__ = [
    "EquivocationResult",
    "EvidenceError",
    "SignedStatement",
    "build_equivocation_evidence",
    "checkpoint_coordinate",
    "evaluate_equivocation",
    "is_equivocation",
    "observation_coordinate",
    "verify_equivocation_evidence",
]
