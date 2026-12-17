"""Stateless pre-signing recheck called by the isolated signer before every signature.

Import surface is kept intentionally minimal: standard library, ``canonical``,
``dst``, ``errors``, ``types`` / ``types.signing``, and ``mandates`` (which uses
``crypto_pq.public`` only — never ``crypto_pq.secret``, ``vouch``, ``wwaa_ledger``,
or ``wwaa_services``).

Spec alignment and PoC departures:
- Implements the stateless subset of Appendix D.3 checks (no ledger state):
  1. Request and key-record structure validation.
  2. Operation and signed-context purpose allow-listed for the key / role.
  3. Payload digest binding (recomputed canonical object digest matches ``m.payload_digest``).
  4. Mandate chain signatures and attenuation (real SLH-DSA verification via ``crypto_pq.public``).
  5. For ``SIGN_CHILD_MANDATE``: validate the unsigned ``payload_body`` as
     ``auth.child_mandate`` and run full attenuation checks against the chain's
     verified leaf mandate (failing closed if the leaf or payload is missing or
     malformed).
  6. Amount and fee within the leaf mandate's own limits.
  7. Expiry against ``ledger_epoch`` (ledger logical clock in hours, alias
     ``current_epoch``) and, when supplied, account ``policy_epoch`` matching
     (never interchanging the two clocks).
- Returns ``list[ReasonCode]``. An empty list means every stateless check passed.
  Fails closed on any unexpected exception.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from typing import Any

from wwaa_core.broker._pending_contract import SignerKeyRecord, StatelessSignRequest
from wwaa_core.canonical import CanonicalError, loads_strict, parse_index
from wwaa_core.dst import FIXTURE_ASSET_ID, SUITES, digest_text, object_digest
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates._pending_contract import normalize_per_action_limits
from wwaa_core.mandates.builder import (
    CHILD_MANDATE_SCHEMA,
    CHILD_MANDATE_TYPE,
    CHILD_SIGN_SUITE,
    ROOT_MANDATE_SCHEMA,
    ROOT_MANDATE_TYPE,
    ROOT_SIGN_SUITE,
    key_id_for_record,
    mandate_digest,
)
from wwaa_core.mandates.models import SignedMandate
from wwaa_core.mandates.verify import asset_limits_map, check_attenuation, verify_signature_block
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import PURPOSE_ALLOWLIST, SIGNING_PURPOSE, KeyRole, SignerOp, SignPurpose

_COLD_PURPOSES: frozenset[SignPurpose] = frozenset(
    {
        SignPurpose.ROOT_MANDATE,
        SignPurpose.POLICY_UPDATE,
        SignPurpose.APPROVAL,
    }
)
_HOT_PURPOSES: frozenset[SignPurpose] = frozenset(
    {
        SignPurpose.DISPATCH,
        SignPurpose.WWAP_ENVELOPE,
        SignPurpose.CHILD_MANDATE,
        SignPurpose.POLICY_ACK,
        SignPurpose.SPINE_DECISION,
    }
)
_KEM_SUITE = "frodokem-640-shake-salted"


def _append_unique(reasons: list[ReasonCode], code: ReasonCode) -> None:
    if code not in reasons:
        reasons.append(code)


def _resolve_optional_ledger_epoch(
    ledger_epoch: int | None,
    current_epoch: int | None,
) -> tuple[int | None, bool]:
    """Resolve ``ledger_epoch`` or alias ``current_epoch``; returns ``(epoch, conflict)``."""
    if ledger_epoch is not None and current_epoch is not None and ledger_epoch != current_epoch:
        return None, True
    if ledger_epoch is not None:
        return ledger_epoch, False
    return current_epoch, False


def recheck_stateless(
    sign_request: Mapping[str, Any] | bytes | StatelessSignRequest,
    key_record: Mapping[str, Any] | SignerKeyRecord,
    *,
    key_role: KeyRole | None = None,
    allowed_ops: Set[SignerOp] | None = None,
    ledger_epoch: int | None = None,
    current_epoch: int | None = None,
    policy_epoch: int | None = None,
    payload_type: str | None = None,
    payload_body: Mapping[str, Any] | bytes | None = None,
    mandate_chain: Sequence[SignedMandate] | None = None,
    public_keys: Mapping[str, Mapping[str, Any]] | None = None,
    cold_root_key_id: str | None = None,
    amount: int | None = None,
    fee_amount: int | None = None,
    asset_id: str = FIXTURE_ASSET_ID,
    action_kind: str | None = None,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None = None,
) -> list[ReasonCode]:
    """Run all stateless pre-signing checks for the isolated signer.

    Accepts either a raw ``signer.request`` mapping/canonical bytes (with optional
    keyword evidence) or a ``StatelessSignRequest``, paired with a ``key`` record
    mapping or ``SignerKeyRecord``. Returns an ordered list of ``ReasonCode``
    failures; an empty list indicates that all stateless checks succeeded.

    Epoch separation:
    - ``ledger_epoch`` (backwards-compatible alias ``current_epoch``) is the
      ledger's logical clock (counted in hours) and is compared ONLY against
      signed-context ``validity_and_fence`` and mandate ``expires_at`` values.
    - ``policy_epoch`` (optional) is the account's monotonic policy counter and
      is compared ONLY against signed-context ``policy_epoch`` values.
    """
    try:
        return _recheck_stateless_inner(
            sign_request=sign_request,
            key_record=key_record,
            key_role=key_role,
            allowed_ops=allowed_ops,
            ledger_epoch=ledger_epoch,
            current_epoch=current_epoch,
            policy_epoch=policy_epoch,
            payload_type=payload_type,
            payload_body=payload_body,
            mandate_chain=mandate_chain,
            public_keys=public_keys,
            cold_root_key_id=cold_root_key_id,
            amount=amount,
            fee_amount=fee_amount,
            asset_id=asset_id,
            action_kind=action_kind,
            per_action_limits=per_action_limits,
        )
    except Exception:
        return [ReasonCode.VERIFICATION_UNAVAILABLE]


def _recheck_stateless_inner(
    *,
    sign_request: Mapping[str, Any] | bytes | StatelessSignRequest,
    key_record: Mapping[str, Any] | SignerKeyRecord,
    key_role: KeyRole | None,
    allowed_ops: Set[SignerOp] | None,
    ledger_epoch: int | None,
    current_epoch: int | None,
    policy_epoch: int | None,
    payload_type: str | None,
    payload_body: Mapping[str, Any] | bytes | None,
    mandate_chain: Sequence[SignedMandate] | None,
    public_keys: Mapping[str, Mapping[str, Any]] | None,
    cold_root_key_id: str | None,
    amount: int | None,
    fee_amount: int | None,
    asset_id: str,
    action_kind: str | None,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None,
) -> list[ReasonCode]:
    reasons: list[ReasonCode] = []

    kw_ledger_epoch, kw_conflict = _resolve_optional_ledger_epoch(ledger_epoch, current_epoch)
    if kw_conflict:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

    if isinstance(sign_request, StatelessSignRequest):
        raw_req = sign_request.request
        req_ledger_epoch, req_conflict = _resolve_optional_ledger_epoch(
            sign_request.ledger_epoch, sign_request.current_epoch
        )
        if req_conflict:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        resolved_ledger_epoch = kw_ledger_epoch if kw_ledger_epoch is not None else req_ledger_epoch
        resolved_policy_epoch = policy_epoch if policy_epoch is not None else sign_request.policy_epoch
        payload_type = sign_request.payload_type if payload_type is None else payload_type
        payload_body = sign_request.payload_body if payload_body is None else payload_body
        mandate_chain = sign_request.mandate_chain if mandate_chain is None else mandate_chain
        public_keys = sign_request.public_keys if public_keys is None else public_keys
        cold_root_key_id = sign_request.cold_root_key_id if cold_root_key_id is None else cold_root_key_id
        amount = sign_request.amount if amount is None else amount
        fee_amount = sign_request.fee_amount if fee_amount is None else fee_amount
        asset_id = sign_request.asset_id if asset_id == FIXTURE_ASSET_ID else asset_id
        action_kind = sign_request.action_kind if action_kind is None else action_kind
        per_action_limits = (
            sign_request.per_action_limits if per_action_limits is None else per_action_limits
        )
    else:
        raw_req = sign_request
        resolved_ledger_epoch = kw_ledger_epoch
        resolved_policy_epoch = policy_epoch

    if isinstance(key_record, SignerKeyRecord):
        raw_key = key_record.key_record
        role = key_record.role if key_role is None else key_role
        ops_allowlist = key_record.allowed_ops if allowed_ops is None else allowed_ops
    else:
        raw_key = key_record
        role = key_role
        ops_allowlist = allowed_ops

    # 1. Structure: validate key record and signer.request
    try:
        validated_key = validate("key", dict(raw_key))
        signer_key_id = key_id_for_record(validated_key)
    except (ValueError, TypeError, SchemaError, CanonicalError):
        _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
        validated_key = None
        signer_key_id = None

    try:
        if isinstance(raw_req, bytes):
            parsed_req = loads_strict(raw_req, reject_noncanonical=True)
        elif isinstance(raw_req, Mapping):
            parsed_req = dict(raw_req)
        else:
            return [*reasons, ReasonCode.UNTYPED_PROPOSAL]
        request = validate("signer.request", parsed_req)
    except (ValueError, TypeError, SchemaError, CanonicalError):
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        return reasons

    # 2. Operation and purpose allowed for that key
    op = SignerOp(request["type"])
    m = request["m"]
    kem_ct = request["kem_ciphertext"]

    if ops_allowlist is not None and op not in ops_allowlist:
        _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)

    if op in SIGNING_PURPOSE:
        expected_purpose = SIGNING_PURPOSE[op]
        if m is None or kem_ct is not None:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        else:
            if m["purpose"] != expected_purpose.value:
                _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
            if role is not None and expected_purpose not in PURPOSE_ALLOWLIST[role]:
                _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
            if m["account_id"] != request["account_id"]:
                _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
            if validated_key is not None:
                key_suite = validated_key["suite_id"]
                if m["suite_id"] != key_suite:
                    _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
                if expected_purpose in _COLD_PURPOSES and key_suite != ROOT_SIGN_SUITE:
                    _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
                if expected_purpose in _HOT_PURPOSES and key_suite != CHILD_SIGN_SUITE:
                    _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
    elif op is SignerOp.KEM_DECAPSULATE:
        if m is not None or kem_ct is None:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        if role is not None and role is not KeyRole.KEM:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        if validated_key is not None and validated_key["suite_id"] != _KEM_SUITE:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        if kem_ct is not None:
            expected_ct_hex = int(SUITES[_KEM_SUITE]["ciphertext_bytes"]) * 2
            if len(kem_ct) != expected_ct_hex:
                _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
    else:
        if m is not None or kem_ct is not None:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)

    # 3. Payload digest binding
    if payload_body is not None and m is not None:
        _check_payload_digest(reasons, m=m, payload_type=payload_type, payload_body=payload_body)

    # 4. Mandate chain signatures and attenuation (stateless)
    evidence_chain_digests: list[str] = request["evidence"]["mandate_chain"]
    leaf_mandate: dict[str, Any] | None = None
    leaf_digest: str | None = None

    if mandate_chain is not None and len(mandate_chain) > 0:
        merged_keys: dict[str, Mapping[str, Any]] = dict(public_keys or {})
        if signer_key_id is not None and validated_key is not None:
            merged_keys.setdefault(signer_key_id, validated_key)
        leaf_mandate, leaf_digest = _check_stateless_mandate_chain(
            reasons,
            chain=mandate_chain,
            evidence_digests=evidence_chain_digests,
            request=request,
            public_keys=merged_keys,
            cold_root_key_id=cold_root_key_id,
            per_action_limits=per_action_limits,
        )
    elif evidence_chain_digests:
        _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)

    # 5. For SIGN_CHILD_MANDATE, validate and attenuate the unsigned payload_body against the leaf parent
    unsigned_child: dict[str, Any] | None = None
    if op is SignerOp.SIGN_CHILD_MANDATE:
        unsigned_child = _check_unsigned_child_mandate(
            reasons,
            leaf_mandate=leaf_mandate,
            leaf_digest=leaf_digest,
            has_chain_input=bool(mandate_chain),
            payload_type=payload_type,
            payload_body=payload_body,
            request=request,
            signer_key_id=signer_key_id,
            per_action_limits=per_action_limits,
        )

    # 6. Amount and fee within the leaf mandate's own limits
    if leaf_mandate is not None:
        _check_stateless_limits(
            reasons,
            leaf_mandate=leaf_mandate,
            leaf_digest=leaf_digest,
            amount=amount,
            fee_amount=fee_amount,
            asset_id=asset_id,
            action_kind=action_kind,
            per_action_limits=per_action_limits,
        )

    # 7a. Expiry against supplied ledger_epoch (ledger logical clock in hours, never policy_epoch)
    if resolved_ledger_epoch is not None:
        if (
            isinstance(resolved_ledger_epoch, bool)
            or not isinstance(resolved_ledger_epoch, int)
            or resolved_ledger_epoch < 0
        ):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        else:
            if m is not None:
                vf = m["validity_and_fence"]
                if resolved_ledger_epoch < parse_index(vf["not_before"]) or resolved_ledger_epoch >= parse_index(
                    vf["expires_at"]
                ):
                    _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)
            if mandate_chain is not None:
                for sm in mandate_chain:
                    if isinstance(sm, SignedMandate) and isinstance(sm.body, Mapping):
                        exp_raw = sm.body.get("expires_at")
                        if isinstance(exp_raw, str):
                            try:
                                if resolved_ledger_epoch >= parse_index(exp_raw):
                                    _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)
                            except CanonicalError:
                                _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
                    if isinstance(sm, SignedMandate) and isinstance(sm.signature, Mapping):
                        sig_ctx = sm.signature.get("ctx")
                        if isinstance(sig_ctx, Mapping) and isinstance(
                            sig_ctx.get("validity_and_fence"), Mapping
                        ):
                            svf = sig_ctx["validity_and_fence"]
                            try:
                                if resolved_ledger_epoch < parse_index(
                                    svf["not_before"]
                                ) or resolved_ledger_epoch >= parse_index(svf["expires_at"]):
                                    _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)
                            except (KeyError, TypeError, CanonicalError):
                                _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            if unsigned_child is not None:
                if resolved_ledger_epoch >= parse_index(unsigned_child["expires_at"]):
                    _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)

    # 7b. Account policy_epoch matching (small owner-bumped counter, never ledger_epoch)
    if resolved_policy_epoch is not None:
        if (
            isinstance(resolved_policy_epoch, bool)
            or not isinstance(resolved_policy_epoch, int)
            or resolved_policy_epoch < 0
        ):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        else:
            if m is not None:
                req_pe = parse_index(m["policy_epoch"])
                if req_pe < resolved_policy_epoch:
                    _append_unique(reasons, ReasonCode.POLICY_EPOCH_SUPERSEDED)
                elif req_pe > resolved_policy_epoch:
                    _append_unique(reasons, ReasonCode.STATUS_WATERMARK_STALE)
            if mandate_chain is not None:
                for sm in mandate_chain:
                    if isinstance(sm, SignedMandate) and isinstance(sm.signature, Mapping):
                        sig_ctx = sm.signature.get("ctx")
                        if isinstance(sig_ctx, Mapping) and isinstance(sig_ctx.get("policy_epoch"), str):
                            try:
                                chain_pe = parse_index(sig_ctx["policy_epoch"])
                            except CanonicalError:
                                _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
                            else:
                                if chain_pe < resolved_policy_epoch:
                                    _append_unique(reasons, ReasonCode.POLICY_EPOCH_SUPERSEDED)
                                elif chain_pe > resolved_policy_epoch:
                                    _append_unique(reasons, ReasonCode.STATUS_WATERMARK_STALE)

    return reasons


def _infer_type_id(payload: Mapping[str, Any]) -> str | None:
    schema = payload.get("schema")
    if isinstance(schema, str) and schema.startswith("wwaa-poc/") and schema.endswith("/1"):
        return schema[len("wwaa-poc/") : -len("/1")]
    return None


def _check_payload_digest(
    reasons: list[ReasonCode],
    *,
    m: Mapping[str, Any],
    payload_type: str | None,
    payload_body: Mapping[str, Any] | bytes,
) -> None:
    try:
        if isinstance(payload_body, bytes):
            parsed = loads_strict(payload_body, reject_noncanonical=True)
            resolved_type = payload_type or (_infer_type_id(parsed) if isinstance(parsed, Mapping) else None)
            if resolved_type is None:
                _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
                return
            validate(resolved_type, parsed)
            computed = digest_text(object_digest(resolved_type, payload_body))
        elif isinstance(payload_body, Mapping):
            resolved_type = payload_type or _infer_type_id(payload_body)
            if resolved_type is None:
                _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
                return
            computed = digest_text(record_digest(resolved_type, dict(payload_body)))
        else:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return
    except (ValueError, TypeError, SchemaError, CanonicalError):
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        return

    if computed != m["payload_digest"]:
        _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)


def _check_unsigned_child_mandate(
    reasons: list[ReasonCode],
    *,
    leaf_mandate: Mapping[str, Any] | None,
    leaf_digest: str | None,
    has_chain_input: bool,
    payload_type: str | None,
    payload_body: Mapping[str, Any] | bytes | None,
    request: Mapping[str, Any],
    signer_key_id: str | None,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None,
) -> dict[str, Any] | None:
    """Validate an unsigned ``SIGN_CHILD_MANDATE`` payload and attenuate it against the leaf parent."""
    if not has_chain_input:
        _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)

    if payload_body is None:
        _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
        return None

    if payload_type is not None and payload_type != CHILD_MANDATE_TYPE:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        return None

    try:
        if isinstance(payload_body, bytes):
            parsed_child = loads_strict(payload_body, reject_noncanonical=True)
        elif isinstance(payload_body, Mapping):
            parsed_child = dict(payload_body)
        else:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return None
        if not isinstance(parsed_child, Mapping) or parsed_child.get("schema") != CHILD_MANDATE_SCHEMA:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return None
        validated_child = validate(CHILD_MANDATE_TYPE, dict(parsed_child))
    except (ValueError, TypeError, SchemaError, CanonicalError):
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        return None

    if (
        asset_limits_map(validated_child["per_asset_limits"]) is None
        or asset_limits_map(validated_child["fee_limits"]) is None
    ):
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

    if validated_child["principal_id"] != request["account_id"]:
        _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)

    if signer_key_id is not None and validated_child["attenuation"]["issuer_key_id"] != signer_key_id:
        _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

    m = request["m"]
    if m is not None and m["audience"] != validated_child["audience"]:
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if leaf_mandate is None:
        return validated_child

    child_digest = mandate_digest(validated_child)
    caps_by_digest = per_action_limits or {}
    parent_caps = caps_by_digest.get(leaf_digest) if leaf_digest is not None else None
    child_caps = caps_by_digest.get(child_digest)

    for code in check_attenuation(
        leaf_mandate,
        validated_child,
        parent_per_action_limits=parent_caps,
        child_per_action_limits=child_caps,
    ):
        _append_unique(reasons, code)

    return validated_child


def _check_stateless_mandate_chain(
    reasons: list[ReasonCode],
    *,
    chain: Sequence[SignedMandate],
    evidence_digests: Sequence[str],
    request: Mapping[str, Any],
    public_keys: Mapping[str, Mapping[str, Any]],
    cold_root_key_id: str | None,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    bodies: list[dict[str, Any]] = []
    digests: list[str] = []
    caps_by_digest = per_action_limits or {}

    for idx, item in enumerate(chain):
        if not isinstance(item, SignedMandate):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return None, None
        expected_schema = ROOT_MANDATE_SCHEMA if idx == 0 else CHILD_MANDATE_SCHEMA
        expected_type = ROOT_MANDATE_TYPE if idx == 0 else CHILD_MANDATE_TYPE
        if not isinstance(item.body, Mapping) or item.body.get("schema") != expected_schema:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return None, None
        try:
            body = validate(expected_type, dict(item.body))
            sig_block = validate("signature.block", dict(item.signature))
        except (ValueError, TypeError, SchemaError, CanonicalError):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return None, None

        m_digest = mandate_digest(body)
        bodies.append(body)
        digests.append(m_digest)

        if body["principal_id"] != request["account_id"]:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        if body["attenuation"]["issuer_key_id"] != sig_block["key_id"]:
            _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

        sig_key_id = sig_block["key_id"]
        if idx == 0:
            if cold_root_key_id is not None and sig_key_id != cold_root_key_id:
                _append_unique(reasons, ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT)
            key_rec = public_keys.get(sig_key_id)
            if key_rec is None:
                _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
            else:
                if key_rec.get("suite_id") != ROOT_SIGN_SUITE:
                    _append_unique(reasons, ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT)
                for code in verify_signature_block(
                    sig_block,
                    expected_purpose=SignPurpose.ROOT_MANDATE,
                    expected_payload_digest=m_digest,
                    expected_suite=ROOT_SIGN_SUITE,
                    key_record=key_rec,
                    expected_key_id=sig_key_id,
                ):
                    _append_unique(reasons, code)
        else:
            parent_body = bodies[idx - 1]
            parent_digest = digests[idx - 1]
            for code in check_attenuation(
                parent_body,
                body,
                parent_per_action_limits=caps_by_digest.get(parent_digest),
                child_per_action_limits=caps_by_digest.get(m_digest),
            ):
                _append_unique(reasons, code)
            if sig_block["ctx"]["authority_id"] != parent_body["delegate_id"]:
                _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
            key_rec = public_keys.get(sig_key_id)
            if key_rec is None:
                _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
            else:
                for code in verify_signature_block(
                    sig_block,
                    expected_purpose=SignPurpose.CHILD_MANDATE,
                    expected_payload_digest=m_digest,
                    expected_suite=CHILD_SIGN_SUITE,
                    key_record=key_rec,
                    expected_key_id=sig_key_id,
                ):
                    _append_unique(reasons, code)

    if evidence_digests and list(evidence_digests) != digests:
        _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

    m = request["m"]
    leaf = bodies[-1]
    if m is not None and request["type"] in {
        SignerOp.SIGN_DISPATCH.value,
        SignerOp.SIGN_WWAP_ENVELOPE.value,
        SignerOp.SIGN_CHILD_MANDATE.value,
    }:
        if m["authority_id"] != leaf["delegate_id"]:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)

    return leaf, digests[-1]


def _check_stateless_limits(
    reasons: list[ReasonCode],
    *,
    leaf_mandate: Mapping[str, Any],
    leaf_digest: str | None,
    amount: int | None,
    fee_amount: int | None,
    asset_id: str,
    action_kind: str | None,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None,
) -> None:
    asset_caps = asset_limits_map(leaf_mandate["per_asset_limits"])
    fee_caps = asset_limits_map(leaf_mandate["fee_limits"])
    if asset_caps is None or fee_caps is None:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        return

    if amount is not None:
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        elif amount > 0:
            cap = asset_caps.get(asset_id)
            if cap is None or amount > cap:
                _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
            if action_kind is not None and per_action_limits and leaf_digest in per_action_limits:
                action_caps = normalize_per_action_limits(per_action_limits[leaf_digest])
                action_cap = action_caps.get((action_kind, asset_id))
                if action_cap is not None and amount > action_cap:
                    _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)

    if fee_amount is not None:
        if isinstance(fee_amount, bool) or not isinstance(fee_amount, int) or fee_amount < 0:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        elif fee_amount > 0:
            fee_cap = fee_caps.get(asset_id)
            if fee_cap is None or fee_amount > fee_cap:
                _append_unique(reasons, ReasonCode.FEE_LIMIT_EXCEEDED)
