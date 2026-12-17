"""Fail-closed loader and invoker for stateless signer re-checks.

Provides two entry points:
1. ``run_gated_send_recheck(...)`` (Round 4 / Ruling 14 / Finding 2): calls
   ``wwaa_core.broker.stateless.recheck_gated_send(...)`` before every
   ``SIGN_WWAP_ENVELOPE`` using only the signer's pinned cold root, its own
   delegate key id, its own applied policy epoch, and genesis label-to-key
   bindings (zero caller-asserted amounts, action kinds, or clocks). Includes a
   temporary Contract Amendment 6 fallback ONLY when a mandate carries pending
   ``delegate_key_id`` before 0B freezes it on ``auth.mandate`` /
   ``auth.child_mandate``.
2. ``run_recheck_hook(...)``: calls the configured dotted-name stateless hook
   (default ``wwaa_core.broker:recheck_stateless``) before
   ``SIGN_CHILD_MANDATE``.

Return value interpretation is strict and fail-closed:
- An empty ``list`` or ``tuple`` means every stateless check passed (proceed).
- A non-empty ``list`` or ``tuple`` means ``REFUSED`` with its first ``ReasonCode``.
- Anything else (``None``, ``True``, ``False``, a mapping, invalid reason code,
  missing/unimportable hook, or any raised exception) fails closed with
  ``(SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE)``.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping, Sequence, Set
from typing import Any

from wwaa_core.broker._pending_contract import (
    action_intent_digest_with_effect,
    validate_action_intent_with_effect,
    validate_signed_context_with_mandate,
)
from wwaa_core.broker.effects import (
    AudienceRule,
    effect_spec_for,
    extract_effect_value,
)
from wwaa_core.broker.stateless import recheck_gated_send
from wwaa_core.canonical import CanonicalError, parse_index
from wwaa_core.dst import FIXTURE_ASSET_ID, RECORD_TYPES, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates.builder import (
    CHILD_MANDATE_SCHEMA,
    CHILD_MANDATE_TYPE,
    CHILD_SIGN_SUITE,
    ROOT_MANDATE_SCHEMA,
    ROOT_MANDATE_TYPE,
    ROOT_SIGN_SUITE,
    key_id_for_record,
)
from wwaa_core.mandates.models import SignedMandate
from wwaa_core.mandates.verify import (
    asset_limits_map,
    check_attenuation,
    mandate_per_action_limits,
    verify_signature_block,
)
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import KeyRole, SignerOp, SignerResult, SignPurpose

from wwaa_services.isolated_signer.daemon._pending_contract import (
    mandate_digest_compat,
    mandate_has_frozen_delegate_key_id,
    validate_mandate_body_compat,
)

DEFAULT_RECHECK_HOOK = "wwaa_core.broker:recheck_stateless"


def load_recheck_callable(spec: str) -> Callable[..., Any]:
    """Resolve ``module.path:attr`` to a callable or raise ``ImportError``."""
    if not isinstance(spec, str) or ":" not in spec:
        raise ImportError(f"invalid recheck hook spec {spec!r}; expected 'module:callable'")
    module_name, attr_name = spec.split(":", 1)
    if not module_name or not attr_name:
        raise ImportError(f"invalid recheck hook spec {spec!r}")
    module = importlib.import_module(module_name)
    target: Any = module
    for part in attr_name.split("."):
        target = getattr(target, part)
    if not callable(target):
        raise ImportError(f"recheck hook {spec!r} is not callable")
    return target


def deserialize_mandate_chain(
    raw_chain: Sequence[Mapping[str, Any]] | None,
) -> tuple[SignedMandate, ...] | None:
    """Convert wire ``[{body, signature}, ...]`` dicts into ``SignedMandate`` instances."""
    if raw_chain is None:
        return None
    out: list[SignedMandate] = []
    for item in raw_chain:
        if isinstance(item, SignedMandate):
            out.append(item)
        else:
            out.append(SignedMandate(body=dict(item["body"]), signature=dict(item["signature"])))
    return tuple(out)


def _chain_uses_pending_delegate_key_id(chain: Sequence[SignedMandate]) -> bool:
    if mandate_has_frozen_delegate_key_id():
        return False
    return any(isinstance(sm.body, Mapping) and "delegate_key_id" in sm.body for sm in chain)


def _mandate_binds_key_compat(
    mandate_body: Mapping[str, Any],
    key_id: str,
    delegate_bindings: Mapping[str, str | frozenset[str]] | None,
    known_keys: Mapping[str, Mapping[str, Any]],
) -> bool:
    """Bind mandate to ``key_id`` via ``delegate_key_id`` first, else genesis label mapping."""
    direct_key = mandate_body.get("delegate_key_id")
    if isinstance(direct_key, str) and direct_key:
        return direct_key == key_id
    delegate_id = str(mandate_body["delegate_id"])
    if delegate_bindings is not None and delegate_id in delegate_bindings:
        bound = delegate_bindings[delegate_id]
        if isinstance(bound, str):
            return bound == key_id
        return key_id in bound
    if len(delegate_id) == 128 and f"s512:{delegate_id}" == key_id and key_id in known_keys:
        return True
    return False


def _recheck_gated_send_pending_delegate_key_id(
    *,
    signed_context: Mapping[str, Any],
    payload_type: str,
    payload: Mapping[str, Any],
    action_intent: Mapping[str, Any],
    authorization: Mapping[str, Any],
    mandate_chain: Sequence[SignedMandate],
    public_keys: Mapping[str, Mapping[str, Any]],
    cold_root_key_id: str,
    signer_delegate_key_id: str,
    signer_policy_epoch: int,
    delegate_bindings: Mapping[str, str | frozenset[str]] | None,
) -> list[ReasonCode]:
    """Pending Amendment 6 mirror of ``recheck_gated_send`` for mandates carrying ``delegate_key_id``.

    Runs ONLY while frozen ``auth.mandate`` / ``auth.child_mandate`` lack
    ``delegate_key_id``. Once 0B freezes Amendment 6, ``run_gated_send_recheck``
    routes 100% of calls directly to ``wwaa_core.broker.stateless.recheck_gated_send``.
    """
    reasons: list[ReasonCode] = []

    def _add(code: ReasonCode) -> None:
        if code not in reasons:
            reasons.append(code)

    try:
        validated_ctx = validate_signed_context_with_mandate(dict(signed_context), require_mandate_digest=True)
    except (ValueError, TypeError, SchemaError, CanonicalError):
        _add(ReasonCode.UNTYPED_PROPOSAL)
        return reasons

    if validated_ctx["purpose"] != SignPurpose.WWAP_ENVELOPE.value:
        _add(ReasonCode.GRANT_RESTRICTED)
    vf = validated_ctx["validity_and_fence"]
    if parse_index(vf["not_before"]) >= parse_index(vf["expires_at"]):
        _add(ReasonCode.UNTYPED_PROPOSAL)
    ctx_pe = parse_index(validated_ctx["policy_epoch"])
    if ctx_pe < signer_policy_epoch:
        _add(ReasonCode.POLICY_EPOCH_SUPERSEDED)
    elif ctx_pe > signer_policy_epoch:
        _add(ReasonCode.STATUS_WATERMARK_STALE)

    if payload_type not in RECORD_TYPES:
        _add(ReasonCode.UNTYPED_PROPOSAL)
        return reasons
    try:
        validated_payload = validate(payload_type, dict(payload))
        computed_payload_digest = digest_text(record_digest(payload_type, validated_payload))
    except (ValueError, TypeError, SchemaError, CanonicalError):
        _add(ReasonCode.UNTYPED_PROPOSAL)
        return reasons

    try:
        validated_intent = validate_action_intent_with_effect(dict(action_intent), require_effect_binding=True)
        computed_intent_digest = action_intent_digest_with_effect(validated_intent)
        validated_auth = validate("authorization", dict(authorization))
    except (ValueError, TypeError, SchemaError, CanonicalError):
        _add(ReasonCode.UNTYPED_PROPOSAL)
        return reasons

    if validated_auth["binding_kind"] != "MANDATE":
        _add(ReasonCode.GRANT_RESTRICTED)

    if validated_ctx["payload_digest"] != computed_payload_digest:
        _add(ReasonCode.PAYLOAD_DIGEST_MISMATCH)
    if (
        validated_intent.get("effect_payload_type") != payload_type
        or validated_intent.get("effect_payload_digest") != computed_payload_digest
    ):
        _add(ReasonCode.PAYLOAD_DIGEST_MISMATCH)
    if validated_auth["action_intent_digest"] != computed_intent_digest:
        _add(ReasonCode.EVIDENCE_SIGNATURE_INVALID)

    if validated_ctx["account_id"] != validated_intent["principal_id"]:
        _add(ReasonCode.PRINCIPAL_MISMATCH)
    if validated_ctx["authority_id"] != validated_intent["delegate_id"]:
        _add(ReasonCode.PRINCIPAL_MISMATCH)
    if validated_ctx["audience"] != validated_intent["audience"]:
        _add(ReasonCode.RECIPIENT_NOT_ALLOWED)
    if validated_ctx["operation_id"] != validated_intent["original_operation_id"]:
        _add(ReasonCode.EVIDENCE_SIGNATURE_INVALID)
    if validated_ctx["nonce"] != validated_intent["nonce"]:
        _add(ReasonCode.EVIDENCE_SIGNATURE_INVALID)
    if validated_ctx["validity_and_fence"]["expires_at"] != validated_intent["expires_at"]:
        _add(ReasonCode.EVIDENCE_SIGNATURE_INVALID)

    spec = effect_spec_for(validated_intent["action_kind"])
    if spec is None or not spec.sends_outbound:
        _add(ReasonCode.GRANT_RESTRICTED)
    else:
        aud_rule = spec.audience_for(payload_type)
        if aud_rule is None:
            _add(ReasonCode.GRANT_RESTRICTED)
        elif aud_rule is AudienceRule.RECIPIENT:
            if validated_ctx["audience"] != validated_intent["recipient_authority_id"]:
                _add(ReasonCode.RECIPIENT_NOT_ALLOWED)
        elif aud_rule is AudienceRule.LEDGER:
            if not validated_ctx["audience"]:
                _add(ReasonCode.RECIPIENT_NOT_ALLOWED)

    del_key_rec = public_keys.get(signer_delegate_key_id)
    if del_key_rec is None:
        _add(ReasonCode.VERIFICATION_UNAVAILABLE)
    else:
        val_del_key = validate("key", dict(del_key_rec))
        if (
            key_id_for_record(val_del_key) != signer_delegate_key_id
            or val_del_key["suite_id"] != CHILD_SIGN_SUITE
            or validated_ctx["suite_id"] != val_del_key["suite_id"]
        ):
            _add(ReasonCode.KEY_NOT_IN_KEYSET)

    bodies: list[dict[str, Any]] = []
    digests: list[str] = []
    for idx, item in enumerate(mandate_chain):
        expected_schema = ROOT_MANDATE_SCHEMA if idx == 0 else CHILD_MANDATE_SCHEMA
        expected_type = ROOT_MANDATE_TYPE if idx == 0 else CHILD_MANDATE_TYPE
        if not isinstance(item.body, Mapping) or item.body.get("schema") != expected_schema:
            _add(ReasonCode.UNTYPED_PROPOSAL)
            return reasons
        try:
            body = validate_mandate_body_compat(expected_type, item.body)
            sig_block = validate("signature.block", dict(item.signature))
        except (ValueError, TypeError, SchemaError, CanonicalError):
            _add(ReasonCode.UNTYPED_PROPOSAL)
            return reasons
        m_digest = mandate_digest_compat(body)
        bodies.append(body)
        digests.append(m_digest)

        if body["principal_id"] != validated_ctx["account_id"]:
            _add(ReasonCode.PRINCIPAL_MISMATCH)
        if body["attenuation"]["issuer_key_id"] != sig_block["key_id"]:
            _add(ReasonCode.EVIDENCE_SIGNATURE_INVALID)
        sig_ctx = sig_block["ctx"]
        svf = sig_ctx["validity_and_fence"]
        if parse_index(svf["not_before"]) >= parse_index(svf["expires_at"]):
            _add(ReasonCode.UNTYPED_PROPOSAL)
        sig_pe = parse_index(sig_ctx["policy_epoch"])
        if sig_pe < signer_policy_epoch:
            _add(ReasonCode.POLICY_EPOCH_SUPERSEDED)
        elif sig_pe > signer_policy_epoch:
            _add(ReasonCode.STATUS_WATERMARK_STALE)

        sig_key_id = sig_block["key_id"]
        if idx == 0:
            if sig_key_id != cold_root_key_id:
                _add(ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT)
            key_rec = public_keys.get(sig_key_id)
            if key_rec is None:
                _add(ReasonCode.VERIFICATION_UNAVAILABLE)
            else:
                if key_rec.get("suite_id") != ROOT_SIGN_SUITE:
                    _add(ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT)
                for code in verify_signature_block(
                    sig_block,
                    expected_purpose=SignPurpose.ROOT_MANDATE,
                    expected_payload_digest=m_digest,
                    expected_suite=ROOT_SIGN_SUITE,
                    key_record=key_rec,
                    expected_key_id=sig_key_id,
                ):
                    _add(code)
        else:
            parent_body = bodies[idx - 1]
            parent_no_dkid = {k: v for k, v in parent_body.items() if k != "delegate_key_id"}
            child_no_dkid = {k: v for k, v in body.items() if k != "delegate_key_id"}
            # Temporarily check attenuation using the actual parent digest.
            if body["attenuation"]["parent_mandate_digest"] != digests[idx - 1]:
                _add(ReasonCode.EVIDENCE_SIGNATURE_INVALID)
            else:
                # Re-run check_attenuation for all narrowing dimensions (set parent_mandate_digest equal
                # only when parent carried delegate_key_id so check_attenuation's internal digest matches).
                if "delegate_key_id" in parent_body:
                    child_for_att = dict(child_no_dkid)
                    child_for_att["attenuation"] = dict(child_no_dkid["attenuation"])
                    child_for_att["attenuation"]["parent_mandate_digest"] = mandate_digest_compat(
                        parent_no_dkid
                    )
                    for code in check_attenuation(parent_no_dkid, child_for_att):
                        _add(code)
                else:
                    for code in check_attenuation(parent_no_dkid, child_no_dkid):
                        _add(code)
            if sig_ctx["authority_id"] != parent_body["delegate_id"]:
                _add(ReasonCode.PRINCIPAL_MISMATCH)
            if not _mandate_binds_key_compat(parent_body, sig_key_id, delegate_bindings, public_keys):
                _add(ReasonCode.KEY_NOT_IN_KEYSET)
            key_rec = public_keys.get(sig_key_id)
            if key_rec is None:
                _add(ReasonCode.VERIFICATION_UNAVAILABLE)
            else:
                for code in verify_signature_block(
                    sig_block,
                    expected_purpose=SignPurpose.CHILD_MANDATE,
                    expected_payload_digest=m_digest,
                    expected_suite=CHILD_SIGN_SUITE,
                    key_record=key_rec,
                    expected_key_id=sig_key_id,
                ):
                    _add(code)

    leaf_mandate = bodies[-1]
    leaf_digest = digests[-1]
    if validated_auth["binding_digest"] != leaf_digest:
        _add(ReasonCode.EVIDENCE_SIGNATURE_INVALID)
    if validated_ctx.get("mandate_digest") != leaf_digest:
        _add(ReasonCode.EVIDENCE_SIGNATURE_INVALID)
    if validated_ctx["authority_id"] != leaf_mandate["delegate_id"]:
        _add(ReasonCode.PRINCIPAL_MISMATCH)
    if not _mandate_binds_key_compat(leaf_mandate, signer_delegate_key_id, delegate_bindings, public_keys):
        _add(ReasonCode.KEY_NOT_IN_KEYSET)

    intent_action_kind = validated_intent["action_kind"]
    if intent_action_kind not in leaf_mandate["allowed_actions"]:
        _add(ReasonCode.ACTION_NOT_IN_MANDATE)
    if validated_intent["purpose"] not in leaf_mandate["purpose_rules"]:
        _add(ReasonCode.DATA_SCOPE_EXCEEDED)
    if validated_intent["recipient_authority_id"] not in leaf_mandate["recipient_rules"]:
        _add(ReasonCode.RECIPIENT_NOT_ALLOWED)

    leaf_exp = parse_index(leaf_mandate["expires_at"])
    if parse_index(validated_intent["expires_at"]) > leaf_exp:
        _add(ReasonCode.MANDATE_EXPIRED)
    if parse_index(validated_ctx["validity_and_fence"]["expires_at"]) > leaf_exp:
        _add(ReasonCode.MANDATE_EXPIRED)

    leaf_asset_caps = asset_limits_map(leaf_mandate["per_asset_limits"])
    leaf_fee_caps = asset_limits_map(leaf_mandate["fee_limits"])
    leaf_action_caps = mandate_per_action_limits(leaf_mandate)
    intent_limits = asset_limits_map(validated_intent["all_in_asset_limits"])
    if (
        leaf_asset_caps is None
        or leaf_fee_caps is None
        or leaf_action_caps is None
        or intent_limits is None
    ):
        _add(ReasonCode.UNTYPED_PROPOSAL)
    else:
        for asset_id, intent_max in intent_limits.items():
            mandate_cap = leaf_asset_caps.get(asset_id)
            if mandate_cap is None or intent_max > mandate_cap:
                _add(ReasonCode.BUDGET_EXCEEDED)
            act_cap = leaf_action_caps.get((intent_action_kind, asset_id))
            if act_cap is not None and intent_max > act_cap:
                _add(ReasonCode.BUDGET_EXCEEDED)
        if spec is not None and payload_type in spec.allowed_payload_types:
            eff_val = extract_effect_value(spec.action_kind, payload_type, validated_payload)
            if eff_val.amount > 0:
                val_asset = eff_val.asset_id
                if val_asset is None:
                    _add(ReasonCode.UNTYPED_PROPOSAL)
                else:
                    intent_cap = intent_limits.get(val_asset)
                    if intent_cap is None or eff_val.amount > intent_cap:
                        _add(ReasonCode.BUDGET_EXCEEDED)
                    mandate_cap = leaf_asset_caps.get(val_asset)
                    if mandate_cap is None or eff_val.amount > mandate_cap:
                        _add(ReasonCode.BUDGET_EXCEEDED)
                    act_cap = leaf_action_caps.get((intent_action_kind, val_asset))
                    if act_cap is not None and eff_val.amount > act_cap:
                        _add(ReasonCode.BUDGET_EXCEEDED)
            if eff_val.fee > 0:
                val_asset = eff_val.asset_id
                fee_cap = leaf_fee_caps.get(val_asset) if val_asset is not None else None
                if fee_cap is None or eff_val.fee > fee_cap:
                    _add(ReasonCode.FEE_LIMIT_EXCEEDED)
            if payload_type == "terms":
                if validated_intent["term_cid"] != computed_payload_digest:
                    _add(ReasonCode.TERM_CID_MISMATCH)
            elif payload_type in (
                "commerce.quote",
                "dispute.case_intent",
                "dispute.evidence",
                "dispute.disposition",
            ):
                if validated_intent["term_cid"] != validated_payload["term_cid"]:
                    _add(ReasonCode.TERM_CID_MISMATCH)
            elif payload_type == "access.release":
                if validated_intent["term_cid"] != validated_payload["order_ref"]:
                    _add(ReasonCode.TERM_CID_MISMATCH)

    return reasons


def run_gated_send_recheck(
    *,
    signed_context: Mapping[str, Any],
    payload_type: str,
    payload: Mapping[str, Any],
    action_intent: Mapping[str, Any],
    authorization: Mapping[str, Any],
    mandate_chain: Sequence[SignedMandate],
    public_keys: Mapping[str, Mapping[str, Any]],
    cold_root_key_id: str,
    signer_delegate_key_id: str,
    signer_policy_epoch: int,
    delegate_bindings: Mapping[str, str | frozenset[str]] | None = None,
) -> tuple[SignerResult, ReasonCode | None]:
    """Run ``wwaa_core.broker.stateless.recheck_gated_send`` fail-closed."""
    try:
        if _chain_uses_pending_delegate_key_id(mandate_chain):
            outcome = _recheck_gated_send_pending_delegate_key_id(
                signed_context=signed_context,
                payload_type=payload_type,
                payload=payload,
                action_intent=action_intent,
                authorization=authorization,
                mandate_chain=mandate_chain,
                public_keys=public_keys,
                cold_root_key_id=cold_root_key_id,
                signer_delegate_key_id=signer_delegate_key_id,
                signer_policy_epoch=signer_policy_epoch,
                delegate_bindings=delegate_bindings,
            )
        else:
            outcome = recheck_gated_send(
                signed_context=signed_context,
                payload_type=payload_type,
                payload=payload,
                action_intent=action_intent,
                authorization=authorization,
                mandate_chain=mandate_chain,
                public_keys=public_keys,
                cold_root_key_id=cold_root_key_id,
                signer_delegate_key_id=signer_delegate_key_id,
                signer_policy_epoch=signer_policy_epoch,
                delegate_bindings=delegate_bindings,
            )
    except Exception:
        return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE
    return _interpret_reason_sequence(outcome)


def run_recheck_hook(
    hook_spec: str,
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    key_role: KeyRole,
    allowed_ops: Set[SignerOp],
    current_epoch: int,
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
) -> tuple[SignerResult, ReasonCode | None]:
    """Execute the configured stateless re-check hook and fail closed on any error."""
    try:
        fn = load_recheck_callable(hook_spec)
    except Exception:
        return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE

    try:
        outcome = fn(
            sign_request,
            key_record,
            key_role=key_role,
            allowed_ops=allowed_ops,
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
        return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE

    return _interpret_reason_sequence(outcome)


def _interpret_reason_sequence(outcome: Any) -> tuple[SignerResult, ReasonCode | None]:
    if type(outcome) is not list and type(outcome) is not tuple:
        return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE
    if len(outcome) == 0:
        return SignerResult.SIGNED, None
    first = outcome[0]
    if isinstance(first, ReasonCode):
        return SignerResult.REFUSED, first
    if isinstance(first, str):
        try:
            return SignerResult.REFUSED, ReasonCode(first)
        except ValueError:
            return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE
    return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE


__all__ = [
    "DEFAULT_RECHECK_HOOK",
    "deserialize_mandate_chain",
    "load_recheck_callable",
    "run_gated_send_recheck",
    "run_recheck_hook",
]
