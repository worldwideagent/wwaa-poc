"""Stateless pre-signing rechecks called by the isolated signer before every signature.

Provides two entry points:
- ``recheck_gated_send(...)`` (Ruling 14 / Findings 2, 3, 19): the full stateless
  re-check for every gated outbound send. Takes no caller-asserted amount,
  action kind, or clock; verifies all five digest links, verifies the mandate
  chain cryptographically up to the pinned ``cold_root_key_id``, verifies that
  the leaf mandate binds ``signer_delegate_key_id``, checks the ``action_intent``
  against the leaf mandate, reads the outbound record's value directly through
  the closed ``EFFECT_SPECS`` table, checks ``policy_epoch`` against
  ``signer_policy_epoch``, and verifies the validity window is well formed.
- ``recheck_stateless(...)``: legacy/general pre-signing recheck for non-send
  delegate operations (such as ``SIGN_CHILD_MANDATE`` and ``KEM_DECAPSULATE``).
  Purpose ``DISPATCH`` is retired and refused in both entry points (Ruling 14).

Import surface is kept intentionally minimal: standard library, ``canonical``,
``dst``, ``errors``, ``types`` / ``types.signing``, ``mandates`` (``crypto_pq.public``
only), and ``broker.{_pending_contract,effects}`` — never ``crypto_pq.secret``,
``vouch``, ``demurrage_q64``, ``wwaa_ledger``, or ``wwaa_services``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from typing import Any

from wwaa_core.broker._pending_contract import (
    SignerKeyRecord,
    StatelessSignRequest,
    _record_has_field,
    action_intent_digest_with_effect,
    validate_action_intent_with_effect,
    validate_signed_context_with_mandate,
)
from wwaa_core.broker.effects import (
    AudienceRule,
    admitted_fault_cost,
    effect_spec_for,
    extract_effect_value,
)
from wwaa_core.broker.owner_approval import OwnerActionApproval, check_action_approval
from wwaa_core.canonical import CanonicalError, loads_strict, parse_index
from wwaa_core.dst import (
    FIXTURE_ASSET_ID,
    RECORD_TYPES,
    SUITES,
    digest_text,
    object_digest,
    parse_digest_text,
)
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
from wwaa_core.mandates.verify import (
    _key_matches_binding,
    _merge_per_action_caps,
    asset_limits_map,
    check_attenuation,
    mandate_per_action_limits,
    verify_signature_block,
)
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import PURPOSE_ALLOWLIST, SIGNING_PURPOSE, KeyRole, SignerOp, SignPurpose

_COLD_PURPOSES: frozenset[SignPurpose] = frozenset(
    {
        SignPurpose.ROOT_MANDATE,
        SignPurpose.POLICY_UPDATE,
        SignPurpose.APPROVAL,
    }
)
# Ruling 14: SignPurpose.DISPATCH is retired and accepted nowhere.
_HOT_PURPOSES: frozenset[SignPurpose] = frozenset(
    {
        SignPurpose.WWAP_ENVELOPE,
        SignPurpose.CHILD_MANDATE,
        SignPurpose.POLICY_ACK,
        SignPurpose.SPINE_DECISION,
    }
)
_MANDATE_REQUIRED_OPS: frozenset[SignerOp] = frozenset(
    {
        SignerOp.SIGN_DISPATCH,
        SignerOp.SIGN_WWAP_ENVELOPE,
        SignerOp.SIGN_CHILD_MANDATE,
    }
)
_KEM_SUITE = "frodokem-640-shake-salted"


def _append_unique(reasons: list[ReasonCode], code: ReasonCode) -> None:
    if code not in reasons:
        reasons.append(code)


def _parse_mapping_or_bytes(raw: Mapping[str, Any] | bytes) -> dict[str, Any]:
    if isinstance(raw, bytes):
        parsed = loads_strict(raw, reject_noncanonical=True)
        if not isinstance(parsed, Mapping):
            raise CanonicalError("expected JSON object")
        return dict(parsed)
    if isinstance(raw, Mapping):
        return dict(raw)
    raise CanonicalError("expected mapping or canonical JSON bytes")


def _mandate_binds_key(
    mandate_body: Mapping[str, Any],
    key_id: str,
    delegate_bindings: Mapping[str, str | frozenset[str]] | None,
    known_keys: Mapping[str, Mapping[str, Any]],
) -> bool:
    """Return True iff ``mandate_body`` cryptographically binds ``key_id``.

    Checks, in order:
    1. Pending optional ``delegate_key_id`` field on the mandate body.
    2. Explicit caller-supplied ``delegate_bindings`` entry for ``delegate_id``.
    3. Direct 128-hex key digest in ``delegate_id`` matching ``s512:<delegate_id>``.

    Any unbound human label returns ``False`` (Finding 20 / Ruling 14).
    """
    direct_key = mandate_body.get("delegate_key_id")
    if isinstance(direct_key, str) and direct_key:
        return direct_key == key_id
    delegate_id = str(mandate_body["delegate_id"])
    if delegate_bindings is not None and delegate_id in delegate_bindings:
        return _key_matches_binding(delegate_bindings[delegate_id], key_id)
    if len(delegate_id) == 128 and f"s512:{delegate_id}" == key_id and key_id in known_keys:
        return True
    return False


def recheck_gated_send(
    *,
    signed_context: Mapping[str, Any] | bytes,
    payload_type: str,
    payload: Mapping[str, Any] | bytes,
    action_intent: Mapping[str, Any] | bytes,
    authorization: Mapping[str, Any] | bytes,
    mandate_chain: Sequence[SignedMandate] | None,
    public_keys: Mapping[str, Mapping[str, Any]] | None,
    cold_root_key_id: str | None,
    signer_delegate_key_id: str | None,
    signer_policy_epoch: int,
    delegate_bindings: Mapping[str, str | frozenset[str]] | None = None,
    ledger_issuer: str | None = None,
    owner_approval: Mapping[str, Any] | None = None,
    owner_approval_signature: Mapping[str, Any] | None = None,
) -> list[ReasonCode]:
    """Stateless pre-signing re-check for a gated outbound WWAP send (Ruling 14, 16, 19).

    Takes no caller-asserted amount, action kind, or ledger clock. When
    ``ledger_issuer`` is supplied (the genesis ledger issuer pinned by the
    signer), every ``AudienceRule.LEDGER`` record must have
    ``signed_context["audience"] == ledger_issuer`` (otherwise refused with
    ``RECIPIENT_NOT_ALLOWED``, or ``VERIFICATION_UNAVAILABLE`` if empty). When
    ``ledger_issuer`` is ``None`` (caller did not pass a genesis issuer), this
    function requires a non-empty audience while ``evaluate()`` and the signer's
    genesis pin enforce exact equality with the genesis ledger issuer.

    ``owner_approval`` and ``owner_approval_signature`` are the owner's approval of
    exactly this intent. They count only for an admitted fault, a disposition that
    names the signing account. Such a record needs its highest cost, unchanged, in
    the intent. A mandate covers it up to its asset limit, an approval covers it
    whatever the limit is. What is left of the limit is the node's to know: this
    check sees no budget.

    Returns a list of ``ReasonCode`` failures; an empty list means every check
    passed and the signer may sign ``signed_context``. Fails closed on any
    unexpected exception.
    """
    try:
        return _recheck_gated_send_inner(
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
            ledger_issuer=ledger_issuer,
            owner_approval=owner_approval,
            owner_approval_signature=owner_approval_signature,
        )
    except Exception:
        return [ReasonCode.VERIFICATION_UNAVAILABLE]


def _recheck_gated_send_inner(
    *,
    signed_context: Mapping[str, Any] | bytes | None,
    payload_type: str | None,
    payload: Mapping[str, Any] | bytes | None,
    action_intent: Mapping[str, Any] | bytes | None,
    authorization: Mapping[str, Any] | bytes | None,
    mandate_chain: Sequence[SignedMandate] | None,
    public_keys: Mapping[str, Mapping[str, Any]] | None,
    cold_root_key_id: str | None,
    signer_delegate_key_id: str | None,
    signer_policy_epoch: int,
    delegate_bindings: Mapping[str, str | frozenset[str]] | None,
    ledger_issuer: str | None,
    owner_approval: Mapping[str, Any] | None,
    owner_approval_signature: Mapping[str, Any] | None,
) -> list[ReasonCode]:
    reasons: list[ReasonCode] = []

    # 1. Missing required evidence fails closed with VERIFICATION_UNAVAILABLE.
    if (
        signed_context is None
        or payload is None
        or action_intent is None
        or authorization is None
        or not isinstance(cold_root_key_id, str)
        or not cold_root_key_id
        or not isinstance(signer_delegate_key_id, str)
        or not signer_delegate_key_id
        or public_keys is None
        or not isinstance(public_keys, Mapping)
        or mandate_chain is None
        or len(mandate_chain) == 0
    ):
        _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)

    if isinstance(signer_policy_epoch, bool) or not isinstance(signer_policy_epoch, int) or signer_policy_epoch < 0:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        valid_policy_epoch = False
    else:
        valid_policy_epoch = True

    keys_map: dict[str, Mapping[str, Any]] = dict(public_keys) if isinstance(public_keys, Mapping) else {}

    # 2. Validate signed_context (requires purpose WWAP_ENVELOPE and mandate_digest).
    validated_ctx: dict[str, Any] | None = None
    if signed_context is not None:
        try:
            parsed_ctx = _parse_mapping_or_bytes(signed_context)
            validated_ctx = validate_signed_context_with_mandate(parsed_ctx, require_mandate_digest=True)
        except (ValueError, TypeError, SchemaError, CanonicalError):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

    if validated_ctx is not None:
        if validated_ctx["purpose"] != SignPurpose.WWAP_ENVELOPE.value:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        vf = validated_ctx["validity_and_fence"]
        if parse_index(vf["not_before"]) >= parse_index(vf["expires_at"]):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        if valid_policy_epoch:
            ctx_pe = parse_index(validated_ctx["policy_epoch"])
            if ctx_pe < signer_policy_epoch:
                _append_unique(reasons, ReasonCode.POLICY_EPOCH_SUPERSEDED)
            elif ctx_pe > signer_policy_epoch:
                _append_unique(reasons, ReasonCode.STATUS_WATERMARK_STALE)

    # 3. Validate outbound payload against payload_type and compute its digest.
    validated_payload: dict[str, Any] | None = None
    computed_payload_digest: str | None = None
    if not isinstance(payload_type, str) or payload_type not in RECORD_TYPES:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
    elif payload is not None:
        try:
            parsed_payload = _parse_mapping_or_bytes(payload)
            validated_payload = validate(payload_type, parsed_payload)
            computed_payload_digest = digest_text(record_digest(payload_type, validated_payload))
        except (ValueError, TypeError, SchemaError, CanonicalError):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

    # 4. Validate action_intent (requires effect_payload_type and effect_payload_digest).
    validated_intent: dict[str, Any] | None = None
    computed_intent_digest: str | None = None
    if action_intent is not None:
        try:
            parsed_intent = _parse_mapping_or_bytes(action_intent)
            validated_intent = validate_action_intent_with_effect(parsed_intent, require_effect_binding=True)
            computed_intent_digest = action_intent_digest_with_effect(validated_intent)
        except (ValueError, TypeError, SchemaError, CanonicalError):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

    # 5. Validate authorization.
    validated_auth: dict[str, Any] | None = None
    if authorization is not None:
        try:
            parsed_auth = _parse_mapping_or_bytes(authorization)
            validated_auth = validate("authorization", parsed_auth)
        except (ValueError, TypeError, SchemaError, CanonicalError):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

    # 5a. An owner's approval counts for an admitted fault and for nothing else.
    fault = admitted_fault_cost(
        payload_type,
        validated_payload,
        str(validated_intent["principal_id"]) if validated_intent is not None else None,
    )
    by_approval = validated_auth is not None and validated_auth["binding_kind"] == "APPROVAL"
    if by_approval and validated_auth is not None:
        if fault is None or validated_intent is None or validated_ctx is None or not valid_policy_epoch:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        elif owner_approval is None or owner_approval_signature is None:
            _append_unique(reasons, ReasonCode.APPROVAL_REQUIRED)
        else:
            approval = OwnerActionApproval(owner_approval, owner_approval_signature)
            for code in check_action_approval(
                approval,
                action_intent=validated_intent,
                cold_root_key=keys_map.get(cold_root_key_id or ""),
                cold_root_key_id=cold_root_key_id or "",
                policy_epoch=signer_policy_epoch,
                execution_domain_digest=validated_ctx["execution_domain_digest"],
            ):
                _append_unique(reasons, code)
            if validated_auth["binding_digest"] != approval.digest:
                _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)
    elif owner_approval is not None or owner_approval_signature is not None:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

    # 5b. A breach refund is the other way to admit a fault. No node builds it, so nobody signs it here.
    if payload_type == "vouch.instruction" and validated_payload is not None:
        if validated_payload["op"] == "HOLD_REFUND_BREACH":
            _append_unique(reasons, ReasonCode.ACTION_NOT_IN_MANDATE)

    # 6. Digest links (context -> record, intent -> record, authorization -> intent) & field consistency.
    if validated_ctx is not None and computed_payload_digest is not None:
        if validated_ctx["payload_digest"] != computed_payload_digest:
            _append_unique(reasons, ReasonCode.PAYLOAD_DIGEST_MISMATCH)

    if validated_intent is not None and computed_payload_digest is not None:
        if (
            validated_intent.get("effect_payload_type") != payload_type
            or validated_intent.get("effect_payload_digest") != computed_payload_digest
        ):
            _append_unique(reasons, ReasonCode.PAYLOAD_DIGEST_MISMATCH)

    if validated_auth is not None and computed_intent_digest is not None:
        if validated_auth["action_intent_digest"] != computed_intent_digest:
            _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

    if validated_ctx is not None and validated_intent is not None:
        if validated_ctx["account_id"] != validated_intent["principal_id"]:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        if validated_ctx["authority_id"] != validated_intent["delegate_id"]:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        if validated_ctx["audience"] != validated_intent["audience"]:
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
        if validated_ctx["operation_id"] != validated_intent["original_operation_id"]:
            _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)
        if validated_ctx["nonce"] != validated_intent["nonce"]:
            _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)
        if validated_ctx["validity_and_fence"]["expires_at"] != validated_intent["expires_at"]:
            _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

    # 7. Closed effects table check (action_kind -> allowed payload_type + audience rule).
    spec = effect_spec_for(validated_intent["action_kind"]) if validated_intent is not None else None
    if validated_intent is not None:
        if spec is None or not spec.sends_outbound:
            _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
        elif isinstance(payload_type, str):
            aud_rule = spec.audience_for(payload_type)
            if aud_rule is None:
                _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
            elif validated_ctx is not None:
                if aud_rule is AudienceRule.RECIPIENT:
                    if validated_ctx["audience"] != validated_intent["recipient_authority_id"]:
                        _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
                elif aud_rule is AudienceRule.LEDGER:
                    if ledger_issuer is not None:
                        if not isinstance(ledger_issuer, str) or not ledger_issuer:
                            _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
                        elif validated_ctx["audience"] != ledger_issuer:
                            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)
                    elif not validated_ctx["audience"]:
                        _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)

    # 8. Verify signer_delegate_key_id exists in public_keys and matches hot-delegate suite.
    if isinstance(signer_delegate_key_id, str) and signer_delegate_key_id:
        del_key_rec = keys_map.get(signer_delegate_key_id)
        if del_key_rec is None:
            _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
        else:
            try:
                val_del_key = validate("key", dict(del_key_rec))
                if (
                    key_id_for_record(val_del_key) != signer_delegate_key_id
                    or val_del_key["suite_id"] != CHILD_SIGN_SUITE
                ):
                    _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
                elif validated_ctx is not None and validated_ctx["suite_id"] != val_del_key["suite_id"]:
                    _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
            except (ValueError, TypeError, SchemaError, CanonicalError):
                _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)

    # 9. Verify mandate chain cryptographically up to cold_root_key_id.
    leaf_mandate: dict[str, Any] | None = None
    leaf_digest: str | None = None
    if mandate_chain is not None and len(mandate_chain) > 0:
        leaf_mandate, leaf_digest = _verify_gated_send_chain(
            reasons,
            chain=mandate_chain,
            expected_account_id=(validated_ctx["account_id"] if validated_ctx is not None else None),
            public_keys=keys_map,
            cold_root_key_id=cold_root_key_id,
            signer_policy_epoch=(signer_policy_epoch if valid_policy_epoch else None),
            delegate_bindings=delegate_bindings,
        )

    # 10. Link authorization & signed_context to leaf mandate, and bind leaf to signer_delegate_key_id.
    if leaf_mandate is not None and leaf_digest is not None:
        if validated_auth is not None and not by_approval and validated_auth["binding_digest"] != leaf_digest:
            _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)
        if validated_ctx is not None:
            if validated_ctx.get("mandate_digest") != leaf_digest:
                _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)
            if validated_ctx["authority_id"] != leaf_mandate["delegate_id"]:
                _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        if isinstance(signer_delegate_key_id, str) and signer_delegate_key_id:
            if not _mandate_binds_key(leaf_mandate, signer_delegate_key_id, delegate_bindings, keys_map):
                _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)

    # 11. Check action_intent and outbound record value against leaf mandate.
    if leaf_mandate is not None and validated_intent is not None:
        intent_action_kind = validated_intent["action_kind"]
        if intent_action_kind not in leaf_mandate["allowed_actions"]:
            _append_unique(reasons, ReasonCode.ACTION_NOT_IN_MANDATE)
        if validated_intent["purpose"] not in leaf_mandate["purpose_rules"]:
            _append_unique(reasons, ReasonCode.DATA_SCOPE_EXCEEDED)
        if validated_intent["recipient_authority_id"] not in leaf_mandate["recipient_rules"]:
            _append_unique(reasons, ReasonCode.RECIPIENT_NOT_ALLOWED)

        leaf_exp = parse_index(leaf_mandate["expires_at"])
        if parse_index(validated_intent["expires_at"]) > leaf_exp:
            _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)
        if validated_ctx is not None and parse_index(validated_ctx["validity_and_fence"]["expires_at"]) > leaf_exp:
            _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)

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
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        else:
            if fault is not None:
                # The intent says what the owner reads, the record what the ledger books.
                if intent_limits != dict([fault]):
                    _append_unique(reasons, ReasonCode.PAYLOAD_DIGEST_MISMATCH)
                if not by_approval and fault[1] > leaf_asset_caps.get(fault[0], 0):
                    _append_unique(reasons, ReasonCode.APPROVAL_REQUIRED)
            for asset_id, intent_max in intent_limits.items() if fault is None else ():
                mandate_cap = leaf_asset_caps.get(asset_id)
                if mandate_cap is None or intent_max > mandate_cap:
                    _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
                act_cap = leaf_action_caps.get((intent_action_kind, asset_id))
                if act_cap is not None and intent_max > act_cap:
                    _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)

            # Read value directly from the outbound record through the closed table.
            if (
                spec is not None
                and validated_payload is not None
                and isinstance(payload_type, str)
                and payload_type in spec.allowed_payload_types
            ):
                eff_val = extract_effect_value(spec.action_kind, payload_type, validated_payload)
                if payload_type in {"dispute.case_intent", "dispute.disposition"}:
                    slice_cap = leaf_action_caps.get((intent_action_kind, validated_payload["asset_id"]))
                    if slice_cap is not None and int(validated_payload["held_amount"]) > slice_cap:
                        _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
                if eff_val.amount > 0:
                    val_asset = eff_val.asset_id
                    if val_asset is None:
                        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
                    else:
                        intent_cap = intent_limits.get(val_asset)
                        if intent_cap is None or eff_val.amount > intent_cap:
                            _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
                        mandate_cap = leaf_asset_caps.get(val_asset)
                        if mandate_cap is None or eff_val.amount > mandate_cap:
                            _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
                        act_cap = leaf_action_caps.get((intent_action_kind, val_asset))
                        if act_cap is not None and eff_val.amount > act_cap:
                            _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
                if eff_val.fee > 0:
                    val_asset = eff_val.asset_id
                    fee_cap = leaf_fee_caps.get(val_asset) if val_asset is not None else None
                    if fee_cap is None or eff_val.fee > fee_cap:
                        _append_unique(reasons, ReasonCode.FEE_LIMIT_EXCEEDED)

                # Bind term_cid between intent and payload where payload carries a term reference.
                if payload_type == "terms" and computed_payload_digest is not None:
                    if validated_intent["term_cid"] != computed_payload_digest:
                        _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
                elif payload_type in (
                    "commerce.quote",
                    "dispute.case_intent",
                    "dispute.evidence",
                    "dispute.disposition",
                ):
                    if validated_intent["term_cid"] != validated_payload["term_cid"]:
                        _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)
                elif payload_type == "access.release":
                    if validated_intent["term_cid"] != validated_payload["order_ref"]:
                        _append_unique(reasons, ReasonCode.TERM_CID_MISMATCH)

    return reasons


def _verify_gated_send_chain(
    reasons: list[ReasonCode],
    *,
    chain: Sequence[SignedMandate],
    expected_account_id: str | None,
    public_keys: Mapping[str, Mapping[str, Any]],
    cold_root_key_id: str | None,
    signer_policy_epoch: int | None,
    delegate_bindings: Mapping[str, str | frozenset[str]] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    bodies: list[dict[str, Any]] = []
    digests: list[str] = []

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

        if expected_account_id is not None and body["principal_id"] != expected_account_id:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
        if body["attenuation"]["issuer_key_id"] != sig_block["key_id"]:
            _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

        sig_ctx = sig_block["ctx"]
        svf = sig_ctx["validity_and_fence"]
        if parse_index(svf["not_before"]) >= parse_index(svf["expires_at"]):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        if signer_policy_epoch is not None:
            sig_pe = parse_index(sig_ctx["policy_epoch"])
            if sig_pe < signer_policy_epoch:
                _append_unique(reasons, ReasonCode.POLICY_EPOCH_SUPERSEDED)
            elif sig_pe > signer_policy_epoch:
                _append_unique(reasons, ReasonCode.STATUS_WATERMARK_STALE)

        sig_key_id = sig_block["key_id"]
        if idx == 0:
            if not isinstance(cold_root_key_id, str) or not cold_root_key_id:
                _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
            elif sig_key_id != cold_root_key_id:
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
            for code in check_attenuation(parent_body, body):
                _append_unique(reasons, code)
            if sig_ctx["authority_id"] != parent_body["delegate_id"]:
                _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)
            if not _mandate_binds_key(parent_body, sig_key_id, delegate_bindings, public_keys):
                _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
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

    return bodies[-1], digests[-1]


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
    """Run stateless pre-signing checks for the isolated signer.

    Accepts either a raw ``signer.request`` mapping/canonical bytes (with optional
    keyword evidence) or a ``StatelessSignRequest``, paired with a ``key`` record
    mapping or ``SignerKeyRecord``. Returns an ordered list of ``ReasonCode``
    failures; an empty list indicates that all stateless checks succeeded.

    Ruling 14 / Finding 19:
    - Purpose ``DISPATCH`` / operation ``SIGN_DISPATCH`` is retired and refused
      with ``GRANT_RESTRICTED``.
    - Mandate-gated operations (``SIGN_WWAP_ENVELOPE``, ``SIGN_CHILD_MANDATE``)
      require both a non-empty ``mandate_chain`` and a pinned ``cold_root_key_id``;
      omitting either fails closed with ``VERIFICATION_UNAVAILABLE``.
    - For gated outbound sends, call ``recheck_gated_send`` directly.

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


def _validate_signer_request_with_optional_mandate_digest(
    parsed_req: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate ``signer.request`` allowing pending ``m.mandate_digest`` until 0B freezes it."""
    raw = dict(parsed_req)
    raw_m = raw.get("m")
    pending_md: Any = None
    has_pending_md = False
    if (
        isinstance(raw_m, Mapping)
        and "mandate_digest" in raw_m
        and not _record_has_field("signed.context", "mandate_digest")
    ):
        has_pending_md = True
        m_copy = dict(raw_m)
        pending_md = m_copy.pop("mandate_digest")
        raw["m"] = m_copy
    validated = validate("signer.request", raw)
    if has_pending_md:
        if not isinstance(pending_md, str):
            raise SchemaError("signed.context.mandate_digest", "expected an s512 digest")
        parse_digest_text(pending_md)
        validated["m"]["mandate_digest"] = pending_md
    return validated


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
        request = _validate_signer_request_with_optional_mandate_digest(parsed_req)
    except (ValueError, TypeError, SchemaError, CanonicalError):
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        return reasons

    # 2. Operation and purpose allowed for that key
    op = SignerOp(request["type"])
    m = request["m"]
    kem_ct = request["kem_ciphertext"]

    # Ruling 14: purpose DISPATCH is retired and accepted nowhere.
    if op is SignerOp.SIGN_DISPATCH or (m is not None and m.get("purpose") == SignPurpose.DISPATCH.value):
        _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)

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

    # 4. Mandate chain signatures and attenuation (stateless; Finding 19 requires chain & cold_root_key_id)
    evidence_chain_digests: list[str] = request["evidence"]["mandate_chain"]
    leaf_mandate: dict[str, Any] | None = None
    leaf_digest: str | None = None

    if op in _MANDATE_REQUIRED_OPS:
        if mandate_chain is None or len(mandate_chain) == 0:
            _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
        if not isinstance(cold_root_key_id, str) or not cold_root_key_id:
            _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)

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
        if m is not None and leaf_digest is not None and "mandate_digest" in m:
            if m["mandate_digest"] != leaf_digest:
                _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)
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

    # 6. Amount and fee within the leaf mandate's own limits (including body per_action_limits)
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
        or mandate_per_action_limits(validated_child) is None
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

    if signer_key_id is not None:
        leaf_dkid = leaf_mandate.get("delegate_key_id")
        if isinstance(leaf_dkid, str) and leaf_dkid and leaf_dkid != signer_key_id:
            _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)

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
            if not isinstance(cold_root_key_id, str) or not cold_root_key_id:
                _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
            elif sig_key_id != cold_root_key_id:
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
            parent_dkid = parent_body.get("delegate_key_id")
            if isinstance(parent_dkid, str) and parent_dkid and parent_dkid != sig_key_id:
                _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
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
    body_action_caps = mandate_per_action_limits(leaf_mandate)
    if asset_caps is None or fee_caps is None or body_action_caps is None:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        return

    side_action_caps: dict[tuple[str, str], int] = {}
    if per_action_limits and leaf_digest in per_action_limits:
        try:
            side_action_caps = normalize_per_action_limits(per_action_limits[leaf_digest])
        except (ValueError, CanonicalError):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
    merged_action_caps = _merge_per_action_caps(body_action_caps, side_action_caps)

    if amount is not None:
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        elif amount > 0:
            cap = asset_caps.get(asset_id)
            if cap is None or amount > cap:
                _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)
            if action_kind is not None:
                action_cap = merged_action_caps.get((action_kind, asset_id))
                if action_cap is not None and amount > action_cap:
                    _append_unique(reasons, ReasonCode.BUDGET_EXCEEDED)

    if fee_amount is not None:
        if isinstance(fee_amount, bool) or not isinstance(fee_amount, int) or fee_amount < 0:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        elif fee_amount > 0:
            fee_cap = fee_caps.get(asset_id)
            if fee_cap is None or fee_amount > fee_cap:
                _append_unique(reasons, ReasonCode.FEE_LIMIT_EXCEEDED)
