"""Canonical builders for root and child mandates and their signed contexts.

Spec alignment and PoC departures:
- Mandate body follows the 19-field record sketch in WWAA v5.3 p.555 plus the
  PoC ``attenuation`` extension (Appendix D.5; sub-agent chains are a PoC
  extension beyond v5.3).
- Signed contexts follow the 14-field record on spec p.443 (Review U-05).
- Rights actions (``AI_TRAINING``, ``REDISTRIBUTE``) are denied by default:
  builders refuse to include them unless explicitly opted into via keyword
  flags.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, format_amount, format_hex, format_index, parse_index
from wwaa_core.dst import SUITES, digest_text
from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose

ROOT_MANDATE_TYPE = "auth.mandate"
CHILD_MANDATE_TYPE = "auth.child_mandate"
ROOT_MANDATE_SCHEMA = "wwaa-poc/auth.mandate/1"
CHILD_MANDATE_SCHEMA = "wwaa-poc/auth.child_mandate/1"

ROOT_SIGN_SUITE = "slh-dsa-shake-128s"
CHILD_SIGN_SUITE = "slh-dsa-shake-128f"

# Rights-sensitive actions that default to denied unless explicitly granted.
DEFAULT_DENIED_RIGHTS_ACTIONS: frozenset[str] = frozenset(
    {
        ActionKind.AI_TRAINING.value,
        ActionKind.REDISTRIBUTE.value,
    }
)


def make_key_record(suite_id: str, public_key: bytes) -> dict[str, Any]:
    """Build and validate a ``key`` record with exact suite length checks."""
    if suite_id not in SUITES:
        raise ValueError(f"unknown suite_id {suite_id!r}")
    expected_len = int(SUITES[suite_id]["public_key_bytes"])
    if not isinstance(public_key, bytes) or len(public_key) != expected_len:
        raise ValueError(f"{suite_id} public key must be {expected_len} bytes")
    return validate(
        "key",
        {
            "schema": "wwaa-poc/key/1",
            "suite_id": suite_id,
            "public_key": format_hex(public_key),
        },
    )


def key_id_for_record(key_record: Mapping[str, Any]) -> str:
    """Return ``s512:...`` key id for a validated ``key`` record (``object_digest('key', rec)``)."""
    validated = validate("key", dict(key_record))
    suite_id = validated["suite_id"]
    expected_hex_len = int(SUITES[suite_id]["public_key_bytes"]) * 2
    if len(validated["public_key"]) != expected_hex_len:
        raise ValueError(f"{suite_id} public key hex length must be {expected_hex_len}")
    return digest_text(record_digest("key", validated))


def keyset_commitment(keyset: Mapping[str, Any]) -> str:
    """Return ``s512:...`` digest of a validated ``keyset`` record."""
    validated = validate("keyset", dict(keyset))
    return digest_text(record_digest("keyset", validated))


def keyset_with_new_key(keyset: Mapping[str, Any], delegate_key_id: str) -> dict[str, Any]:
    """Return the keyset of the next policy epoch, in which one new key replaces every working key.

    The node proposes it, the owner console derives it again before the cold root signs, and the
    ledger stores it. The policy update itself carries only its commitment.
    """
    current = validate("keyset", dict(keyset))
    return validate("keyset", {
        **current,
        "policy_epoch": format_index(parse_index(current["policy_epoch"]) + 1),
        "delegate_key_ids": [delegate_key_id],
    })


def mandate_type_id(mandate: Mapping[str, Any]) -> str:
    """Return ``auth.mandate`` or ``auth.child_mandate`` from the mandate's schema constant."""
    schema = mandate.get("schema")
    if schema == ROOT_MANDATE_SCHEMA:
        return ROOT_MANDATE_TYPE
    if schema == CHILD_MANDATE_SCHEMA:
        return CHILD_MANDATE_TYPE
    raise ValueError(f"unsupported mandate schema {schema!r}")


def canonical_mandate_bytes(mandate: Mapping[str, Any]) -> bytes:
    """Validate a root or child mandate and return its RFC 8785 canonical JSON bytes."""
    type_id = mandate_type_id(mandate)
    validated = validate(type_id, dict(mandate))
    return dumps(validated)


def mandate_digest(mandate: Mapping[str, Any]) -> str:
    """Validate a root or child mandate and return its ``s512:...`` object digest."""
    type_id = mandate_type_id(mandate)
    validated = validate(type_id, dict(mandate))
    return digest_text(record_digest(type_id, validated))


def _normalize_actions(
    actions: Sequence[str | ActionKind],
    *,
    allow_ai_training: bool,
    allow_redistribution: bool,
) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in actions:
        value = item.value if isinstance(item, ActionKind) else item
        if value == ActionKind.AI_TRAINING.value and not allow_ai_training:
            raise ValueError("AI_TRAINING is denied by default; set allow_ai_training=True to grant it")
        if value == ActionKind.REDISTRIBUTE.value and not allow_redistribution:
            raise ValueError("REDISTRIBUTE is denied by default; set allow_redistribution=True to grant it")
        if value not in seen:
            seen.add(value)
            result.append(value)
    if allow_ai_training and ActionKind.AI_TRAINING.value not in seen:
        result.append(ActionKind.AI_TRAINING.value)
    if allow_redistribution and ActionKind.REDISTRIBUTE.value not in seen:
        result.append(ActionKind.REDISTRIBUTE.value)
    return result


def _normalize_limits(
    limits: Sequence[Mapping[str, Any]] | Mapping[str, int | str],
    field_name: str,
) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    if isinstance(limits, Mapping):
        for asset_id, amount in sorted(limits.items()):
            max_amount = amount if isinstance(amount, str) else format_amount(amount)
            items.append({"asset_id": asset_id, "max_amount": max_amount})
        return items
    for row in limits:
        asset_id = row["asset_id"]
        if asset_id in seen:
            raise ValueError(f"duplicate asset_id {asset_id!r} in {field_name}")
        seen.add(asset_id)
        raw_amount = row["max_amount"]
        max_amount = raw_amount if isinstance(raw_amount, str) else format_amount(raw_amount)
        items.append({"asset_id": asset_id, "max_amount": max_amount})
    return items


def _normalize_per_action_limits(
    limits: Sequence[Mapping[str, Any]] | Mapping[tuple[str, str], int | str],
) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    if isinstance(limits, Mapping):
        for (action_kind, asset_id), amount in sorted(limits.items()):
            act = action_kind.value if isinstance(action_kind, ActionKind) else action_kind
            max_amount = amount if isinstance(amount, str) else format_amount(amount)
            items.append({"action_kind": act, "asset_id": asset_id, "max_amount": max_amount})
        return items
    for row in limits:
        raw_act = row["action_kind"]
        act = raw_act.value if isinstance(raw_act, ActionKind) else raw_act
        asset_id = row["asset_id"]
        pair = (act, asset_id)
        if pair in seen:
            raise ValueError(f"duplicate per_action_limits entry for {pair!r}")
        seen.add(pair)
        raw_amount = row["max_amount"]
        max_amount = raw_amount if isinstance(raw_amount, str) else format_amount(raw_amount)
        items.append({"action_kind": act, "asset_id": asset_id, "max_amount": max_amount})
    return items


def _to_index_str(value: int | str) -> str:
    if isinstance(value, str):
        parse_index(value)
        return value
    return format_index(value)


def build_root_mandate(
    *,
    mandate_id: str,
    principal_id: str,
    delegate_id: str,
    audience: str,
    policy_digest: str,
    allowed_actions: Sequence[str | ActionKind],
    recipient_rules: Sequence[str],
    purpose_rules: Sequence[str],
    data_scope: Sequence[str],
    per_asset_limits: Sequence[Mapping[str, Any]] | Mapping[str, int | str],
    fee_limits: Sequence[Mapping[str, Any]] | Mapping[str, int | str],
    budget_authority_id: str,
    expires_at: int | str,
    issuer_key_id: str,
    delegate_key_id: str | None = None,
    depth_remaining: int | str = 0,
    window_epochs: int | str = 0,
    refund_rule_digest: str | None = None,
    procedure_digest: str | None = None,
    runtime_profile_digest: str | None = None,
    tool_bindings: Sequence[str] = (),
    challenge_policy: str | None = None,
    status_reference: str | None = None,
    per_action_limits: Sequence[Mapping[str, Any]] | Mapping[tuple[str, str], int | str] | None = None,
    allow_ai_training: bool = False,
    allow_redistribution: bool = False,
) -> dict[str, Any]:
    """Build and validate a canonical root mandate body (``auth.mandate``).

    Rights flags ``allow_ai_training`` and ``allow_redistribution`` default to
    ``False`` (denied). ``expires_at`` and ``window_epochs`` are ledger logical
    clock epochs (hours), distinct from an account's ``policy_epoch`` counter.
    When ``delegate_key_id`` is given (Ruling 16), it is stored on the body and
    validated against the frozen ``auth.mandate`` schema.
    """
    body: dict[str, Any] = {
        "schema": ROOT_MANDATE_SCHEMA,
        "mandate_id": mandate_id,
        "principal_id": principal_id,
        "delegate_id": delegate_id,
        "audience": audience,
        "policy_digest": policy_digest,
        "allowed_actions": _normalize_actions(
            allowed_actions,
            allow_ai_training=allow_ai_training,
            allow_redistribution=allow_redistribution,
        ),
        "recipient_rules": list(recipient_rules),
        "purpose_rules": list(purpose_rules),
        "data_scope": list(data_scope),
        "procedure_digest": procedure_digest,
        "runtime_profile_digest": runtime_profile_digest,
        "tool_bindings": list(tool_bindings),
        "per_asset_limits": _normalize_limits(per_asset_limits, "per_asset_limits"),
        "fee_limits": _normalize_limits(fee_limits, "fee_limits"),
        "budget_window_and_refund_rule": {
            "window_epochs": _to_index_str(window_epochs),
            "refund_rule_digest": refund_rule_digest,
        },
        "budget_authority_id": budget_authority_id,
        "challenge_policy": challenge_policy,
        "expires_at": _to_index_str(expires_at),
        "status_reference": status_reference,
        "attenuation": {
            "parent_mandate_digest": None,
            "depth_remaining": _to_index_str(depth_remaining),
            "issuer_key_id": issuer_key_id,
        },
    }
    if per_action_limits is not None:
        body["per_action_limits"] = _normalize_per_action_limits(per_action_limits)
    if delegate_key_id is not None:
        body["delegate_key_id"] = delegate_key_id
    return validate(ROOT_MANDATE_TYPE, body)


def build_child_mandate(
    parent: Mapping[str, Any],
    *,
    mandate_id: str,
    delegate_id: str,
    issuer_key_id: str,
    delegate_key_id: str | None = None,
    audience: str | None = None,
    policy_digest: str | None = None,
    allowed_actions: Sequence[str | ActionKind] | None = None,
    recipient_rules: Sequence[str] | None = None,
    purpose_rules: Sequence[str] | None = None,
    data_scope: Sequence[str] | None = None,
    per_asset_limits: Sequence[Mapping[str, Any]] | Mapping[str, int | str] | None = None,
    fee_limits: Sequence[Mapping[str, Any]] | Mapping[str, int | str] | None = None,
    budget_authority_id: str | None = None,
    expires_at: int | str | None = None,
    depth_remaining: int | str | None = None,
    window_epochs: int | str | None = None,
    refund_rule_digest: str | None = None,
    procedure_digest: str | None = None,
    runtime_profile_digest: str | None = None,
    tool_bindings: Sequence[str] | None = None,
    challenge_policy: str | None = None,
    status_reference: str | None = None,
    principal_id: str | None = None,
    per_action_limits: Sequence[Mapping[str, Any]] | Mapping[tuple[str, str], int | str] | None = None,
    allow_ai_training: bool = False,
    allow_redistribution: bool = False,
    validate_attenuation: bool = True,
) -> dict[str, Any]:
    """Build and validate a canonical child mandate body (``auth.child_mandate``).

    Defaults inherit fields from ``parent`` and decrement ``depth_remaining``
    by 1 (clamped at 0 if ``validate_attenuation=False``). When
    ``delegate_key_id`` is given (Ruling 16), it is stored on the child body;
    when omitted and ``delegate_id == parent["delegate_id"]``, the child
    inherits ``parent["delegate_key_id"]`` if present. When
    ``validate_attenuation=True`` (the default), any widening relative to
    ``parent`` raises ``DecisionError(Decision.DENY, (ReasonCode.DELEGATION_WIDENING,))``.
    """
    from wwaa_core.mandates.verify import check_attenuation

    parent_type = mandate_type_id(parent)
    validated_parent = validate(parent_type, dict(parent))
    parent_digest = digest_text(record_digest(parent_type, validated_parent))
    parent_depth = parse_index(validated_parent["attenuation"]["depth_remaining"])

    if depth_remaining is None:
        if parent_depth == 0 and validate_attenuation:
            raise DecisionError(
                Decision.DENY,
                (ReasonCode.DELEGATION_WIDENING,),
                "parent mandate depth_remaining is 0 and cannot delegate further",
            )
        resolved_depth = format_index(max(0, parent_depth - 1))
    else:
        resolved_depth = _to_index_str(depth_remaining)

    raw_actions: Sequence[str | ActionKind] = (
        validated_parent["allowed_actions"] if allowed_actions is None else allowed_actions
    )
    resolved_actions = _normalize_actions(
        raw_actions,
        allow_ai_training=allow_ai_training,
        allow_redistribution=allow_redistribution,
    )

    parent_window = validated_parent["budget_window_and_refund_rule"]
    body: dict[str, Any] = {
        "schema": CHILD_MANDATE_SCHEMA,
        "mandate_id": mandate_id,
        "principal_id": validated_parent["principal_id"] if principal_id is None else principal_id,
        "delegate_id": delegate_id,
        "audience": validated_parent["audience"] if audience is None else audience,
        "policy_digest": validated_parent["policy_digest"] if policy_digest is None else policy_digest,
        "allowed_actions": resolved_actions,
        "recipient_rules": (
            list(validated_parent["recipient_rules"])
            if recipient_rules is None
            else list(recipient_rules)
        ),
        "purpose_rules": (
            list(validated_parent["purpose_rules"]) if purpose_rules is None else list(purpose_rules)
        ),
        "data_scope": (
            list(validated_parent["data_scope"]) if data_scope is None else list(data_scope)
        ),
        "procedure_digest": (
            validated_parent["procedure_digest"] if procedure_digest is None else procedure_digest
        ),
        "runtime_profile_digest": (
            validated_parent["runtime_profile_digest"]
            if runtime_profile_digest is None
            else runtime_profile_digest
        ),
        "tool_bindings": (
            list(validated_parent["tool_bindings"]) if tool_bindings is None else list(tool_bindings)
        ),
        "per_asset_limits": _normalize_limits(
            validated_parent["per_asset_limits"] if per_asset_limits is None else per_asset_limits,
            "per_asset_limits",
        ),
        "fee_limits": _normalize_limits(
            validated_parent["fee_limits"] if fee_limits is None else fee_limits,
            "fee_limits",
        ),
        "budget_window_and_refund_rule": {
            "window_epochs": (
                parent_window["window_epochs"] if window_epochs is None else _to_index_str(window_epochs)
            ),
            "refund_rule_digest": (
                parent_window["refund_rule_digest"]
                if refund_rule_digest is None
                else refund_rule_digest
            ),
        },
        "budget_authority_id": (
            validated_parent["budget_authority_id"]
            if budget_authority_id is None
            else budget_authority_id
        ),
        "challenge_policy": (
            validated_parent["challenge_policy"] if challenge_policy is None else challenge_policy
        ),
        "expires_at": (
            validated_parent["expires_at"] if expires_at is None else _to_index_str(expires_at)
        ),
        "status_reference": (
            validated_parent["status_reference"] if status_reference is None else status_reference
        ),
        "attenuation": {
            "parent_mandate_digest": parent_digest,
            "depth_remaining": resolved_depth,
            "issuer_key_id": issuer_key_id,
        },
    }
    if per_action_limits is not None:
        body["per_action_limits"] = _normalize_per_action_limits(per_action_limits)
    elif "per_action_limits" in validated_parent:
        child_action_set = set(body["allowed_actions"])
        child_asset_set = {row["asset_id"] for row in body["per_asset_limits"]}
        body["per_action_limits"] = [
            dict(row)
            for row in validated_parent["per_action_limits"]
            if row["action_kind"] in child_action_set and row["asset_id"] in child_asset_set
        ]
    if delegate_key_id is not None:
        body["delegate_key_id"] = delegate_key_id
    elif (
        "delegate_key_id" in validated_parent
        and delegate_id == validated_parent["delegate_id"]
    ):
        body["delegate_key_id"] = validated_parent["delegate_key_id"]
    validated_child = validate(CHILD_MANDATE_TYPE, body)
    if validate_attenuation:
        reasons = check_attenuation(validated_parent, validated_child)
        if reasons:
            raise DecisionError(
                Decision.DENY,
                reasons,
                "child mandate widens authority beyond its parent",
            )
    return validated_child


def build_mandate_signed_context(
    mandate: Mapping[str, Any],
    *,
    execution_domain_digest: str,
    policy_epoch: int | str,
    authority_id: str,
    operation_id: str,
    nonce: str,
    not_before: int | str,
    expires_at: int | str,
    keyset_commitment_digest: str,
    writer_fence: str | None = None,
) -> dict[str, Any]:
    """Build a validated ``signed.context`` for signing a root or child mandate.

    A root mandate uses ``slh-dsa-shake-128s`` and purpose ``ROOT_MANDATE``.
    A child mandate uses ``slh-dsa-shake-128f`` and purpose ``CHILD_MANDATE``.

    Epoch distinction:
    - ``policy_epoch`` is the account's monotonic policy-state counter (bumped
      by the cold root on key rotation / rebind).
    - ``not_before`` and ``expires_at`` are ledger logical clock epochs (hours).
    """
    type_id = mandate_type_id(mandate)
    validated = validate(type_id, dict(mandate))
    payload_digest = digest_text(record_digest(type_id, validated))
    is_root = type_id == ROOT_MANDATE_TYPE
    suite_id = ROOT_SIGN_SUITE if is_root else CHILD_SIGN_SUITE
    purpose = SignPurpose.ROOT_MANDATE.value if is_root else SignPurpose.CHILD_MANDATE.value

    ctx: dict[str, Any] = {
        "schema": "wwaa-poc/signed.context/1",
        "protocol_id": "wwaa-poc",
        "profile_version": "1",
        "suite_id": suite_id,
        "execution_domain_digest": execution_domain_digest,
        "account_id": validated["principal_id"],
        "policy_epoch": _to_index_str(policy_epoch),
        "authority_id": authority_id,
        "purpose": purpose,
        "audience": validated["audience"],
        "operation_id": operation_id,
        "nonce": nonce,
        "validity_and_fence": {
            "not_before": _to_index_str(not_before),
            "expires_at": _to_index_str(expires_at),
            "writer_fence": writer_fence,
        },
        "keyset_commitment": keyset_commitment_digest,
        "payload_digest": payload_digest,
    }
    return validate("signed.context", ctx)
