"""Importable stateless re-check hooks matching ``wwaa_core.broker:recheck_stateless``.

These test hooks use the exact two-positional-argument + keyword-only signature
of ``wwaa_core.broker.stateless:recheck_stateless`` and return ``list[ReasonCode]``
(or intentionally bad shapes to verify fail-closed interpretation).
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence, Set
from pathlib import Path
from typing import Any

from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import ReasonCode
from wwaa_core.types.signing import KeyRole, SignerOp


def _record_invocation(
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    key_role: KeyRole | None,
    current_epoch: int | None,
    policy_epoch: int | None,
    payload_type: str | None,
    amount: int | None,
) -> None:
    log_path = os.environ.get("WWAA_TEST_HOOK_LOG")
    if not log_path:
        return
    entry = {
        "op": sign_request.get("type"),
        "account_id": sign_request.get("account_id"),
        "suite_id": key_record.get("suite_id"),
        "key_role": key_role.value if key_role is not None else None,
        "current_epoch": current_epoch,
        "policy_epoch": policy_epoch,
        "payload_type": payload_type,
        "amount": amount,
    }
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")


def allow_hook(
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    key_role: KeyRole | None = None,
    allowed_ops: Set[SignerOp] | None = None,
    current_epoch: int | None = None,
    policy_epoch: int | None = None,
    payload_type: str | None = None,
    payload_body: Mapping[str, Any] | bytes | None = None,
    mandate_chain: Sequence[Any] | None = None,
    public_keys: Mapping[str, Mapping[str, Any]] | None = None,
    cold_root_key_id: str | None = None,
    amount: int | None = None,
    fee_amount: int | None = None,
    asset_id: str = FIXTURE_ASSET_ID,
    action_kind: str | None = None,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None = None,
) -> list[ReasonCode]:
    """Allow every request by returning an empty list."""
    _ = (
        allowed_ops,
        payload_body,
        mandate_chain,
        public_keys,
        cold_root_key_id,
        fee_amount,
        asset_id,
        action_kind,
        per_action_limits,
    )
    _record_invocation(
        sign_request,
        key_record,
        key_role=key_role,
        current_epoch=current_epoch,
        policy_epoch=policy_epoch,
        payload_type=payload_type,
        amount=amount,
    )
    return []


def allow_tuple_hook(
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    key_role: KeyRole | None = None,
    allowed_ops: Set[SignerOp] | None = None,
    current_epoch: int | None = None,
    policy_epoch: int | None = None,
    payload_type: str | None = None,
    payload_body: Mapping[str, Any] | bytes | None = None,
    mandate_chain: Sequence[Any] | None = None,
    public_keys: Mapping[str, Mapping[str, Any]] | None = None,
    cold_root_key_id: str | None = None,
    amount: int | None = None,
    fee_amount: int | None = None,
    asset_id: str = FIXTURE_ASSET_ID,
    action_kind: str | None = None,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None = None,
) -> tuple[ReasonCode, ...]:
    """Allow every request by returning an empty tuple."""
    _ = (
        sign_request,
        key_record,
        key_role,
        allowed_ops,
        current_epoch,
        policy_epoch,
        payload_type,
        payload_body,
        mandate_chain,
        public_keys,
        cold_root_key_id,
        amount,
        fee_amount,
        asset_id,
        action_kind,
        per_action_limits,
    )
    return ()


def refuse_budget_hook(
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    *,
    key_role: KeyRole | None = None,
    allowed_ops: Set[SignerOp] | None = None,
    current_epoch: int | None = None,
    policy_epoch: int | None = None,
    payload_type: str | None = None,
    payload_body: Mapping[str, Any] | bytes | None = None,
    mandate_chain: Sequence[Any] | None = None,
    public_keys: Mapping[str, Mapping[str, Any]] | None = None,
    cold_root_key_id: str | None = None,
    amount: int | None = None,
    fee_amount: int | None = None,
    asset_id: str = FIXTURE_ASSET_ID,
    action_kind: str | None = None,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None = None,
) -> list[ReasonCode]:
    """Record the invocation and refuse with ``[ReasonCode.BUDGET_EXCEEDED]``."""
    _ = (
        allowed_ops,
        payload_body,
        mandate_chain,
        public_keys,
        cold_root_key_id,
        fee_amount,
        asset_id,
        action_kind,
        per_action_limits,
    )
    _record_invocation(
        sign_request,
        key_record,
        key_role=key_role,
        current_epoch=current_epoch,
        policy_epoch=policy_epoch,
        payload_type=payload_type,
        amount=amount,
    )
    return [ReasonCode.BUDGET_EXCEEDED, ReasonCode.GRANT_RESTRICTED]


def crashing_hook(
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    **kwargs: Any,
) -> list[ReasonCode]:
    """Raise an unexpected exception so the signer must fail closed."""
    _ = (sign_request, key_record, kwargs)
    raise RuntimeError("unexpected recheck crash")


def return_none_hook(
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    **kwargs: Any,
) -> Any:
    """Return ``None`` (must fail closed under strict sequence interpretation)."""
    _ = (sign_request, key_record, kwargs)
    return None


def return_true_hook(
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    **kwargs: Any,
) -> Any:
    """Return ``True`` (must fail closed under strict sequence interpretation)."""
    _ = (sign_request, key_record, kwargs)
    return True


def return_mapping_hook(
    sign_request: Mapping[str, Any],
    key_record: Mapping[str, Any],
    **kwargs: Any,
) -> Any:
    """Return a dict (must fail closed under strict sequence interpretation)."""
    _ = (sign_request, key_record, kwargs)
    return {"decision": "ALLOW", "reason_codes": []}
