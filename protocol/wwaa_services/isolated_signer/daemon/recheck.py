"""Fail-closed loader and invoker for the stateless signer re-check hook.

Before ``SIGN_DISPATCH`` and ``SIGN_CHILD_MANDATE`` the isolated signer loads a
stateless re-check callable by dotted ``module:attr`` name (default
``wwaa_core.broker:recheck_stateless``) and invokes it with the exact signature
of ``wwaa_core.broker.stateless.recheck_stateless``:

    recheck_stateless(
        sign_request,
        key_record,
        *,
        key_role=...,
        allowed_ops=...,
        current_epoch=...,
        policy_epoch=...,
        payload_type=...,
        payload_body=...,
        mandate_chain=...,
        public_keys=...,
        cold_root_key_id=...,
        amount=...,
        fee_amount=...,
        asset_id=...,
        action_kind=...,
        per_action_limits=...,
    ) -> list[ReasonCode]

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

from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates.models import SignedMandate
from wwaa_core.types.signing import KeyRole, SignerOp, SignerResult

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


def deserialize_per_action_limits(
    raw_limits: Mapping[str, Sequence[Mapping[str, Any]]] | None,
) -> dict[str, dict[tuple[str, str], int | str]] | None:
    """Convert wire per-action limit rows into the tuple-keyed mapping expected by ``recheck_stateless``."""
    if raw_limits is None:
        return None
    out: dict[str, dict[tuple[str, str], int | str]] = {}
    for mandate_digest, rows in raw_limits.items():
        inner: dict[tuple[str, str], int | str] = {}
        for row in rows:
            inner[(row["action_kind"], row["asset_id"])] = row["max_amount"]
        out[mandate_digest] = inner
    return out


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
    "deserialize_per_action_limits",
    "load_recheck_callable",
    "run_recheck_hook",
]
