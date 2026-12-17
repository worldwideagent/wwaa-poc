"""Fail-closed loader and invoker for the stateless signer re-check hook.

Before ``SIGN_DISPATCH`` and ``SIGN_CHILD_MANDATE`` the isolated signer loads a
stateless re-check callable by dotted ``module:attr`` name (default
``wwaa_core.broker:recheck_stateless``). Any import error, missing attribute,
non-callable target, unexpected exception, or unrecognized return value fails
closed and refuses the signature.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping
from typing import Any

from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.types.signing import SignerResult

DEFAULT_RECHECK_HOOK = "wwaa_core.broker:recheck_stateless"


def load_recheck_callable(spec: str) -> Callable[[Mapping[str, Any]], Any]:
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


def run_recheck_hook(
    hook_spec: str,
    recheck_input: Mapping[str, Any],
) -> tuple[SignerResult, ReasonCode | None]:
    """Execute the configured stateless re-check hook and fail closed on error.

    Accepted allowing return values:
    - ``True`` or ``None``
    - ``Decision.ALLOW``
    - A mapping with ``{"decision": "ALLOW", ...}``

    Refusing / indeterminate return values:
    - ``DecisionError`` -> ``REFUSED`` (for DENY) or ``INDETERMINATE`` with primary reason code
    - ``False`` -> ``REFUSED`` / ``GRANT_RESTRICTED``
    - ``Decision.DENY`` -> ``REFUSED`` / ``GRANT_RESTRICTED``
    - ``Decision.INDETERMINATE`` -> ``INDETERMINATE`` / ``VERIFICATION_UNAVAILABLE``
    - A mapping with ``decision`` in ``("DENY", "INDETERMINATE")`` and optional ``reason_codes``

    Any missing module, import failure, unexpected exception, or unknown return
    value fails closed with ``(SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE)``.
    """
    try:
        fn = load_recheck_callable(hook_spec)
    except Exception:
        return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE

    try:
        outcome = fn(recheck_input)
    except DecisionError as exc:
        primary = exc.reason_codes[0]
        if exc.decision is Decision.INDETERMINATE:
            return SignerResult.INDETERMINATE, primary
        return SignerResult.REFUSED, primary
    except Exception:
        return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE

    return _interpret_outcome(outcome)


def _interpret_outcome(outcome: Any) -> tuple[SignerResult, ReasonCode | None]:
    if outcome is None or outcome is True or outcome is Decision.ALLOW:
        return SignerResult.SIGNED, None
    if outcome is False or outcome is Decision.DENY:
        return SignerResult.REFUSED, ReasonCode.GRANT_RESTRICTED
    if outcome is Decision.INDETERMINATE:
        return SignerResult.INDETERMINATE, ReasonCode.VERIFICATION_UNAVAILABLE
    if isinstance(outcome, Mapping):
        decision_val = outcome.get("decision")
        if decision_val == Decision.ALLOW.value or decision_val is Decision.ALLOW:
            return SignerResult.SIGNED, None
        primary = _first_reason_code(outcome.get("reason_codes"))
        if decision_val == Decision.DENY.value or decision_val is Decision.DENY:
            return SignerResult.REFUSED, primary or ReasonCode.GRANT_RESTRICTED
        if decision_val == Decision.INDETERMINATE.value or decision_val is Decision.INDETERMINATE:
            return SignerResult.INDETERMINATE, primary or ReasonCode.VERIFICATION_UNAVAILABLE
    return SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE


def _first_reason_code(raw_codes: Any) -> ReasonCode | None:
    if not isinstance(raw_codes, (list, tuple)) or not raw_codes:
        return None
    first = raw_codes[0]
    if isinstance(first, ReasonCode):
        return first
    if isinstance(first, str):
        try:
            return ReasonCode(first)
        except ValueError:
            return None
    return None


__all__ = ["DEFAULT_RECHECK_HOOK", "load_recheck_callable", "run_recheck_hook"]
