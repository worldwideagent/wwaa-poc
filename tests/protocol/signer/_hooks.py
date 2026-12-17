"""Importable stateless re-check hooks used by isolated-signer subprocess tests.

These callables are loaded by dotted name (``tests.protocol.signer._hooks:<name>``)
inside the real ``isolated_signer`` daemon subprocess to verify that the hook is
invoked and that refusing, indeterminate, or raising hooks stop signing.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from wwaa_core.errors import Decision, DecisionError, ReasonCode


def _record_invocation(recheck_input: Mapping[str, Any]) -> None:
    log_path = os.environ.get("WWAA_TEST_HOOK_LOG")
    if not log_path:
        return
    entry = {
        "op": recheck_input.get("op"),
        "account_id": recheck_input.get("account_id"),
        "payload_type": recheck_input.get("payload_type"),
        "policy_epoch": recheck_input.get("policy_epoch"),
        "key_id": recheck_input.get("key_id"),
    }
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")


def context_driven_hook(recheck_input: Mapping[str, Any]) -> Any:
    """Stateless hook driven by ``recheck_context['mode']`` (default: allow).

    Logs every invocation to ``WWAA_TEST_HOOK_LOG`` when set so tests can prove
    the hook actually executed inside the daemon subprocess.
    """
    _record_invocation(recheck_input)
    ctx = recheck_input.get("recheck_context")
    mode = ctx.get("mode", "allow") if isinstance(ctx, Mapping) else "allow"
    if mode == "allow":
        return {"decision": "ALLOW", "reason_codes": []}
    if mode == "allow_true":
        return True
    if mode == "deny_exc":
        raise DecisionError(
            Decision.DENY,
            (ReasonCode.BUDGET_EXCEEDED,),
            "budget cap exceeded in stateless recheck",
        )
    if mode == "deny_false":
        return False
    if mode == "deny_dict":
        return {"decision": "DENY", "reason_codes": [ReasonCode.ACTION_NOT_IN_MANDATE.value]}
    if mode == "indeterminate":
        raise DecisionError(
            Decision.INDETERMINATE,
            (ReasonCode.STATUS_WATERMARK_STALE,),
            "watermark stale",
        )
    if mode == "raise":
        raise RuntimeError("unexpected recheck crash")
    if mode == "garbage":
        return "unexpected-return-value"
    return True
