"""POLICY_UPDATE: compare-and-swap one account's policy epoch.

The frozen payload is only a digest (``ledger.payload.policy_update``). The
``auth.policy_update`` body travels in the supplement, and its record digest
must equal that payload. Spec compare-and-swap is pp. 447 and 576; this PoC
checks the epoch and the predecessor digest, and stores the checkpoint
digest without interpreting it. No row means the current epoch is 0.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import parse_index
from wwaa_core.dst import digest_text
from wwaa_core.types import record_digest, validate
from wwaa_core.types.model import SchemaError

from wwaa_ledger.handlers.context import frame
from wwaa_ledger.journal import JournalError, StalePolicyEpoch
from wwaa_ledger.sql.effects import Effect, PolicyDraft


def apply_policy(payload: Mapping[str, Any]) -> Effect:
    """Install the next policy epoch when the expected epoch is current."""
    current = frame()
    body = dict(current.supplement["policy_update"])
    try:
        validated = validate("auth.policy_update", body)
    except SchemaError as exc:
        raise JournalError(str(exc)) from exc
    digest = digest_text(record_digest("auth.policy_update", validated))
    if digest != payload["policy_update_digest"]:
        raise JournalError("policy update digest does not match the body")
    account_id = validated["account_id"]
    expected = parse_index(validated["expected_policy_epoch"])
    new_epoch = parse_index(validated["policy_epoch"])
    stored = current.journal.policy(account_id)
    actual = 0 if stored is None else stored.policy_epoch
    if expected != actual:
        raise StalePolicyEpoch(f"policy epoch is {actual}, not {expected}")
    predecessor = validated["predecessor_update_digest"]
    if stored is None:
        if predecessor is not None:
            raise StalePolicyEpoch("the first policy update has no predecessor")
    elif predecessor != stored.update_digest:
        raise StalePolicyEpoch("predecessor digest does not match the stored update")
    draft = PolicyDraft(
        account_id=account_id,
        policy_epoch=new_epoch,
        keyset_commitment=validated["keyset_commitment"],
        active_policy_root=validated["active_policy_root"],
        predecessor_update_digest=predecessor,
        checkpoint_digest=str(current.supplement["checkpoint_digest"]),
        update_digest=digest,
    )
    return Effect((), (), {"policy_epoch": new_epoch}, policy=draft)
