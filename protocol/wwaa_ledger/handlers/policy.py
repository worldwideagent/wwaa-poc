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

from wwaa_core.canonical import dumps, parse_index
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.types import record_digest, validate
from wwaa_core.types.model import SchemaError

from wwaa_ledger.handlers.context import frame
from wwaa_ledger.journal import Journal, JournalError, StalePolicyEpoch
from wwaa_ledger.sql.effects import Effect, PolicyDraft


def unresolved_effects_digest(journal: Journal) -> str:
    """Commit to every unresolved hold id. Frozen slices remain on open holds."""
    hold_ids = sorted(row.hold_id for row in journal.holds() if row.status == "open")
    return digest_text(digest(tag_for("ledger.transaction"), dumps(hold_ids)))


def apply_policy(payload: Mapping[str, Any]) -> Effect:
    """Install the next policy epoch when the expected epoch is current."""
    current = frame()
    # Rebinding depends on the pinned runtime directory. The sequencer and
    # validators derive its policy preimage independently before journal apply.
    if "policy_update" not in current.supplement or "policy_update_digest" not in payload:
        raise JournalError("policy update requires the resolved policy preimage")
    body = dict(current.supplement["policy_update"])
    try:
        validated = validate("auth.policy_update", body)
    except SchemaError as exc:
        raise JournalError(str(exc)) from exc
    update_digest = digest_text(record_digest("auth.policy_update", validated))
    if update_digest != payload["policy_update_digest"]:
        raise JournalError("policy update digest does not match the body")
    effects = validated.get("unresolved_effects_digest")
    if (
        effects != payload.get("unresolved_effects_digest")
        or effects != current.supplement.get("unresolved_effects_digest")
    ):
        raise JournalError("policy update unresolved effects do not match the body")
    if effects is not None and effects != unresolved_effects_digest(current.journal):
        raise StalePolicyEpoch("unresolved effects have changed")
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
        update_digest=update_digest,
    )
    return Effect((), (), {"policy_epoch": new_epoch}, policy=draft)
