"""An owner's approval of one exact action intent, checked the same way by node, gate and signer.

The owner console wraps the digest of the intent in a ``spine.owner_approval``
record, and the cold root signs that record. Everything in the record follows
from the intent, so a check builds the record anew and compares. An approval is
good for one intent, one node, one policy epoch, and no longer than the intent.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from wwaa_core.broker._pending_contract import action_intent_digest_with_effect
from wwaa_core.canonical import CanonicalError, format_index
from wwaa_core.dst import digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates.builder import ROOT_SIGN_SUITE
from wwaa_core.mandates.verify import verify_signature_block
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import SignPurpose

ACTION_APPROVAL = "ACTION_APPROVAL"


@dataclass(frozen=True)
class OwnerActionApproval:
    """What the cold root signed for one action, and its signature."""

    record: Mapping[str, Any]
    signature: Mapping[str, Any]

    @property
    def digest(self) -> str:
        return digest_text(record_digest("spine.owner_approval", dict(self.record)))


def action_approval_record(action_intent: Mapping[str, Any]) -> dict[str, Any]:
    """Return the only record that approves ``action_intent``."""
    return validate(
        "spine.owner_approval",
        {
            "schema": "wwaa-poc/spine.owner_approval/1",
            "kind": ACTION_APPROVAL,
            "subject_digest": action_intent_digest_with_effect(dict(action_intent)),
            "account_id": action_intent["principal_id"],
            "node_id": action_intent["endpoint_binding"],
            "expires_at": action_intent["expires_at"],
        },
    )


def check_action_approval(
    approval: OwnerActionApproval,
    *,
    action_intent: Mapping[str, Any],
    cold_root_key: Mapping[str, Any] | None,
    cold_root_key_id: str,
    policy_epoch: int,
    execution_domain_digest: str,
) -> tuple[ReasonCode, ...]:
    """Return why ``approval`` does not approve ``action_intent``; empty when it does."""
    try:
        expected = action_approval_record(action_intent)
        if validate("spine.owner_approval", dict(approval.record)) != expected:
            return (ReasonCode.APPROVAL_REQUIRED,)
        if cold_root_key is None:
            return (ReasonCode.KEY_NOT_IN_KEYSET,)
        expected_digest = digest_text(record_digest("spine.owner_approval", expected))
        reasons = verify_signature_block(
            approval.signature,
            expected_purpose=SignPurpose.APPROVAL,
            expected_payload_digest=expected_digest,
            expected_suite=ROOT_SIGN_SUITE,
            key_record=cold_root_key,
            expected_key_id=cold_root_key_id,
        )
        if reasons:
            return reasons
        ctx = approval.signature["ctx"]
        if ctx["policy_epoch"] != format_index(policy_epoch):
            return (ReasonCode.POLICY_EPOCH_SUPERSEDED,)
        if (
            ctx["account_id"] != expected["account_id"]
            or ctx["authority_id"] != expected["account_id"]
            or ctx["audience"] != expected["node_id"]
            or ctx["execution_domain_digest"] != execution_domain_digest
            or ctx["validity_and_fence"]["expires_at"] != expected["expires_at"]
        ):
            return (ReasonCode.EVIDENCE_SIGNATURE_INVALID,)
    except (KeyError, TypeError, ValueError, SchemaError, CanonicalError):
        return (ReasonCode.UNTYPED_PROPOSAL,)
    return ()
