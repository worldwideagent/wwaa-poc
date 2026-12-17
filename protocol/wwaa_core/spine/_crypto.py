"""Verification of signed promotion artifacts against an attested snapshot."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import dumps, parse_hex
from wwaa_core.crypto_pq import public
from wwaa_core.dst import digest_text, object_digest
from wwaa_core.spine.model import KeySnapshot
from wwaa_core.types import validate


class SignatureRejected(ValueError):
    """A decision or owner approval is missing, malformed, or unauthorized."""


def verify_decision(
    decision: Mapping[str, Any],
    signature: Mapping[str, Any],
    snapshot: KeySnapshot,
    *,
    at_position: int,
) -> dict[str, Any]:
    """Validate and cryptographically verify an adjudicator decision."""
    body = validate("spine.promotion_decision", dict(decision))
    payload_digest = digest_text(object_digest("spine.promotion_decision", body))
    _verify_block(
        signature,
        snapshot.adjudicator_key,
        snapshot,
        purpose="SPINE_DECISION",
        payload_digest=payload_digest,
        operation_id=body["decision_id"],
        at_position=at_position,
    )
    return body


def verify_owner_approval(
    approval: Mapping[str, Any],
    signature: Mapping[str, Any],
    decision: Mapping[str, Any],
    snapshot: KeySnapshot,
    *,
    at_position: int,
) -> dict[str, Any]:
    """Verify the cold-root approval bound to a Procedures decision."""
    body = validate("spine.owner_approval", dict(approval))
    approval_digest = digest_text(object_digest("spine.owner_approval", body))
    if decision.get("owner_approval_digest") != approval_digest:
        raise SignatureRejected("decision does not name this owner approval")
    if body["kind"] != "PROMOTION_APPROVAL":
        raise SignatureRejected("owner approval has the wrong kind")
    if body["subject_digest"] != decision["target_revision_digest"]:
        raise SignatureRejected("owner approval names another target revision")
    if body["account_id"] != snapshot.keyset["account_id"] or body["node_id"] != snapshot.node_id:
        raise SignatureRejected("owner approval names another account or node")
    if int(body["expires_at"]) < at_position:
        raise SignatureRejected("owner approval has expired")
    _verify_block(
        signature,
        snapshot.cold_root_key,
        snapshot,
        purpose="APPROVAL",
        payload_digest=approval_digest,
        operation_id=decision["decision_id"],
        at_position=at_position,
    )
    return body


def _verify_block(
    signature: Mapping[str, Any],
    key_record: Mapping[str, Any],
    snapshot: KeySnapshot,
    *,
    purpose: str,
    payload_digest: str,
    operation_id: str,
    at_position: int,
) -> None:
    try:
        block = validate("signature.block", dict(signature))
        ctx = block["ctx"]
        key_id = digest_text(object_digest("key", dict(key_record)))
        expected_commitment = digest_text(object_digest("keyset", snapshot.keyset))
        checks = (
            block["key_id"] == key_id,
            block["alg"] == key_record["suite_id"] == ctx["suite_id"],
            ctx["purpose"] == purpose,
            ctx["payload_digest"] == payload_digest,
            ctx["execution_domain_digest"] == snapshot.execution_domain_digest,
            ctx["account_id"] == snapshot.keyset["account_id"],
            ctx["policy_epoch"] == snapshot.keyset["policy_epoch"],
            ctx["authority_id"] == snapshot.node_id,
            ctx["audience"] == snapshot.node_id,
            ctx["operation_id"] == operation_id,
            ctx["keyset_commitment"] == expected_commitment,
            int(ctx["validity_and_fence"]["not_before"]) <= at_position,
            int(ctx["validity_and_fence"]["expires_at"]) >= at_position,
        )
        if not all(checks):
            raise SignatureRejected("signed context is not bound to this promotion and snapshot")
        verified = public.verify(
            block["alg"],
            parse_hex(key_record["public_key"]),
            dumps(ctx),
            parse_hex(block["sig"]),
        )
    except SignatureRejected:
        raise
    except Exception as exc:
        raise SignatureRejected("malformed signature artifact") from exc
    if not verified:
        raise SignatureRejected("signature verification failed")
