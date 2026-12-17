"""Unsigned envelope bodies for the first act's message kinds.

Each function returns a validated ``wwap.envelope`` with an empty ``att``.
The signer has not been asked. Action names here are the frozen generic kinds;
nothing in this module names an application domain.

Quote and acceptance bind a terms id from ``pin`` (spec p.369). The acceptance
record stores the quote's object digest, not a copy of the terms.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.crypto_pq.sealed import SealedBox
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.types import validate
from wwaa_core.wwap._codec import as_amount, as_index, schema
from wwaa_core.wwap.envelope import payload_digest_for, unsigned_envelope
from wwaa_core.wwap.sealed_delivery import release_payload


def discovery_request(
    *,
    topic_prefix: str,
    coarse_scope: str,
    max_results: int | str,
) -> dict[str, Any]:
    """Unsigned ``route.interest`` envelope (spec p.101). ``max_results`` types the catalogue's limits."""
    payload = {
        "schema": schema("route.interest"),
        "topic_prefix": topic_prefix,
        "coarse_scope": coarse_scope,
        "max_results": as_index(max_results),
    }
    return unsigned_envelope("route.interest", payload)


def discovery_offer(
    *,
    revision: int | str,
    topic: str,
    coarse_scope: str,
    availability_hint: str,
    app_synopsis: Mapping[str, Any],
) -> dict[str, Any]:
    """Unsigned ``route.advert`` envelope (spec p.249). ``app_synopsis`` is opaque."""
    payload = {
        "schema": schema("route.advert"),
        "revision": as_index(revision),
        "topic": topic,
        "coarse_scope": coarse_scope,
        "availability_hint": availability_hint,
        "app_synopsis": app_synopsis,
    }
    return unsigned_envelope("route.advert", payload)


def quote(
    *,
    lines: list[Mapping[str, Any]],
    total: int | str,
    amount_breakdown_digest: str,
    term_cid: str,
    expires_at: int | str,
    reservation_ref: str | None = None,
    asset_id: str = FIXTURE_ASSET_ID,
    exponent: int = FIXTURE_ASSET_EXPONENT,
) -> dict[str, Any]:
    """Unsigned ``commerce.quote`` envelope bound to ``term_cid`` (spec p.496, p.369).

    Line amounts must sum to ``total``. The terms body is not copied in.
    """
    payload = {
        "schema": schema("commerce.quote"),
        "asset_id": asset_id,
        "exponent": exponent,
        "lines": [dict(line) for line in lines],
        "total": as_amount(total),
        "amount_breakdown_digest": amount_breakdown_digest,
        "term_cid": term_cid,
        "reservation_ref": reservation_ref,
        "expires_at": as_index(expires_at),
    }
    return unsigned_envelope("commerce.quote", payload)


def acceptance(
    *,
    term_cid: str,
    quote_payload: Mapping[str, Any],
    action_intent_digest: str,
    authorization_digest: str,
    dispatch_envelope_digest: str,
    max_total: int | str,
    asset_id: str = FIXTURE_ASSET_ID,
    exponent: int = FIXTURE_ASSET_EXPONENT,
) -> dict[str, Any]:
    """Unsigned ``commerce.acceptance`` envelope bound to the quote that pins ``term_cid``.

    Refuses a quote whose terms id is not ``term_cid``. The quote digest is
    computed here so the acceptance cannot name a different quote.
    """
    checked = validate("commerce.quote", quote_payload)
    if checked["term_cid"] != term_cid:
        raise DecisionError(
            Decision.DENY,
            (ReasonCode.TERM_CID_MISMATCH,),
            "quote is not bound to this terms id",
        )
    payload = {
        "schema": schema("commerce.acceptance"),
        "asset_id": asset_id,
        "exponent": exponent,
        "action_intent_digest": action_intent_digest,
        "authorization_digest": authorization_digest,
        "dispatch_envelope_digest": dispatch_envelope_digest,
        "quote_digest": payload_digest_for("commerce.quote", checked),
        "max_total": as_amount(max_total),
    }
    return unsigned_envelope("commerce.acceptance", payload)


def hold_instruction(
    *,
    hold_id: str,
    op: str,
    amount: int | str,
    basis_digest: str,
    asset_id: str = FIXTURE_ASSET_ID,
    exponent: int = FIXTURE_ASSET_EXPONENT,
) -> dict[str, Any]:
    """Unsigned ``vouch.instruction`` envelope (spec p.275). ``op`` is a ledger opcode."""
    payload = {
        "schema": schema("vouch.instruction"),
        "asset_id": asset_id,
        "exponent": exponent,
        "hold_id": hold_id,
        "op": op,
        "amount": as_amount(amount),
        "basis_digest": basis_digest,
    }
    return unsigned_envelope("vouch.instruction", payload)


def hold_receipt(
    *,
    accepted_contract_digest: str,
    allocation_digest: str,
    status: str,
    finality_basis: str,
) -> dict[str, Any]:
    """Unsigned ``vouch.receipt`` envelope (spec p.463). ``accepted_contract`` is a digest."""
    payload = {
        "schema": schema("vouch.receipt"),
        "accepted_contract_digest": accepted_contract_digest,
        "allocation_digest": allocation_digest,
        "status": status,
        "finality_basis": finality_basis,
    }
    return unsigned_envelope("vouch.receipt", payload)


def sealed_delivery(
    *,
    order_ref: str,
    sender_authority_id: str,
    recipient_authority_id: str,
    resource_ref: str,
    not_before: int | str,
    expires_at: int | str,
    revocation_rule_digest: str,
    box: SealedBox,
) -> dict[str, Any]:
    """Unsigned ``access.release`` envelope. The sender signs it after this returns.

    The envelope payload cap is 65,536 canonical bytes (amendment 1), which
    admits this record.
    """
    payload = release_payload(
        order_ref=order_ref,
        sender_authority_id=sender_authority_id,
        recipient_authority_id=recipient_authority_id,
        resource_ref=resource_ref,
        not_before=not_before,
        expires_at=expires_at,
        revocation_rule_digest=revocation_rule_digest,
        box=box,
    )
    return unsigned_envelope("access.release", payload)


def observation(
    *,
    subject_ref: str,
    role: str,
    kind: str,
    observation_slot: str,
    observed_at: int | str,
    measurements_digest: str,
    previous_digest: str | None = None,
) -> dict[str, Any]:
    """Unsigned ``obs.statement`` envelope (spec p.497).

    ``observation_slot`` is the declared slot (amendment 1). ``kind`` is a
    separate label. Co-signatures are attached later. This body has none.
    """
    payload = {
        "schema": schema("obs.statement"),
        "subject_ref": subject_ref,
        "role": role,
        "kind": kind,
        "observed_at": as_index(observed_at),
        "measurements_digest": measurements_digest,
        "previous_digest": previous_digest,
        "observation_slot": observation_slot,
    }
    return unsigned_envelope("obs.statement", payload)


def completion_attestation(
    *,
    predicate_digest: str,
    inputs_digest: str,
    result: str,
    authority_id: str,
    procedure_digest: str | None = None,
) -> dict[str, Any]:
    """Unsigned ``completion.attestation`` envelope (spec pp.377, 559)."""
    payload = {
        "schema": schema("completion.attestation"),
        "predicate_digest": predicate_digest,
        "inputs_digest": inputs_digest,
        "procedure_digest": procedure_digest,
        "result": result,
        "authority_id": authority_id,
    }
    return unsigned_envelope("completion.attestation", payload)
