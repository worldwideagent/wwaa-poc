"""Build the public consultation records shared by publishers, consumers and replicas.

These helpers create unsigned record bodies. The publisher submits each catalogue
and use record as a separate gated, signed WWAP envelope to the ledger issuer.
The allocation is a projection of a settled line, never a payment instruction.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import format_amount, format_index, parse_amount, parse_index
from wwaa_core.dst import digest_text
from wwaa_core.types import record_digest, validate
from wwaa_core.vouch.royalty import PolicyWeight, RoyaltyPolicy, allocate


def build_catalogue(
    *,
    authority_id: str,
    license_id: str,
    resource_digest: str,
    bom_revision_digest: str,
    asset_id: str,
    exponent: int,
    fee_split: list[dict[str, Any]],
    pool_account_id: str,
    pool_split: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Consult-only publication, returned in registration order."""
    grant = validate("rights.grant", {
        "schema": "wwaa-poc/rights.grant/1",
        "resource_digest": resource_digest,
        "allowed_actions": ["CONSULT_EXECUTE"],
        "denied_actions": ["AI_TRAINING", "REDISTRIBUTE"],
        "consult_only": True,
        "requires_consented_quote": False,
        "consented_quote_digest": None,
    })
    licence = validate("rights.license", {
        "schema": "wwaa-poc/rights.license/1",
        "license_id": license_id,
        "issuer_authority_id": authority_id,
        "resource_digest": resource_digest,
        "grant_digest": digest_text(record_digest("rights.grant", grant)),
        "consult_only": True,
    })
    policy = validate("royalty_policy", {
        "schema": "wwaa-poc/royalty_policy/1",
        "bom_revision_digest": bom_revision_digest,
        "license_digest": digest_text(record_digest("rights.license", licence)),
        "asset_id": asset_id,
        "exponent": exponent,
        "fee_split": fee_split,
        "pool_account_id": pool_account_id,
        "pool_split": pool_split,
        "cascade": "NONE",
    })
    return {"rights.grant": grant, "rights.license": licence, "royalty_policy": policy}


def build_use(
    *,
    catalogue: Mapping[str, dict[str, Any]],
    actor_authority_id: str,
    event_id: str,
    predicate_digest: str,
    inputs_digest: str,
    result: str,
) -> dict[str, dict[str, Any]]:
    """Bind the evaluator's verdict to one consultation and one policy."""
    licence, policy = catalogue["rights.license"], catalogue["royalty_policy"]
    attestation = validate("completion.attestation", {
        "schema": "wwaa-poc/completion.attestation/1",
        "predicate_digest": predicate_digest,
        "inputs_digest": inputs_digest,
        "procedure_digest": licence["resource_digest"],
        "result": result,
        "authority_id": licence["issuer_authority_id"],
    })
    event = validate("rights.utilization_event", {
        "schema": "wwaa-poc/rights.utilization_event/1",
        "event_id": event_id,
        "license_digest": policy["license_digest"],
        "grant_digest": licence["grant_digest"],
        "resource_digest": licence["resource_digest"],
        "actor_authority_id": actor_authority_id,
        "action_kind": "CONSULT_EXECUTE",
        "quantity": "1",
        "result_digest": digest_text(record_digest("completion.attestation", attestation)),
    })
    receipt = validate("rights.use_receipt", {
        "schema": "wwaa-poc/rights.use_receipt/1",
        "utilization_event_digest": digest_text(record_digest("rights.utilization_event", event)),
        "usage_policy_digest": event["grant_digest"],
        "result_digest": event["result_digest"],
        "bom_revision_digest": policy["bom_revision_digest"],
        "royalty_policy_digest": digest_text(record_digest("royalty_policy", policy)),
        "quantity": event["quantity"],
    })
    return {
        "completion.attestation": attestation,
        "rights.utilization_event": event,
        "rights.use_receipt": receipt,
    }


def build_allocation(
    *,
    policy: dict[str, Any],
    use_receipt: dict[str, Any],
    fee: str | int,
    term_cid: str,
    checkpoint_seq: str | int,
    commons_net: str | int,
) -> dict[str, Any]:
    """Reconstruct the final fee legs from the pinned policy and reserve credit.

    Only hold decay offset against the fee belongs in this projection. Lien
    decay and decay of unrelated balances also post to the collector.
    """
    amount = parse_amount(str(fee))
    remaining_reserve = parse_amount(str(commons_net))
    policy_digest = digest_text(record_digest("royalty_policy", policy))
    if (use_receipt["royalty_policy_digest"] != policy_digest
            or use_receipt["bom_revision_digest"] != policy["bom_revision_digest"]):
        raise ValueError("receipt does not identify this policy and BOM")

    def weight(row: dict[str, Any], children: tuple[PolicyWeight, ...] = ()) -> PolicyWeight:
        return PolicyWeight(row["payee_account_id"], row["basis_points"], children)

    pool = tuple(weight(row) for row in policy["pool_split"])
    weights = []
    leaves = []
    for row in policy["fee_split"]:
        pooled = row["payee_account_id"] == policy["pool_account_id"]
        weights.append(weight(row, pool if pooled else ()))
        leaves.extend(policy["pool_split"] if pooled else [row])
    shares = allocate(amount, RoyaltyPolicy(tuple(weights))).shares
    legs = []
    offset = 0
    for share, row in zip(shares, leaves, strict=True):
        credit = share.amount
        if share.beneficiary == "commons:reserve":
            credit = min(remaining_reserve, share.amount)
            remaining_reserve -= credit
            offset += share.amount - credit
        leg = {"payee_account_id": share.beneficiary, "amount": format_amount(credit)}
        if "role_label" in row:
            leg["role_label"] = row["role_label"]
        legs.append(leg)
    if remaining_reserve:
        raise ValueError("reserve credit exceeds the policy share")
    if offset:
        legs.append({"payee_account_id": "commons:collector", "amount": format_amount(offset),
                     "role_label": "poc:commons_demurrage"})
    return validate("royalty.allocation", {
        "schema": "wwaa-poc/royalty.allocation/1",
        "asset_id": policy["asset_id"],
        "exponent": policy["exponent"],
        "royalty_policy_digest": policy_digest,
        "bom_revision_digest": policy["bom_revision_digest"],
        "use_receipt_digest": digest_text(record_digest("rights.use_receipt", use_receipt)),
        "utilization_event_digest": use_receipt["utilization_event_digest"],
        "term_cid": term_cid,
        "checkpoint_seq": format_index(parse_index(str(checkpoint_seq))),
        "gross_amount": format_amount(amount),
        "legs": legs,
        "finalized": True,
    })
