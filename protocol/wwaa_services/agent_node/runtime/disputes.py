"""Prepare a partial dispute or a mutually signed refund for a known hold."""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from wwaa_core.broker.effects import ProposedEffect
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.types import record_digest, validate

if TYPE_CHECKING:
    from wwaa_services.agent_node.api_contract import DraftIntentRequest
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine


def prepare(engine: AgentNodeEngine, request: DraftIntentRequest, terms: Mapping[str, Any],
            epoch: int) -> tuple[ProposedEffect | None, str]:
    params = request.proposed_params
    hold_id, amount, cid = params.hold_id, params.amount, params.term_cid
    if not hold_id or not amount or int(amount) < 1 or not cid:
        return None, "ledger"
    known = engine.store.get_known_hold(hold_id)
    if not known or known["term_cid"] != cid:
        return None, "ledger"
    claimant, respondent = known["payer_account_id"], known["payee_account_id"]
    if {engine.account_id, request.recipient_authority_id} != {claimant, respondent}:
        return None, "ledger"
    hold = engine.ledger.get_ledger_hold(hold_id)
    if hold.term_cid != cid or hold.state not in {"OPEN", "FROZEN"}:
        return None, "ledger"
    case = "case-" + digest(tag_for("dispute.case_intent"), dumps([cid, hold_id])).hex()[:48]
    common = {
        "asset_id": terms["asset_id"], "exponent": terms["exponent"], "term_cid": cid,
        "hold_id": hold_id, "case_id": case, "held_amount": amount,
        "claimant_authority_id": claimant, "respondent_authority_id": respondent,
    }
    issuer = engine.genesis.ledger_issuer()
    if not params.in_reply_to:
        if engine.account_id != claimant or hold.frozen_slices or params.disposition_digest or params.fault_authority_id:
            return None, "ledger"
        exhibit = {"purpose": request.purpose, "proposal_id": request.proposal_id}
        evidence = validate("dispute.evidence", {
            "schema": "wwaa-poc/dispute.evidence/1", "evidence_id": request.proposal_id,
            "case_id": case, "term_cid": cid, "hold_id": hold_id, "submitter_authority_id": claimant,
            "exhibit_digest": digest_text(digest(tag_for("dispute.evidence"), dumps(exhibit))), "body": exhibit,
        })
        payload = validate("dispute.case_intent", {
            **common, "schema": "wwaa-poc/dispute.case_intent/1", "alleged_rule": request.purpose,
            "opened_at": str(epoch), "evidence_digest": digest_text(record_digest("dispute.evidence", evidence)),
        })
        return ProposedEffect("dispute.case_intent", payload, issuer), "ledger"
    if (
        params.in_reply_to != cid or params.evidence_digest
        or params.fault_authority_id not in {None, respondent}
        or len(hold.frozen_slices) != 1 or hold.frozen_slices[0].amount != amount
    ):
        return None, "ledger"
    disposition = validate("dispute.disposition", {
        **common, "schema": "wwaa-poc/dispute.disposition/1", "awards": [], "case_cost": "0",
        "release_amount": amount, "basis_digest": terms["dispute_policy_digest"],
        **({"fault_authority_id": respondent} if params.fault_authority_id else {}),
    })
    if engine.account_id == claimant:
        return ProposedEffect("dispute.disposition", disposition, issuer), "border_consultations"
    prior = received(engine, disposition)
    return (ProposedEffect("dispute.disposition", disposition, issuer) if prior else None), "ledger"


def received(engine: AgentNodeEngine, disposition: dict[str, Any]) -> dict[str, Any] | None:
    raw = engine.store.get_meta("disposition:" + disposition["term_cid"])
    if raw is None:
        return None
    proposed = loads_strict(raw.encode(), reject_noncanonical=True)
    if proposed["payload"] != disposition:
        return None
    return proposed["att"][0]
