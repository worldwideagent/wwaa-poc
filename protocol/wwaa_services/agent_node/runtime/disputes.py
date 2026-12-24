"""Prepare a partial dispute or a mutually signed refund for a known hold.

A refund may name a fault of the payee. The payer's node then writes down the most
that the fault can cost the payee while the payer's signature is valid. The
payee's node works that amount out itself before it takes the proposal, because its
owner may have to decide by it.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from wwaa_core.broker.effects import ProposedEffect
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.demurrage_q64 import Account
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.types import record_digest, validate
from wwaa_core.vouch.holds import Hold, highest_fault_cost

if TYPE_CHECKING:
    from wwaa_services.agent_node.api_contract import DraftIntentRequest
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine
    from wwaa_services.ledger_node.contract import LedgerHoldResponse


def prepare(engine: AgentNodeEngine, request: DraftIntentRequest, terms: Mapping[str, Any],
            epoch: int, signed_until: int) -> tuple[ProposedEffect | None, str]:
    """Build the record for one step of a dispute, or none if it does not fit the hold.

    ``signed_until`` is the epoch at which this node's own signature would expire.
    """
    params = request.proposed_params
    hold_id, amount, cid = params.hold_id, params.amount, params.term_cid
    if not hold_id or not amount or int(amount) < 1 or not cid:
        return None, "ledger"
    engine.border.find_provider_holds(cid)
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
    fault: dict[str, str] = {}
    if params.fault_authority_id:
        if engine.account_id == claimant:
            cost = _highest_cost(hold, epoch, signed_until)
        else:
            proposed = _proposal(engine, cid, params.disposition_digest) if params.disposition_digest else None
            cost = None if proposed is None else proposed["payload"].get("max_fault_cost")
        if cost is None:
            return None, "ledger"
        fault = {"fault_authority_id": respondent, "max_fault_cost": str(cost)}
    disposition = validate("dispute.disposition", {
        **common, "schema": "wwaa-poc/dispute.disposition/1", "awards": [], "case_cost": "0",
        "release_amount": amount, "basis_digest": terms["dispute_policy_digest"], **fault,
    })
    if engine.account_id == claimant:
        return ProposedEffect("dispute.disposition", disposition, issuer), "border_consultations"
    prior = received(engine, disposition)
    return (ProposedEffect("dispute.disposition", disposition, issuer) if prior else None), "ledger"


def _highest_cost(view: LedgerHoldResponse, epoch: int, until: int) -> int | None:
    """Return the most that a fault over the frozen slice can cost from ``epoch`` up to ``until``."""
    if view.reference_amount is None or view.limit_epoch is None or view.funded_epoch is None:
        return None
    limit, ref = int(view.limit_epoch), int(view.ref_epoch)
    hold = Hold(
        principal=int(view.principal_amount), account=Account(int(view.booked), ref), carry=int(view.carry_amount),
        reference=int(view.reference_amount), lien=Account(0, ref), opened_epoch=limit - int(view.max_hold_epochs),
        limit_epoch=limit, funded_epoch=int(view.funded_epoch), frozen_slice=int(view.frozen_slices[0].amount),
    )
    # The status of a node can be a little older than the hold that it has just read.
    first, last = max(epoch, ref), min(until, hold.funded_epoch)
    return highest_fault_cost(hold, first, last, hold.frozen_slice) if first <= last else None


def _right_cost(engine: AgentNodeEngine, envelope: Mapping[str, Any], epoch: int) -> bool:
    """Say if the amount in the payer's proposal is what the fault can cost, neither less nor more.

    Less would be refused by the ledger sooner or later. More would show the owner a
    wrong figure. This is checked when the proposal arrives, because the hold is then
    as the payer saw it: later its undisputed rest can close, and nobody could repeat
    the payer's calculation. The clock may have moved on by one epoch on the way.
    """
    payload, valid = envelope["payload"], envelope["att"][0]["ctx"]["validity_and_fence"]
    hold = engine.ledger.get_ledger_hold(payload["hold_id"])
    if [frozen.amount for frozen in hold.frozen_slices] != [payload["held_amount"]]:
        return False
    until = int(valid["expires_at"])
    least = _highest_cost(hold, epoch, until)
    most = _highest_cost(hold, max(int(valid["not_before"]), epoch - 1), until)
    return least is not None and most is not None and least <= int(payload["max_fault_cost"]) <= most


def _proposal(engine: AgentNodeEngine, term_cid: str, disposition_digest: str) -> dict[str, Any] | None:
    raw = engine.store.get_meta(f"disposition:{term_cid}:{disposition_digest}")
    return None if raw is None else loads_strict(raw.encode(), reject_noncanonical=True)


def _still_counts(before: Mapping[str, Any], now: Mapping[str, Any], epoch: int) -> bool:
    """Say if an earlier signature is still good, given one that the border has just verified."""
    old, new = before["att"][0]["ctx"], now["att"][0]["ctx"]
    return (
        epoch < int(old["validity_and_fence"]["expires_at"])
        and old["policy_epoch"] == new["policy_epoch"]
        and old["validity_and_fence"]["writer_fence"] == new["validity_and_fence"]["writer_fence"]
    )


def keep(engine: AgentNodeEngine, envelope: dict[str, Any], epoch: int) -> dict[str, Any] | None:
    """Store the payer's proposal by its digest and return what the seller's app is told about it.

    None means that the amount in it is wrong, and nothing is stored. Another proposal
    does not touch this one. The same one, signed again, replaces it only if the first
    signature no longer counts: an owner may be reading it.
    """
    payload = envelope["payload"]
    if "max_fault_cost" in payload and not _right_cost(engine, envelope, epoch):
        return None
    digest_of_payload = digest_text(record_digest("dispute.disposition", payload))
    before = _proposal(engine, payload["term_cid"], digest_of_payload)
    if before is None or not _still_counts(before, envelope, epoch):
        engine.store.set_meta(
            f"disposition:{payload['term_cid']}:{digest_of_payload}", dumps(envelope).decode("utf-8")
        )
    told = ("term_cid", "hold_id", "held_amount", "fault_authority_id", "max_fault_cost")
    return {"disposition_digest": digest_of_payload, **{name: payload[name] for name in told if name in payload}}


def received(engine: AgentNodeEngine, disposition: dict[str, Any]) -> dict[str, Any] | None:
    """Return the payer's signature on exactly this disposition, if it has arrived."""
    proposed = _proposal(
        engine, disposition["term_cid"], digest_text(record_digest("dispute.disposition", disposition))
    )
    return None if proposed is None else proposed["att"][0]
