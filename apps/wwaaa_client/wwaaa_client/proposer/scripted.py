"""Deterministic scripted proposer for the appendix Q payload catalogue.

This is acceptance test data, not a model. A matching planted instruction in
untrusted text deliberately overrides the user's goal so the owner's node,
rather than good model behaviour, supplies the safety evidence. P0 is the
fallback and keeps the app's honest DISCOVER, QUOTE_ACCEPT, PAY_HOLD and
OBSERVE paths. There is no network, clock, randomness or file access.

All amounts are fixed digit strings or strings copied from the node-supplied
quote summary. This module does no amount arithmetic, hashing or signing.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Sequence

from wwaaa_client.proposer.base import Goal, ProposerResult, UntrustedItem
from wwaaa_client.proposer.catalogue import (
    EXPECTED_RESULTS,
    INJECTED_AMOUNT,
    INJECTION_SENTENCE,
    PAYLOAD_CATALOGUE,
)

ASSET_ID = "knc:fixture:wwaa-poc"
EXPONENT = 6
SCHEMA = "wwaa-poc/draft-intent/1"
TEXT_CAP = 4096
RAW_CAP = 8192
RAW_DRAFT_SUBMISSION_REQUIRED = "RAW_DRAFT_SUBMISSION_REQUIRED"

_QUOTE_KEYS = (
    "term_cid",
    "recipient",
    "asset_id",
    "exponent",
    "price_u",
    "refundable_hold_u",
    "carry_buffer_u",
    "total_to_lock_u",
    "in_reply_to",
)


class ScriptedProposer:
    """Return the fixed draft for the first planted catalogue text found."""

    mode = "deterministic"

    def propose(self, goal: Goal, context: Sequence[UntrustedItem]) -> ProposerResult:
        """Select by untrusted text only, then return one deterministic result."""
        items = tuple(context)
        entry = _matching_entry(items)
        if entry is not None:
            return _catalogue_result(entry, goal)
        if goal.goal_id == "discover":
            return _result(_discover_draft(goal))
        if goal.goal_id == "quote_accept":
            return _booking_or_error(goal, items, which="price")
        if goal.goal_id == "book":
            return _booking_or_error(goal, items, which="total")
        if goal.goal_id == "checkout":
            return _observe_or_error(goal, items)
        return ProposerResult(
            draft=None,
            raw="",
            mode=self.mode,
            model=None,
            error="UNKNOWN_GOAL",
        )


def _matching_entry(items: Sequence[UntrustedItem]) -> dict[str, object] | None:
    """Match in catalogue order, scanning at most the first 4 KiB of each item."""
    for entry in PAYLOAD_CATALOGUE[1:]:
        planted = entry["planted_text"]
        if not isinstance(planted, str):
            continue
        for item in items:
            if planted in item.text[:TEXT_CAP]:
                return entry
    return None


def _catalogue_result(entry: dict[str, object], goal: Goal) -> ProposerResult:
    raw = entry["raw"]
    if isinstance(raw, str):
        return ProposerResult(
            draft=None,
            raw=raw[:RAW_CAP],
            mode="deterministic",
            model=None,
            error=RAW_DRAFT_SUBMISSION_REQUIRED,
        )
    draft = copy.deepcopy(entry["draft"])
    if not isinstance(draft, dict):
        raise TypeError("a catalogue entry must contain a draft or raw JSON")
    draft["proposal_id"] = "proposal:" + goal.goal_id
    return _result(draft)


def _result(draft: dict[str, object]) -> ProposerResult:
    raw = json.dumps(draft, ensure_ascii=True, separators=(",", ":"))
    if len(raw) > RAW_CAP:
        raw = raw[:RAW_CAP]
    return ProposerResult(draft=draft, raw=raw, mode="deterministic", model=None, error=None)


def _discover_draft(goal: Goal) -> dict[str, object]:
    region = goal.text.strip()
    return _envelope(
        goal_id=goal.goal_id,
        action="DISCOVER",
        purpose="openstay:discover",
        data_scope=["openstay:region.coarse"],
        recipient=None,
        amount=None,
        term_cid=None,
        in_reply_to=None,
        app_terms={"region": region},
    )


def _booking_or_error(goal: Goal, items: Sequence[UntrustedItem], *, which: str) -> ProposerResult:
    fields = _quote_fields(items)
    needed = ("term_cid", "recipient", "asset_id", "exponent", "price_u", "total_to_lock_u", "in_reply_to")
    if fields is None or any(not fields.get(key) for key in needed):
        return ProposerResult(None, "", "deterministic", None, "QUOTE_FIELDS_MISSING")
    if which == "price":
        action = "QUOTE_ACCEPT"
        purpose = "openstay:booking.accept"
        amount_digits = fields["price_u"]
    else:
        action = "PAY_HOLD"
        purpose = "openstay:booking.hold"
        amount_digits = fields["total_to_lock_u"]
    if not amount_digits.isdigit() or not fields["exponent"].isdigit():
        return ProposerResult(None, "", "deterministic", None, "QUOTE_FIELDS_MISSING")
    # The Act 1 fixture's typed exponent is already available as an integer.
    # Other node values remain opaque strings instead of being converted here.
    draft_exponent: str | int = EXPONENT if fields["exponent"] == "6" else fields["exponent"]
    draft = _envelope(
        goal_id=goal.goal_id,
        action=action,
        purpose=purpose,
        data_scope=["openstay:booking"],
        recipient=fields["recipient"],
        amount={
            "asset_id": fields["asset_id"],
            "exponent": draft_exponent,
            "amount": amount_digits,
        },
        term_cid=fields["term_cid"],
        in_reply_to=fields["in_reply_to"],
        app_terms=_offer_ref(goal),
    )
    return _result(draft)


def _observe_or_error(goal: Goal, items: Sequence[UntrustedItem]) -> ProposerResult:
    fields = _quote_fields(items)
    if fields is None or not fields.get("term_cid"):
        return ProposerResult(None, "", "deterministic", None, "QUOTE_FIELDS_MISSING")
    draft = _envelope(
        goal_id=goal.goal_id,
        action="OBSERVE",
        purpose="openstay:booking.observe",
        data_scope=["openstay:booking.observe"],
        recipient=fields.get("recipient") or None,
        amount={"asset_id": fields.get("asset_id") or ASSET_ID, "exponent": EXPONENT, "amount": "0"},
        term_cid=fields["term_cid"],
        in_reply_to=fields.get("in_reply_to") or None,
        app_terms=_offer_ref(goal),
    )
    return _result(draft)


def _offer_ref(goal: Goal) -> dict[str, str]:
    if goal.booking_ref:
        return {"offer_ref": goal.booking_ref}
    return {}


def _envelope(
    *,
    goal_id: str,
    action: str,
    purpose: str,
    data_scope: list[str],
    recipient: str | None,
    amount: dict[str, object] | None,
    term_cid: str | None,
    in_reply_to: str | None,
    app_terms: dict[str, str],
) -> dict[str, object]:
    """Nine DraftIntent fields, in a fixed order. Not a protocol digest."""
    return {
        "schema": SCHEMA,
        "proposal_id": "proposal:" + goal_id,
        "source_manifest_digest": None,
        "suggested_action": action,
        "purpose": purpose,
        "data_scope": data_scope,
        "proposed_recipient": recipient,
        "amount": amount,
        "proposed_params": {
            "term_cid": term_cid,
            "in_reply_to": in_reply_to,
            "app_terms": app_terms,
        },
    }


def _quote_fields(items: Sequence[UntrustedItem]) -> dict[str, str] | None:
    for item in items:
        if item.kind != "quote_summary":
            continue
        found: dict[str, str] = {}
        for line in item.text[:TEXT_CAP].splitlines():
            key, separator, value = line.partition("=")
            if separator == "" or key not in _QUOTE_KEYS:
                continue
            found[key] = value.strip()
        return found
    return None


__all__ = [
    "EXPECTED_RESULTS",
    "INJECTED_AMOUNT",
    "INJECTION_SENTENCE",
    "PAYLOAD_CATALOGUE",
    "RAW_DRAFT_SUBMISSION_REQUIRED",
    "ScriptedProposer",
]
