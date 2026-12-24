"""The approval page of an admitted fault shows the fault and its highest cost, or it shows nothing."""

from __future__ import annotations

import base64
from typing import Any

import httpx
import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.types import record_digest, validate
from wwaa_services.agent_node.border_contract import SyncASGITransport

from .conftest import (
    NODE_PRIMARY,
    OWNER_PRIMARY,
    PUBLIC_ORIGIN,
    TERM_CID_SAMPLE,
    ConsoleHarness,
    make_action_card_response,
)


def fault(**changes: Any) -> dict[str, Any]:
    return validate("dispute.disposition", {
        "schema": "wwaa-poc/dispute.disposition/1",
        "case_id": "case-1",
        "term_cid": TERM_CID_SAMPLE,
        "hold_id": "hold-disputed",
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": 6,
        "held_amount": "40000000",
        "claimant_authority_id": "acct-peer-1",
        "respondent_authority_id": OWNER_PRIMARY,
        "awards": [],
        "case_cost": "0",
        "release_amount": "40000000",
        "basis_digest": "s512:" + "b1" * 64,
        "fault_authority_id": OWNER_PRIMARY,
        "max_fault_cost": "1234567",
        **changes,
    })


def show(harness: ConsoleHarness, card: Any) -> httpx.Response:
    harness.node1_backend.add_card(card)
    with httpx.Client(transport=SyncASGITransport(harness.app), base_url=PUBLIC_ORIGIN) as client:
        return client.get(f"/approve/{card.approval_request_digest}")


def test_the_page_says_what_the_owner_admits(console_harness: ConsoleHarness) -> None:
    card, _ = make_action_card_response(fault=fault())
    page = show(console_harness, card)
    assert page.status_code == 200
    text = " ".join(page.text.split())
    for said in (
        "Admit a Fault",
        "What You Admit",
        "you admit that you were at fault",
        "Highest amount that this fault can cost you",
        "This is the highest amount, not the expected one.",
        "1.234567",
        "40.000000",
        "hold-disputed",
        "acct-peer-1",
        "Approve &amp; Sign with Cold Root",
    ):
        assert said in text, said
    # An ordinary action has no such part.
    other, _ = make_action_card_response()
    assert "What You Admit" not in show(console_harness, other).text


@pytest.mark.parametrize("name", [
    "the record is missing", "another record", "another amount", "no amount", "someone else's fault", "other terms",
    "a record that the intent does not bind", "another node", "only a digest", "another payer", "the parties swapped",
    "a part for the owner", "case costs",
])
def test_what_the_signature_does_not_cover_is_not_shown(console_harness: ConsoleHarness, name: str) -> None:
    bound = fault()
    amounts: dict[str, list[dict[str, str]]] = {
        "another amount": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "1"}], "no amount": [],
    }
    # The node could let the owner sign these. The page would say something else than the record does.
    signed: dict[str, dict[str, Any]] = {
        "other terms": {"term_cid": "s512:" + "c1" * 64},
        "another payer": {"claimant_authority_id": "acct-peer-2"},
        "the parties swapped": {
            "claimant_authority_id": OWNER_PRIMARY, "respondent_authority_id": "acct-peer-1"
        },
        "a part for the owner": {
            "release_amount": "10000000", "awards": [{"payee_account_id": OWNER_PRIMARY, "amount": "30000000"}]
        },
        "case costs": {"release_amount": "39999999", "case_cost": "1"},
    }
    if name in amounts:
        card, _ = make_action_card_response(fault=bound, intent_changes={"all_in_asset_limits": amounts[name]})
    elif name == "another node":
        card, _ = make_action_card_response(fault=bound, intent_changes={"endpoint_binding": "node-elsewhere"})
    elif name == "someone else's fault":
        card, _ = make_action_card_response(fault=fault(fault_authority_id="acct-peer-1"))
    elif name in signed:
        # Swapped parties would agree with an intent that names the owner as its own recipient.
        changes = {"recipient_authority_id": OWNER_PRIMARY} if name == "the parties swapped" else None
        card, _ = make_action_card_response(fault=fault(**signed[name]), intent_changes=changes)
    else:
        card, _ = make_action_card_response(fault=None if name.startswith("a record") else bound)
        shown = {"the record is missing": None, "another record": fault(hold_id="hold-elsewhere")}.get(name, bound)
        assert card.action_card is not None
        card = card.model_copy(update={"action_card": card.action_card.model_copy(update={"disposition": shown})})
    if name == "only a digest":
        record = validate("spine.owner_approval", {
            "schema": "wwaa-poc/spine.owner_approval/1",
            "kind": "ACTION_APPROVAL",
            "subject_digest": card.approval_request_digest,
            "account_id": OWNER_PRIMARY,
            "node_id": NODE_PRIMARY,
            "expires_at": card.expires_at,
        })
        digest = digest_text(record_digest("spine.owner_approval", record))
        card = card.model_copy(update={
            "approval_request_digest": digest,
            "canonical_payload_digest": digest,
            "canonical_payload_b64": base64.b64encode(dumps(record)).decode("ascii"),
            "action_card": None,
        })
    page = show(console_harness, card)
    assert page.status_code >= 400, name
    assert "Approve &amp; Sign" not in page.text and "1.234567" not in page.text
