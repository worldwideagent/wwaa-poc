"""Single-hold offers, concurrent booking history and the provider's dispute response."""

from copy import deepcopy

from conftest import ClientFactory, csrf_token
from openstay_host.modules import WAIVER_LABEL, single_hold_offer
from test_act1_real_feed import PUBLIC_ORIGIN, _drafts, _hold, _published
from wwaa_app_sdk import RoyaltyPolicyResponse

from tests.stubnode import act1


def test_distinct_offers_pin_the_correct_fees_and_telemetry() -> None:
    args = dict(
        schema=act1.ACT1_APP_SCHEMA_CID, asset=act1.FIXTURE_ASSET_ID, exponent=6,
        release_rule=act1.ACT1_RELEASE_RULE_PRIMARY, predicate=act1.ACT1_COMPLETION_PREDICATE,
        dispute_policy=act1.fixture_digest(0x44),
    )
    policy = RoyaltyPolicyResponse.model_validate(act1.act2_royalty_policy())
    instant = single_hold_offer(**args, policy=policy)
    basic = single_hold_offer(**args, policy=None)
    assert instant.app_terms.body["title"].endswith(" · Instant checkout")
    assert basic.app_terms.body["title"].endswith(" · Flexible stay")
    assert instant.app_terms.body["waiver_label"] == WAIVER_LABEL
    assert instant.app_terms.body["telemetry"]["acoustic"]["peak_db_x100"] == 5820
    assert "telemetry" not in basic.app_terms.body
    for offer, expected_id, amount in ((instant, "h3", "410000000"), (basic, "h4", "400000000")):
        line, = offer.protocol_terms.holds
        assert (line.hold_id, line.amount, line.max_hold_epochs) == (expected_id, amount, "168")
        assert line.settle_slot == "openstay:checkout_v1"
        assert offer.protocol_terms.price == "400000000"
    assert basic.protocol_terms.rights_dependencies == []
    right, = instant.protocol_terms.rights_dependencies
    assert (right.fee, right.payer_account_id) == ("10000000", "sam")
    assert right.bom_revision_digest == policy.bom_revision_digest
    assert right.royalty_policy_digest == policy.royalty_policy_digest


def test_older_bookings_do_not_consume_the_next_request(client_factory: ClientFactory) -> None:
    stub, _, port, client, _ = _published(client_factory)
    for number, hold_id in ((1, "h3"), (2, "h4")):
        term = act1.fixture_digest(50 + number)
        stub.push_event("request.quote", sender_authority_id="sam", episode_id=act1.fixture_digest(number))
        stub.push_event(
            "operation.updated", sender_authority_id="alex", term_cid=term,
            payload={"action_kind": "QUOTE_OFFER", "stage": "CONFIRMED", "decision": "ALLOW"},
        )
        stub.push_event(
            "notice.acceptance", sender_authority_id="sam", term_cid=term,
            episode_id=act1.fixture_digest(60 + number),
        )
        stub._holds.append(_hold(hold_id, term, "SETTLED", "400000000"))
        stub.push_event("request.quote", sender_authority_id="sam", episode_id=act1.fixture_digest(80 + number))
        stub.push_event("request.quote", sender_authority_id="sam", episode_id=act1.fixture_digest(70 + number))
        port._poll_once()
        page = client.get("/stays").text
        assert page.count("Issue quote with pinned terms") == 1
        assert f'name="episode_id" value="{act1.fixture_digest(70 + number)}"' in page
        assert "Send through node sealed delivery" not in page


def test_refund_rechecks_the_frozen_slice_and_uses_newest_matching_mandate(client_factory: ClientFactory) -> None:
    stub, transport, port, client, listing = _published(client_factory)
    latest = deepcopy(stub._mandates[0])
    latest.update(mandate_id="renewal", expires_at="888", recipient_rules=["sam"])
    stub._mandates.extend([latest, {**latest, "mandate_id": "unrelated", "recipient_rules": ["maya"], "expires_at": "999"}])
    assert port._default_expiry("OBSERVE", "sam") == "888"
    assert port._default_expiry("DELIVER_SEALED", "sam") == "888"
    assert port._default_expiry("PUBLISH", "maya") == "999"
    hold = _hold("h4", listing.term_cid, "FROZEN", "400000000")
    hold["frozen_slices"] = [{
        "hold_id": "h4", "asset_id": act1.FIXTURE_ASSET_ID, "slice_id": "slice-1",
        "amount": "50000000", "amount_display": act1.format_stub_display("50000000"),
    }]
    stub._holds = [hold]
    page = client.get("/stays").text
    assert "Co-sign refund to Sam" in page
    assert "/holds/0/frozen_slices/0/amount_display" in page
    data = {
        "csrf_token": csrf_token(client), "operation_key": "refund-key", "term_cid": listing.term_cid,
        "slice_id": "slice-1", "amount": "999999999", "recipient_authority_id": "maya",
    }
    headers = {"Origin": PUBLIC_ORIGIN}
    route = "/stays/h4/refund"
    assert client.post(route, data={**data, "slice_id": "old"}, headers=headers).status_code == 409
    assert not _drafts(transport, "DISPUTE_SUBMIT")
    assert client.post(route, data=data, headers=headers).status_code == 200
    body, = _drafts(transport, "DISPUTE_SUBMIT")
    assert body["recipient_authority_id"] == "sam" and body["expires_at"] == "888"
    params = body["proposed_params"]
    assert params["term_cid"] == params["in_reply_to"] == listing.term_cid
    assert (params["amount"], params["hold_id"]) == ("50000000", "h4")
