"""Form submissions call the port with complete, unsigned API-shaped arguments."""

from conftest import ClientFactory, csrf_token
from openstay_host import FixtureState, InMemoryHostDataPort
from openstay_host.models import OperationStage


def test_publish_builds_terms_then_submits_unsigned_offer(client_factory: ClientFactory) -> None:
    port = InMemoryHostDataPort()
    client = client_factory(port=port)
    before = port.get_listing()
    response = client.post(
        "/listings/publish",
        data={
            "csrf_token": csrf_token(client, "/listings"),
            "operation_key": "publish-key",
            "title": "Historic Timber & Brick Two-Flat — 2 nights, 400 KNC",
            "description": "Escaped <script>alert('listing')</script> description",
            "coarse_region": "Historic district · coarse region only",
        },
    )
    assert response.status_code == 200
    assert len(port.terms_requests) == 1
    terms_draft, terms_key = port.terms_requests[0]
    assert terms_key == "publish-key:terms"
    assert terms_draft.protocol_terms == before.terms_draft.protocol_terms
    assert terms_draft.app_terms.body["coarse_region"] == "Historic district · coarse region only"
    assert len(port.draft_requests) == 1
    draft, operation_key = port.draft_requests[0]
    assert operation_key == "publish-key"
    assert draft.action_kind == "OFFER_PUBLISH"
    assert draft.term_cid == "fixture:terms:act1:r1"
    assert draft.in_reply_to is None
    assert "<script>alert('listing')</script>" not in response.text
    assert "&lt;script&gt;alert(&#39;listing&#39;)&lt;/script&gt;" in response.text


def test_quote_uses_listing_term_reference_and_request_episode(client_factory: ClientFactory) -> None:
    port = InMemoryHostDataPort(FixtureState.PUBLISHED)
    client = client_factory(port=port)
    response = client.post(
        "/stays/op-quote-request-1/quote",
        data={
            "csrf_token": csrf_token(client),
            "operation_key": "quote-key",
            "episode_id": "episode-quote-request-1",
            "recipient_authority_id": "fixture:authority:sam",
        },
    )
    assert response.status_code == 200
    draft, operation_key = port.draft_requests[-1]
    assert operation_key == "quote-key"
    assert draft.action_kind == "QUOTE_ISSUE"
    assert draft.term_cid == port.get_listing().term_cid
    assert draft.in_reply_to == "episode-quote-request-1"
    assert draft.recipient_authority_id == "fixture:authority:sam"


def test_reconcile_uses_original_operation_and_makes_one_reservation(client_factory: ClientFactory) -> None:
    port = InMemoryHostDataPort(FixtureState.HOLD_UNKNOWN)
    client = client_factory(port=port)
    token = csrf_token(client)
    first = client.post(
        "/stays/op-act1-hold/reconcile",
        data={"csrf_token": token, "operation_key": "reconcile-key"},
    )
    assert first.status_code == 200
    assert port.reconcile_requests == [("op-act1-hold", "reconcile-key")]
    assert port.get_operation("op-act1-hold").stage is OperationStage.CONFIRMED
    assert len(port.get_calendar().entries) == 1
    second = client.post(
        "/stays/op-act1-hold/reconcile",
        data={"csrf_token": token, "operation_key": "reconcile-key"},
    )
    assert second.status_code == 200
    assert len(port.get_calendar().entries) == 1
    assert len(port.get_events().events) == 6


def test_access_code_is_handed_to_node_port_and_not_rendered_back(client_factory: ClientFactory) -> None:
    port = InMemoryHostDataPort(FixtureState.HOLD_CONFIRMED)
    client = client_factory(port=port)
    response = client.post(
        "/stays/op-act1-hold/access",
        data={
            "csrf_token": csrf_token(client),
            "operation_key": "access-key",
            "episode_id": "episode-hold-1",
            "recipient_authority_id": "fixture:authority:sam",
            "term_cid": "fixture:terms:act1:r1",
            "access_code": "2468-1357",
        },
    )
    assert response.status_code == 200
    request, operation_key = port.sealed_requests[-1]
    assert operation_key == "access-key"
    assert request.recipient_authority_id == "fixture:authority:sam"
    assert request.term_cid == "fixture:terms:act1:r1"
    assert request.in_reply_to == "episode-hold-1"
    assert request.plaintext == "2468-1357"
    assert "2468-1357" not in response.text


def test_observation_is_an_unsigned_observe_draft(client_factory: ClientFactory) -> None:
    port = InMemoryHostDataPort(FixtureState.ACCESS_SENT)
    client = client_factory(port=port)
    response = client.post(
        "/stays/op-access-delivery-1/observation",
        data={
            "csrf_token": csrf_token(client),
            "operation_key": "observe-key",
            "episode_id": "episode-sealed-1",
            "app_schema_cid": "fixture:app-schema:openstay-act1:v1",
            "observation_slot": "fixture:observation:end-of-stay",
            "observation_summary": "Stay ended; no damage observed.",
            "recipient_authority_id": "fixture:authority:sam",
        },
    )
    assert response.status_code == 200
    draft, operation_key = port.draft_requests[-1]
    assert operation_key == "observe-key"
    assert draft.action_kind == "OBSERVE"
    assert draft.in_reply_to == "episode-sealed-1"
    assert draft.app_terms.body["observation_slot"] == "fixture:observation:end-of-stay"
    assert draft.app_terms.body["summary"] == "Stay ended; no damage observed."
    assert draft.app_terms.body["outcome"] == "co_signature_requested"
    assert draft.recipient_authority_id == "fixture:authority:sam"


def test_hold_release_is_a_hold_instruction_not_a_ledger_write(client_factory: ClientFactory) -> None:
    port = InMemoryHostDataPort(FixtureState.OBSERVED)
    client = client_factory(port=port)
    response = client.post(
        "/stays/op-observation-1/release",
        data={
            "csrf_token": csrf_token(client),
            "operation_key": "release-key",
            "episode_id": "episode-observation-1",
            "hold_id": "hold-act1-refundable",
            "recipient_authority_id": "fixture:authority:sam",
        },
    )
    assert response.status_code == 200
    draft, operation_key = port.draft_requests[-1]
    assert operation_key == "release-key"
    assert draft.action_kind == "HOLD_INSTRUCT"
    assert draft.in_reply_to == "episode-observation-1"
    assert draft.app_terms.body == {
        "kind": "refundable_hold_release",
        "hold_id": "hold-act1-refundable",
    }
    assert draft.recipient_authority_id == "fixture:authority:sam"


def test_missing_csrf_and_cross_origin_posts_are_refused(client_factory: ClientFactory) -> None:
    port = InMemoryHostDataPort(FixtureState.HOLD_UNKNOWN)
    client = client_factory(port=port)
    token = csrf_token(client)
    missing = client.post(
        "/stays/op-act1-hold/reconcile",
        data={"operation_key": "must-not-run"},
    )
    cross_origin = client.post(
        "/stays/op-act1-hold/reconcile",
        data={"csrf_token": token, "operation_key": "must-not-run"},
        headers={"Origin": "http://attacker.invalid"},
    )
    assert missing.status_code == 403
    assert cross_origin.status_code == 403
    assert port.reconcile_requests == []


def test_listing_post_accepts_public_origin_and_refuses_null_or_other_origins(
    client_factory: ClientFactory,
) -> None:
    port = InMemoryHostDataPort()
    client = client_factory(port=port)
    data = {
        "csrf_token": csrf_token(client, "/listings"),
        "operation_key": "origin-publish-key",
        "title": "Historic Timber & Brick Two-Flat — 2 nights, 400 KNC",
        "description": "Timber and brick character, with a static access code.",
        "coarse_region": "Historic district · coarse region only",
    }
    for origin in ("null", "http://attacker.invalid"):
        refused = client.post("/listings/publish", data=data, headers={"Origin": origin})
        assert refused.status_code == 403
        assert refused.headers["referrer-policy"] == "same-origin"
    assert port.terms_requests == []
    assert port.draft_requests == []

    accepted = client.post(
        "/listings/publish",
        data=data,
        headers={"Origin": "http://testserver"},
    )
    assert accepted.status_code == 200
    assert accepted.headers["referrer-policy"] == "same-origin"
    assert len(port.draft_requests) == 1


def test_stay_post_accepts_public_origin_and_refuses_null_or_other_origins(
    client_factory: ClientFactory,
) -> None:
    port = InMemoryHostDataPort(FixtureState.HOLD_UNKNOWN)
    client = client_factory(port=port)
    data = {
        "csrf_token": csrf_token(client),
        "operation_key": "origin-reconcile-key",
    }
    for origin in ("null", "http://attacker.invalid"):
        refused = client.post(
            "/stays/op-act1-hold/reconcile",
            data=data,
            headers={"Origin": origin},
        )
        assert refused.status_code == 403
        assert refused.headers["referrer-policy"] == "same-origin"
    assert port.reconcile_requests == []

    accepted = client.post(
        "/stays/op-act1-hold/reconcile",
        data=data,
        headers={"Origin": "http://testserver"},
    )
    assert accepted.status_code == 200
    assert accepted.headers["referrer-policy"] == "same-origin"
    assert port.reconcile_requests == [("op-act1-hold", "origin-reconcile-key")]
