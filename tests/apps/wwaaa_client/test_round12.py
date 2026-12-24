"""Round 12: the guest app against real ids, terms, receipts, and deliveries.

The fresh stub mints 128-hex operation ids and denies a term-bound draft whose
``app_terms`` differ from the pinned terms. These tests follow that stub. They
do not format amounts and they do not add them.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import unquote

import httpx
from fastapi.testclient import TestClient
from test_forms import _field
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    ProtocolTermsInput,
    SealedCreateRequest,
    TermsDraftRequest,
    TermsHoldLine,
)
from wwaaa_client.app import create_app
from wwaaa_client.sdk_port import SdkLocalAgentPort
from wwaaa_client.settings import Settings

from tests.stubnode import act1, build_act1_provider_stub_node, build_act1_stub_node
from tests.stubnode.server import StubNode

_NODE = "http://sam-node:7100"
_HOST = "http://alex-node:7100"
_OFFER = "advert-offer-alex"
_HEX = re.compile(r"^[0-9a-f]{128}$")
_TITLE = act1.ACT1_DEFAULT_APP_TERMS["body"]["title"]
_REGION = act1.ACT1_DEFAULT_APP_TERMS["body"]["region_coarse"]
_HOST_ACTIONS = (
    ActionKind.PUBLISH,
    ActionKind.QUOTE_OFFER,
    ActionKind.DELIVER_SEALED,
    ActionKind.OBSERVE,
    ActionKind.HOLD_RELEASE,
)


class _Recorder(httpx.BaseTransport):
    """Remember each call, then let the stub answer."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner
        self.calls: list[tuple[str, str, bytes, str]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if isinstance(path, bytes):
            path = path.decode("utf-8")
        key = request.headers.get("idempotency-key", "")
        self.calls.append((request.method.upper(), path, request.content, key))
        return self._inner.handle_request(request)


class _PayHoldTimesOut(httpx.BaseTransport):
    """The PAY_HOLD draft's read times out. Earlier calls still reach the stub."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.method.upper() == "POST" and request.url.path == "/agent/v1/drafts":
            if b'"PAY_HOLD"' in request.content:
                raise httpx.ReadTimeout("draft read timed out", request=request)
        return self._inner.handle_request(request)


class _EpisodeRevisions(httpx.BaseTransport):
    """Answer a missing spine revision with the class the real node stores.

    Fresh mode keeps the Act 1 bill of materials, and its dependencies name the
    offer and quote episode digests. Those revisions are not inserted when the
    stub starts fresh, so a lookup is 404. This stand-in is the shape
    ``get_spine_revision`` returns once they are stored.
    """

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self._inner.handle_request(request)
        path = request.url.path
        if isinstance(path, bytes):
            path = path.decode("utf-8")
        marker = "/agent/v1/spine/revisions/"
        if response.status_code != 404 or marker not in path:
            return response
        digest = unquote(path.split(marker, 1)[1])
        object_id = "quote-act1" if "quote" in digest else "advert-offer-alex"
        body = {
            "revision_digest": digest,
            "object_id": object_id,
            "spine_class": "EPISODES",
            "compartment": "MESH",
            "purpose": "app:draft",
            "author_principal": "alex",
            "status": "CAPTURED",
            "source_label": "mesh:external_unverified",
            "license_digest": None,
            "supersedes": None,
            "valid_from": "0",
            "valid_to": None,
            "observed_at": "1",
            "recorded_at": "1",
            "payload_digest": digest,
            "payload": {},
        }
        return httpx.Response(200, json=body, request=request)


@dataclass
class _Guest:
    payer: StubNode
    provider: StubNode
    port: SdkLocalAgentPort
    recorder: _Recorder
    client: TestClient


def _settings(token: str) -> Settings:
    return Settings("127.0.0.1:8081", _NODE, token, "http://testserver")


def _hold(hold_id: str, amount: str, rule: str, *, action: str, slot: str | None) -> TermsHoldLine:
    return TermsHoldLine(
        hold_id=hold_id,
        amount=amount,
        release_rule_digest=rule,
        max_hold_epochs="168",
        default_action=action,
        settle_slot=slot,
    )


def _draft(action: ActionKind, proposal_id: str, purpose: str, recipient: str, term_cid: str) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=action,
        purpose=purpose,
        data_scope=["action:unspecified"],
        recipient_authority_id=recipient,
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="168",
    )


def _publish(payer: StubNode, *, quote: bool) -> StubNode:
    """Provider pins the Act 1 terms and records the advert, and the quote when asked."""
    provider = build_act1_provider_stub_node(start_mode="fresh")
    provider.link_peer(payer)
    body = dict(act1.ACT1_DEFAULT_APP_TERMS["body"])
    with AgentClient(_HOST, provider.token, transport=provider.transport()) as host:
        schema = host.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object"}),
            idempotency_key="r12-schema",
        )
        pinned = host.submit_terms_draft(
            TermsDraftRequest(
                protocol_terms=ProtocolTermsInput(
                    asset_id=act1.FIXTURE_ASSET_ID,
                    exponent=act1.FIXTURE_ASSET_EXPONENT,
                    price=act1.ACT1_PRIMARY_PRINCIPAL,
                    holds=[
                        _hold(
                            act1.ACT1_HOLD_PRIMARY_ID,
                            act1.ACT1_PRIMARY_PRINCIPAL,
                            act1.ACT1_RELEASE_RULE_PRIMARY,
                            action="settle",
                            slot="openstay:checkout_v1",
                        ),
                        _hold(
                            act1.ACT1_HOLD_SECONDARY_ID,
                            act1.ACT1_SECONDARY_PRINCIPAL,
                            act1.ACT1_RELEASE_RULE_SECONDARY,
                            action="release",
                            slot=None,
                        ),
                    ],
                    completion_predicate_digest=act1.ACT1_COMPLETION_PREDICATE,
                    dispute_policy_digest=act1.ACT1_DISPUTE_POLICY,
                    observation_slots=["openstay:checkout_v1"],
                    bond_ref=None,
                ),
                app_terms=AppTermsObject(app_schema_cid=schema.app_schema_cid, body=body),
            ),
            idempotency_key="r12-terms",
        )
        requested = host.request_mandate(
            MandateRequestInput(
                allowed_actions=list(_HOST_ACTIONS),
                recipient_rules=["sam", "maya"],
                purpose_rules=["app:draft"],
                data_scope=["action:unspecified"],
                per_asset_limits=[AssetLimitView(asset_id=act1.FIXTURE_ASSET_ID, max_amount="0")],
                window_epochs="720",
                expires_at="720",
            ),
            idempotency_key="r12-host-mandate",
        )
        provider.approve_mandate_request(requested.approval.approval_request_digest)
        host.submit_draft(
            _draft(ActionKind.PUBLISH, "prop-r12-pub", "app:draft", "sam", pinned.term_cid),
            idempotency_key="r12-pub",
        )
        if quote:
            host.submit_draft(
                _draft(ActionKind.QUOTE_OFFER, "prop-r12-quote", "app:draft", "sam", pinned.term_cid),
                idempotency_key="r12-quote",
            )
    return provider


def _approve(payer: StubNode, client: TestClient) -> None:
    page = client.get("/mandate")
    asked = client.post(
        "/mandate",
        data={
            "csrf": _field(page.text, "csrf"),
            "idempotency_key": _field(page.text, "idempotency_key"),
        },
    )
    assert asked.status_code == 200
    payer.approve_mandate_request()


@contextmanager
def _guest(*, quote: bool, outer: type[httpx.BaseTransport] | None = None) -> Iterator[_Guest]:
    payer = build_act1_stub_node(start_mode="fresh", simulate_lost_ack=False)
    provider = _publish(payer, quote=quote)
    inner: httpx.BaseTransport = payer.transport()
    if outer is not None:
        inner = outer(inner)
    recorder = _Recorder(inner)
    port = SdkLocalAgentPort(_NODE, payer.token, transport=recorder)
    with TestClient(create_app(port, _settings(payer.token))) as client:
        _approve(payer, client)
        yield _Guest(payer, provider, port, recorder, client)
    port.close()


def _bodies(recorder: _Recorder, action: str) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for method, path, body, _key in recorder.calls:
        if method != "POST" or path != "/agent/v1/drafts" or not body:
            continue
        parsed = json.loads(body)
        if isinstance(parsed, dict) and parsed.get("action_kind") == action:
            found.append(parsed)
    return found


def _buttons(html: str) -> list[str]:
    labels: list[str] = []
    for raw in re.findall(r"<button\b[^>]*>(.*?)</button>", html, flags=re.DOTALL):
        text = re.sub(r"<[^>]+>", " ", raw)
        labels.append(re.sub(r"\s+", " ", text).strip())
    return labels


def _links(html: str) -> list[str]:
    labels: list[str] = []
    for raw in re.findall(r"<a\b[^>]*>(.*?)</a>", html, flags=re.DOTALL):
        text = re.sub(r"<[^>]+>", " ", raw)
        labels.append(re.sub(r"\s+", " ", text).strip())
    return labels


def _post(client: TestClient, path: str, html: str, *, follow: bool) -> httpx.Response:
    return client.post(
        path,
        data={
            "csrf": _field(html, "csrf"),
            "idempotency_key": _field(html, "idempotency_key"),
        },
        follow_redirects=follow,
    )


def _accept(guest: _Guest) -> str:
    path = "/quotes/" + _OFFER
    page = guest.client.get(path)
    posted = _post(guest.client, path + "/accept", page.text, follow=False)
    assert posted.status_code == 303, posted.text
    location = posted.headers["location"]
    prefix = path + "?accept="
    assert location.startswith(prefix), location
    operation_id = location[len(prefix):]
    assert _HEX.fullmatch(operation_id), operation_id
    shown = guest.client.get(location)
    assert shown.status_code == 200
    assert "Decision ALLOW" in shown.text
    assert "Stage CONFIRMED" in shown.text
    assert _buttons(shown.text).count("Ask my agent to book") == 1
    assert "Accept quote" not in _buttons(shown.text)
    return operation_id


def _book(guest: _Guest) -> str:
    path = "/quotes/" + _OFFER
    page = guest.client.get(path)
    posted = _post(guest.client, path + "/book", page.text, follow=False)
    assert posted.status_code == 303, posted.text
    location = posted.headers["location"]
    assert "op=" in location, location
    operation_id = location.split("op=", 1)[1].split("&", 1)[0]
    assert _HEX.fullmatch(operation_id), operation_id
    return operation_id


def _host(guest: _Guest, action: ActionKind, purpose: str, key: str) -> None:
    with AgentClient(_HOST, guest.provider.token, transport=guest.provider.transport()) as host:
        result = host.submit_draft(
            _draft(action, "prop-" + key, purpose, "sam", act1.ACT1_TERM_CID),
            idempotency_key=key,
        )
    assert result.decision.value == "ALLOW", result.reason_codes


def test_quote_page_waits_until_the_host_issues_a_quote() -> None:
    """An advert is not a quote. The page has no accept control and no invented id."""
    with _guest(quote=False) as guest:
        search = guest.client.get("/search")
        found = guest.client.post(
            "/search",
            data={
                "csrf": _field(search.text, "csrf"),
                "idempotency_key": _field(search.text, "idempotency_key"),
                "region": _REGION,
            },
        )
        assert "Total to be locked" not in found.text
        page = guest.client.get("/quotes/" + _OFFER)
    assert page.status_code == 200
    assert "Waiting for the host's quote" in page.text
    assert "Accept quote" not in _buttons(page.text)
    assert "Ask my agent to book" not in _buttons(page.text)
    assert "counterparty fingerprint" not in page.text
    assert act1.ACT1_TERM_CID not in page.text


def test_quote_shows_the_node_refundable_hold() -> None:
    """The refundable figure is the node's refundable_hold_principal_display."""
    with _guest(quote=True) as guest:
        page = guest.client.get("/quotes/" + _OFFER)
    assert page.status_code == 200
    assert "Refundable hold" in page.text
    assert 'data-wwaa-amount="100.000000 KNC"' in page.text
    assert ">100.000000 KNC</span>" in page.text
    assert 'data-wwaa-node-pointer="/refundable_hold_principal_display"' in page.text


def test_term_bound_drafts_omit_app_terms_and_reply_to_the_quote_episode() -> None:
    """QUOTE_ACCEPT and PAY_HOLD carry the node's term and episode, and null app_terms."""
    with _guest(quote=True) as guest:
        _accept(guest)
        _book(guest)
        accepts = _bodies(guest.recorder, "QUOTE_ACCEPT")
        pays = _bodies(guest.recorder, "PAY_HOLD")
    assert len(accepts) == 1
    assert len(pays) == 1
    for body in accepts + pays:
        params = body["proposed_params"]
        assert isinstance(params, dict)
        assert params.get("app_terms") is None
        assert params["term_cid"] == act1.ACT1_TERM_CID
        reply = params["in_reply_to"]
        assert isinstance(reply, str)
        assert reply.startswith("s512:")
        assert reply != act1.ACT1_TERM_CID


def test_accept_then_book_uses_real_length_operation_ids() -> None:
    """A 128-hex id opens the agent, trip, reconcile, checkout, and receipt routes."""
    with _guest(quote=True) as guest:
        _accept(guest)
        booking = _book(guest)
        agent = guest.client.get("/agent", params={"op": booking})
        assert "will not open" not in agent.text
        assert f'data-operation-id="{booking}"' in agent.text
        trip = guest.client.get("/trips/" + booking)
        assert trip.status_code == 200
        assert "The node has no operation for that id." not in trip.text
        assert f'data-operation-id="{booking}"' in trip.text
        panel = guest.client.get("/trips/" + booking).text
        reconciled = _post(guest.client, "/trips/" + booking + "/reconcile", panel, follow=False)
        assert reconciled.status_code == 303, reconciled.text
        assert booking in reconciled.headers["location"]
        checkout = guest.client.get("/checkout/" + booking)
        assert "This checkout does not start another booking" in checkout.text
        assert "Check out" in _buttons(checkout.text)
        receipt = guest.client.get("/receipts/" + booking)
        assert receipt.status_code == 200
        assert "The node has no receipt for that id." not in receipt.text


def test_lost_ack_panel_names_the_node_decision_and_one_signer_call() -> None:
    """A dropped acknowledgement is INDETERMINATE / PENDING, and the signer ran once."""
    with _guest(quote=True) as guest:
        _accept(guest)
        guest.payer.arm_lost_ack()
        booking = _book(guest)
        page = guest.client.get("/agent", params={"op": booking})
    assert "Decision INDETERMINATE" in page.text
    assert "Sub-state PENDING" in page.text
    assert "Stage UNKNOWN" in page.text
    assert "Signer calls 1" in page.text
    assert "The gate allowed this draft" in page.text
    assert "EFFECT_UNKNOWN" in page.text
    assert "Signer calls true" not in page.text
    assert "Signer calls false" not in page.text


def test_trips_names_one_booking_open_booking() -> None:
    """One PAY_HOLD row, the listing title, and a link named Open booking."""
    with _guest(quote=True) as guest:
        _accept(guest)
        _book(guest)
        page = guest.client.get("/trips")
    assert page.status_code == 200
    assert _TITLE in page.text
    assert _links(page.text).count("Open booking") == 1
    assert "Timeline" in page.text


def test_checkout_waits_for_host_before_settlement() -> None:
    with _guest(quote=True) as guest:
        _accept(guest)
        booking = _book(guest)
        form = guest.client.get("/checkout/" + booking)
        receipt = _post(guest.client, "/checkout/" + booking, form.text, follow=True)
    assert "Checkout signed; waiting for the host to co-sign" in receipt.text


def test_checkout_lands_on_the_interim_receipt() -> None:
    """Checkout keeps the observation and shows the interim lines on the receipt."""
    with _guest(quote=True) as guest:
        _accept(guest)
        booking = _book(guest)
        # The wire purpose is action:observe. openstay:booking.observe has a dot,
        # so DraftIntentRequest rejects it, and the guest co-sign must match.
        _host(guest, ActionKind.OBSERVE, "action:observe", "r12-host-observe")
        form = guest.client.get("/checkout/" + booking)
        posted = _post(guest.client, "/checkout/" + booking, form.text, follow=False)
        assert posted.status_code == 303, posted.text
        location = posted.headers["location"]
        assert location.startswith("/receipts/" + booking + "?checkout=")
        observe = location.split("checkout=", 1)[1]
        assert _HEX.fullmatch(observe), observe
        receipt = guest.client.get(location)
        observes = _bodies(guest.recorder, "OBSERVE")
    assert receipt.status_code == 200
    assert "waiting for the host to co-sign" not in receipt.text
    assert "Decision ALLOW" in receipt.text
    assert "Stage CONFIRMED" in receipt.text
    assert "counterparty proceeds" in receipt.text
    assert "carry rebate" in receipt.text
    assert "refundable hold still held" in receipt.text
    assert "100.089514" in receipt.text
    assert "Bill of materials" in receipt.text
    assert len(observes) == 1
    params = observes[0]["proposed_params"]
    assert isinstance(params, dict)
    assert params.get("app_terms") is None
    assert params.get("term_cid") == act1.ACT1_TERM_CID


def test_payee_release_shows_the_returned_hold_and_episodes() -> None:
    """After the payee releases, the final receipt uses the node's words and class."""
    with _guest(quote=True, outer=_EpisodeRevisions) as guest:
        _accept(guest)
        booking = _book(guest)
        _host(guest, ActionKind.OBSERVE, "action:observe", "r12-settle-host")
        form = guest.client.get("/checkout/" + booking)
        checkout = _post(guest.client, "/checkout/" + booking, form.text, follow=False)
        _host(guest, ActionKind.HOLD_RELEASE, "action:release", "r12-release")
        # The tab still carries the checkout query parameter after a refresh.
        receipt = guest.client.get(checkout.headers["location"])
    assert "waiting for the host to co-sign" not in receipt.text
    assert "refundable hold returned" in receipt.text
    assert 'data-wwaa-amount="100.044747 KNC"' in receipt.text
    assert ">100.044747 KNC</span>" in receipt.text
    assert "Episodes" in receipt.text
    assert "counterparty proceeds" in receipt.text
    assert receipt.text.count("counterparty proceeds") == 1


def test_access_page_shows_the_door_code_outside_its_label() -> None:
    """The opened secret sits in an element whose id contains code. The label does not."""
    with _guest(quote=True) as guest:
        _accept(guest)
        _book(guest)
        with AgentClient(_HOST, guest.provider.token, transport=guest.provider.transport()) as host:
            created = host.create_sealed(
                SealedCreateRequest(
                    term_cid=act1.ACT1_TERM_CID,
                    recipient_authority_id="sam",
                    plaintext={"secret": "code-184206", "disclosure": "static_not_person_bound"},
                    valid_not_before="0",
                    valid_expires_at="168",
                ),
                idempotency_key="r12-seal",
            )
        before = guest.client.get("/access/" + created.sealed_id)
        assert f"From alex · {_TITLE}" in before.text
        assert "Open sealed delivery" in _buttons(before.text)
        assert "Door code" not in before.text
        opened = _post(guest.client, "/access/" + created.sealed_id + "/open", before.text, follow=True)
    assert opened.status_code == 200
    assert "Door code" in opened.text
    assert "static, not person-bound" in opened.text
    match = re.search(r'id="([^"]*code[^"]*)"', opened.text)
    assert match is not None
    block = re.search(rf'id="{re.escape(match.group(1))}"[^>]*>(.*?)</', opened.text, flags=re.DOTALL)
    assert block is not None
    inner = re.sub(r"<[^>]+>", "", block.group(1))
    assert "code-184206" in inner
    assert "Door code" not in inner


def test_open_sealed_503_and_404_render_pages() -> None:
    """A refused open is a page in the app layout, for both 503 and 404."""
    with _guest(quote=True) as guest:
        _accept(guest)
        with AgentClient(_HOST, guest.provider.token, transport=guest.provider.transport()) as host:
            created = host.create_sealed(
                SealedCreateRequest(
                    term_cid=act1.ACT1_TERM_CID,
                    recipient_authority_id="sam",
                    plaintext={"secret": "code-184206", "disclosure": "static_not_person_bound"},
                    valid_not_before="0",
                    valid_expires_at="168",
                ),
                idempotency_key="r12-seal-early",
            )
        page = guest.client.get("/access/" + created.sealed_id)
        try:
            early = _post(guest.client, "/access/" + created.sealed_id + "/open", page.text, follow=True)
        except Exception as exc:  # noqa: BLE001 - the current app lets the SDK error escape
            raise AssertionError(f"open rendered no page: {type(exc).__name__}: {exc}") from exc
        missing_page = guest.client.get("/access/missing-sealed-id")
        try:
            missing = _post(guest.client, "/access/missing-sealed-id/open", missing_page.text, follow=True)
        except Exception as exc:  # noqa: BLE001 - the current app lets the SDK error escape
            raise AssertionError(f"missing open rendered no page: {type(exc).__name__}: {exc}") from exc
    assert early.status_code == 200
    assert "Not opened: the stay payment is not final yet" in early.text
    assert missing.status_code == 200
    assert "No delivery for you here" in missing.text


def test_draft_read_timeout_renders_status_unknown() -> None:
    """A lost read on a draft is a page that points at Trips, not a 503."""
    with _guest(quote=True, outer=_PayHoldTimesOut) as guest:
        _accept(guest)
        page = guest.client.get("/quotes/" + _OFFER)
        try:
            booked = _post(guest.client, "/quotes/" + _OFFER + "/book", page.text, follow=True)
        except Exception as exc:  # noqa: BLE001 - a timeout must not escape the page
            raise AssertionError(f"timeout rendered no page: {type(exc).__name__}: {exc}") from exc
    assert booked.status_code == 200
    assert "Status unknown: checking, not retrying" in booked.text
    assert "The node is unreachable." not in booked.text
    assert any(label == "Trips" and True for label in _links(booked.text))
    assert 'href="/trips"' in booked.text
