"""Act 1 host behaviour against a fresh provider stub shaped like the real node.

The fresh stub does not emit ``request.sealed_delivery`` or a sender-side
``sealed.received``. A payee ``notice.acceptance`` carries the payer's
operation id, which is unknown on Alex's node. These tests pin the inbox,
draft bodies, and write-timeout page that the story runner asserts.
"""

import asyncio
import json
import re
import threading
from typing import Any

import httpx
from conftest import ClientFactory, csrf_token
from fastapi.testclient import TestClient
from openstay_host import InMemoryHostDataPort, create_app
from openstay_host.fixture import FixtureState
from openstay_host.models import Decision, Listing, Operation, OperationStage, SealedDeliveryRequest
from openstay_host.sdk_adapter import SdkHostDataPort

from tests.stubnode import build_act1_provider_stub_node
from tests.stubnode.act1 import FIXTURE_ASSET_ID, fixture_digest, format_stub_display

PUBLIC_ORIGIN = "http://testserver"
_MISSING_OPERATION = "ab" * 64


class RecordingTransport(httpx.BaseTransport):
    """Record JSON bodies, then forward them to the stub."""

    def __init__(self, stub: Any) -> None:
        self.delegate = stub.transport()
        self.requests: list[dict[str, Any]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.requests.append({"method": request.method, "path": request.url.path, "body": body})
        return self.delegate.handle_request(request)


class TimeoutTransport(httpx.BaseTransport):
    """Raise a read timeout on draft, sealed, and reconcile writes only."""

    def __init__(self, stub: Any) -> None:
        self.delegate = stub.transport()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        writing = request.method == "POST" and (
            path in {"/agent/v1/drafts", "/agent/v1/sealed"} or path.endswith("/reconcile")
        )
        if writing:
            raise httpx.ReadTimeout("read timed out")
        return self.delegate.handle_request(request)


class BlockingListing(InMemoryHostDataPort):
    """Hold ``get_listing`` until released, so a concurrent health check can be observed."""

    def __init__(self) -> None:
        super().__init__(FixtureState.DRAFT)
        self.entered = threading.Event()
        self.release = threading.Event()

    def get_listing(self) -> Listing:
        self.entered.set()
        self.release.wait(timeout=5)
        return super().get_listing()


def _hold(hold_id: str, term_cid: str, state: str, principal: str) -> dict[str, Any]:
    display = format_stub_display(principal)
    zero = format_stub_display("0")
    return {
        "hold_id": hold_id,
        "term_cid": term_cid,
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": 6,
        "principal_amount": principal,
        "principal_amount_display": display,
        "carry_amount": "0",
        "carry_amount_display": zero,
        "locked_amount": principal,
        "locked_amount_display": display,
        "live_amount": principal,
        "live_amount_display": display,
        "state": state,
        "max_hold_epochs": "168",
        "frozen_slices": [],
    }


def _fresh(client_factory: ClientFactory) -> tuple[Any, RecordingTransport, SdkHostDataPort, TestClient]:
    stub = build_act1_provider_stub_node(start_mode="fresh")
    transport = RecordingTransport(stub)
    port = SdkHostDataPort("http://alex-node:7100", stub.token, transport=transport)
    return stub, transport, port, client_factory(port=port)


def _published(client_factory: ClientFactory):
    stub, transport, port, client = _fresh(client_factory)
    token = csrf_token(client, "/listings")
    assert (
        client.post(
            "/listings/mandate",
            data={"csrf_token": token, "operation_key": "mandate-key"},
            headers={"Origin": PUBLIC_ORIGIN},
        ).status_code
        == 200
    )
    stub.approve_mandate_request()
    assert (
        client.post(
            "/listings/publish",
            data={
                "csrf_token": token,
                "operation_key": "publish-key",
                "title": "Timber loft by the water",
                "description": "A quiet loft with a static access code.",
                "coarse_region": "lakes",
            },
            headers={"Origin": PUBLIC_ORIGIN},
        ).status_code
        == 200
    )
    listing = port.get_listing()
    assert listing.term_cid
    return stub, transport, port, client, listing


def _drafts(transport: RecordingTransport, action: str) -> list[dict[str, Any]]:
    return [
        item["body"]
        for item in transport.requests
        if item["path"] == "/agent/v1/drafts" and item["body"]["action_kind"] == action
    ]


def _form_block(page: str, action_suffix: str) -> str:
    match = re.search(rf'(<form\b[^>]*action="[^"]*{action_suffix}"[^>]*>.*?</form>)', page, re.S)
    assert match is not None, action_suffix
    return match.group(1)


def test_acceptance_renders_one_send_form_addressed_to_sam(client_factory: ClientFactory) -> None:
    stub, _transport, port, client = _fresh(client_factory)
    episode = fixture_digest(11)
    term_cid = fixture_digest(12)
    stub.push_event(
        "notice.acceptance",
        operation_id=_MISSING_OPERATION,
        episode_id=episode,
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={},
    )
    stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={
            "state": "OPEN",
            "hold_id": "h1",
            "term_cid": term_cid,
            "locked_amount": "500402792",
            "locked_amount_display": "500.402792 KNC",
        },
    )
    # The ledger has reported the open hold, but no checkpoint has checked it.
    stub._events[-1]["verification"].update(verified=False, checkpoint_seq=None)
    port._poll_once()
    page = client.get("/stays").text
    assert page.count("Send through node sealed delivery") == 1
    form = _form_block(page, "/access")
    assert 'name="recipient_authority_id" value="sam"' in form
    assert f'name="episode_id" value="{episode}"' in form
    assert 'name="valid_not_before" value=""' in form
    assert 'name="valid_expires_at" value=""' in form
    assert "ledger-sequencer" not in form


def test_confirmed_sealed_send_is_acknowledged_on_both_responses(client_factory: ClientFactory) -> None:
    _stub, _transport, _port, client, listing = _published(client_factory)
    token = csrf_token(client, "/listings")
    payload = {
        "csrf_token": token,
        "operation_key": "access-key",
        "recipient_authority_id": "sam",
        "term_cid": listing.term_cid,
        "episode_id": fixture_digest(14),
        "access_code": "2468",
        "valid_not_before": "",
        "valid_expires_at": "",
    }
    full = client.post("/stays/access-1/access", data=payload, headers={"Origin": PUBLIC_ORIGIN})
    fragment = client.post(
        "/stays/access-1/access",
        data=payload,
        headers={"Origin": PUBLIC_ORIGIN, "HX-Request": "true"},
    )
    for response in (full, fragment):
        assert response.status_code == 200
        text = response.text
        assert "Sealed delivery acknowledged" in text
        acknowledged = "sam's node accepted the sealed envelope"
        assert acknowledged in text or "sam&#39;s node accepted the sealed envelope" in text
        assert "static, not person-bound" in text
        assert "CONFIRMED" in text and "ALLOW" in text and "·" in text
        assert "2468" not in text


def test_request_observation_renders_one_cosign_form(client_factory: ClientFactory) -> None:
    stub, transport, port, client, listing = _published(client_factory)
    episode = fixture_digest(15)
    stub.push_event(
        "request.observation",
        episode_id=episode,
        term_cid=listing.term_cid,
        sender_authority_id="sam",
        payload={
            "term_cid": listing.term_cid,
            "slot": "openstay:checkout_v1",
            "statement_digest": fixture_digest(16),
        },
    )
    port._poll_once()
    page = client.get("/stays").text
    assert page.count("Draft observation co-signature") == 1
    assert "Observation request received" in page
    form = _form_block(page, "/observation")
    assert 'name="recipient_authority_id" value="sam"' in form
    assert f'name="episode_id" value="{episode}"' in form
    token = csrf_token(client)
    submitted = client.post(
        "/stays/observe-1/observation",
        data={
            "csrf_token": token,
            "operation_key": "observe-key",
            "episode_id": episode,
            "observation_slot": "openstay:checkout_v1",
            "observation_summary": "Stay ended; no damage observed.",
            "recipient_authority_id": "sam",
            "app_schema_cid": "unused-by-the-real-gate",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert submitted.status_code == 200
    body = _drafts(transport, "OBSERVE")[-1]
    assert body["purpose"] == "action:observe"
    assert body["proposed_params"]["app_terms"] is None
    assert "End-of-stay observation co-signature recorded" in submitted.text


def test_release_form_appears_once_the_stay_hold_is_settled(client_factory: ClientFactory) -> None:
    stub, transport, port, client, listing = _published(client_factory)
    term_cid = listing.term_cid or ""
    episode = fixture_digest(17)
    stub.push_event(
        "notice.acceptance",
        operation_id=_MISSING_OPERATION,
        episode_id=episode,
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={},
    )
    stub._note_parties(term_cid, payer="sam", payee="alex")
    stub._holds = [_hold("h1", term_cid, "OPEN", "400000000"), _hold("h2", term_cid, "OPEN", "100000000")]
    port._poll_once()
    waiting = client.get("/stays").text
    assert waiting.count("Draft refundable-hold release") == 0
    assert "The stay hold is not settled yet" in waiting

    stub._holds = [_hold("h1", term_cid, "SETTLED", "400000000"), _hold("h2", term_cid, "OPEN", "100000000")]
    ready = client.get("/stays").text
    assert ready.count("Draft refundable-hold release") == 1
    form = _form_block(ready, "/release")
    assert 'name="recipient_authority_id" value="sam"' in form
    assert "hold_id" not in form
    token = csrf_token(client)
    released = client.post(
        "/stays/refundable/release",
        data={
            "csrf_token": token,
            "operation_key": "release-key",
            "episode_id": episode,
            "recipient_authority_id": "sam",
            "hold_id": "h2",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert released.status_code == 200
    body = _drafts(transport, "HOLD_RELEASE")[-1]
    assert body["recipient_authority_id"] == "sam"
    assert body["purpose"] == "app:draft"
    assert body["proposed_params"]["app_terms"] is None
    assert "Refundable hold returned to sam" in released.text


def test_observe_and_hold_release_bodies_have_null_app_terms(client_factory: ClientFactory) -> None:
    stub, transport, _port, client, listing = _published(client_factory)
    stub._note_parties(listing.term_cid or "", payer="sam", payee="alex")
    token = csrf_token(client, "/listings")
    observed = client.post(
        "/stays/observe-1/observation",
        data={
            "csrf_token": token,
            "operation_key": "observe-key",
            "episode_id": fixture_digest(18),
            "app_schema_cid": "fixture:app-schema:openstay-act1:v1",
            "observation_slot": "openstay:checkout_v1",
            "observation_summary": "Stay ended; no damage observed.",
            "recipient_authority_id": "sam",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    released = client.post(
        "/stays/refundable/release",
        data={
            "csrf_token": token,
            "operation_key": "release-key",
            "episode_id": fixture_digest(19),
            "hold_id": "h2",
            "recipient_authority_id": "sam",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert observed.status_code == 200
    assert released.status_code == 200
    observe = _drafts(transport, "OBSERVE")[-1]
    release = _drafts(transport, "HOLD_RELEASE")[-1]
    assert observe["purpose"] == "action:observe"
    assert observe["proposed_params"]["app_terms"] is None
    assert release["purpose"] == "app:draft"
    assert release["proposed_params"]["app_terms"] is None


def test_write_timeout_says_outcome_unknown(client_factory: ClientFactory) -> None:
    stub = build_act1_provider_stub_node(start_mode="fresh")
    port = SdkHostDataPort("http://alex-node:7100", stub.token, transport=TimeoutTransport(stub))
    assert port._client._http.timeout.read == 5.0  # type: ignore[attr-defined]
    assert port._writer._http.timeout.connect == 5.0  # type: ignore[attr-defined]
    assert port._writer._http.timeout.read == 30.0  # type: ignore[attr-defined]
    client = client_factory(port=port)
    token = csrf_token(client, "/listings")
    response = client.post(
        "/stays/access-1/access",
        data={
            "csrf_token": token,
            "operation_key": "access-key",
            "recipient_authority_id": "sam",
            "term_cid": fixture_digest(21),
            "access_code": "2468",
        },
        headers={"Origin": PUBLIC_ORIGIN},
    )
    assert response.status_code == 200
    assert "Outcome unknown: check the operation" in response.text
    assert 'href="/stays"' in response.text
    assert response.status_code != 503
    assert "Node unreachable" not in response.text


def test_denied_and_unknown_sealed_notices_use_words(client_factory: ClientFactory) -> None:
    denied = Operation(
        operation_id="op-sealed-denied",
        stage=OperationStage.DENIED,
        decision=Decision.DENY,
        sub_state=None,
        reason_codes=("TERMS_NOT_PINNED",),
        original_operation_id="op-sealed-denied",
        action_intent_digest=None,
        term_cid=None,
        exposure=None,
        receipts=(),
        next_poll_ms=None,
    )
    unknown = Operation(
        operation_id="op-sealed-unknown",
        stage=OperationStage.UNKNOWN,
        decision=Decision.INDETERMINATE,
        sub_state="PENDING",
        reason_codes=(),
        original_operation_id="op-sealed-unknown",
        action_intent_digest=None,
        term_cid=None,
        exposure=None,
        receipts=(),
        next_poll_ms=None,
    )

    class ScriptedSeal(InMemoryHostDataPort):
        def __init__(self, operation: Operation) -> None:
            super().__init__(FixtureState.HOLD_CONFIRMED)
            self._scripted = operation

        def seal_delivery(self, request: SealedDeliveryRequest, *, operation_key: str) -> Operation:
            self.sealed_requests.append((request, operation_key))
            return self._scripted

    for operation, expected in (
        (denied, "Sam&#39;s payment is not final on the ledger yet"),
        (unknown, "Not acknowledged yet; checking"),
    ):
        client = client_factory(port=ScriptedSeal(operation))
        response = client.post(
            "/stays/access-1/access",
            data={
                "csrf_token": csrf_token(client),
                "operation_key": "access-key",
                "recipient_authority_id": "sam",
                "term_cid": "fixture:terms:act1:r1",
                "access_code": "2468",
            },
            headers={"Origin": PUBLIC_ORIGIN, "HX-Request": "true"},
        )
        assert response.status_code == 200
        assert expected in response.text
        assert f"{operation.stage}" in response.text
        assert f"{operation.decision}" in response.text


def test_healthz_answers_while_a_page_waits_on_the_node() -> None:
    """A node read on one request must not freeze the process-wide health check.

    The deadline is waited on a thread outside the app loop. A synchronous port
    call inside an async route holds that loop, so the health check misses the
    deadline until the route yields.
    """
    port = BlockingListing()
    app = create_app(port, public_origin=PUBLIC_ORIGIN)
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()

    async def scenario() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_ORIGIN) as client:
            page = asyncio.create_task(client.get("/listings"))
            await asyncio.sleep(0.05)
            health = await client.get("/healthz")
            port.release.set()
            await page
            return health

    future = asyncio.run_coroutine_threadsafe(scenario(), loop)
    try:
        health = future.result(timeout=1.5)
    finally:
        port.release.set()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=2)
    assert health.status_code == 200
    assert health.json()["application"] == "openstay_host"
