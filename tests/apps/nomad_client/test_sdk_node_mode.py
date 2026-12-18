"""Nomad pages and SDK adapter tests against the in-process Act 1 stub node."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from nomad_client import InMemoryNomadPort, SdkNomadPort, create_app
from nomad_client.app import DEFAULT_PUBLIC_ORIGIN
from nomad_client.port import DraftIntentInput, TermsDraftInput
from wwaa_app_sdk import AgentEvent, EventVerification

from tests.apps.nomad_client.conftest import extract_csrf_and_op_key, make_client
from tests.stubnode import StubNode, StubToken, act1, build_act1_stub_node

pytestmark = pytest.mark.apps


class RecordingTransport(httpx.BaseTransport):
    """Record JSON requests and dispatch them directly to the stub transport."""

    def __init__(self, stub: StubNode) -> None:
        self.stub = stub
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.requests.append((request.method, request.url.path, body))
        return self.stub.transport().handle_request(request)


class UnreachableTransport(httpx.BaseTransport):
    """Simulate a node that cannot be reached without using a real socket."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("node offline", request=request)


def _port(stub: StubNode, recorder: RecordingTransport, token: str | None = None) -> SdkNomadPort:
    return SdkNomadPort(
        node_url="http://sam-node:7100",
        app_token=token or stub.token,
        transport=recorder,
    )


@contextmanager
def _node_client(
    *,
    lost_ack: bool = True,
) -> Iterator[tuple[TestClient, SdkNomadPort, StubNode, RecordingTransport]]:
    stub = build_act1_stub_node(simulate_lost_ack=lost_ack)
    recorder = RecordingTransport(stub)
    port = _port(stub, recorder)
    with TestClient(create_app(port)) as client:
        yield client, port, stub, recorder


def _submit(
    client: TestClient,
    page_path: str,
    submit_path: str,
    fields: dict[str, str] | None = None,
    *,
    origin: str | None = DEFAULT_PUBLIC_ORIGIN,
) -> httpx.Response:
    page = client.get(page_path)
    assert page.status_code == 200
    csrf, operation_key = extract_csrf_and_op_key(page.text)
    headers = {"Origin": origin} if origin is not None else None
    return client.post(
        submit_path,
        data={"csrf_token": csrf, "operation_key": operation_key, **(fields or {})},
        headers=headers,
    )


def _amounts(page: httpx.Response) -> list[str]:
    return re.findall(r'data-wwaa-amount="([^"]+)"', page.text)


def _draft_requests(recorder: RecordingTransport) -> list[dict[str, Any]]:
    return [
        body
        for method, path, body in recorder.requests
        if method == "POST" and path == "/agent/v1/drafts" and body is not None
    ]


def _prepare_unknown(port: SdkNomadPort) -> str:
    found = port.search_offers(
        region_coarse="metro:central",
        check_in="2026-12-18",
        check_out="2026-12-21",
        idempotency_key="setup-discovery",
    )
    outcome = port.submit_draft(
        DraftIntentInput(
            suggested_action="PAY_HOLD",
            purpose="nomad:action",
            counterparty_authority_id=act1.ACT1_ALEX_ACCOUNT,
            proposed_params={"term_cid": found.offers[0].term_cid},
        ),
        idempotency_key="setup-booking",
    )
    assert outcome.stage == "UNKNOWN"
    return outcome.operation_id


def _prepare_booked(port: SdkNomadPort) -> None:
    operation_id = _prepare_unknown(port)
    reconciled = port.reconcile_operation(operation_id, idempotency_key="setup-reconcile")
    assert reconciled.stage == "CONFIRMED"


def test_act1_guest_flow_through_pages_and_lost_ack_reconcile() -> None:
    """Mandate, discovery, quote, booking, access, checkout and receipt use the node."""
    with _node_client() as (client, port, _, recorder):
        assert port.polling

        mandate = _submit(
            client,
            "/mandate",
            "/mandate/request",
            {"max_budget_micro": act1.ACT1_MANDATE_LIMIT, "duration_days": "7"},
        )
        assert mandate.status_code == 200
        assert "MANDATE_ISSUE" in mandate.text
        assert "Review &amp; Sign on Owner Approval Console" in mandate.text

        search = _submit(
            client,
            "/search",
            "/search",
            {
                "region_coarse": "metro:central",
                "check_in": "2026-12-18",
                "check_out": "2026-12-21",
            },
        )
        assert search.status_code == 200
        assert "Sunlit Canal Flat — Central District" in search.text
        assert "ALLOW" in search.text
        assert _amounts(search) == [
            "400.000000 KNC",
            "100.000000 KNC",
            "500.391598 KNC",
        ]

        quote = client.get("/quote/offer-alex-flat-1")
        assert quote.status_code == 200
        assert act1.ACT1_TERM_CID[:16] in quote.text
        assert _amounts(quote) == [
            "400.000000 KNC",
            "100.000000 KNC",
            "500.391598 KNC",
        ]

        booking = _submit(
            client,
            "/quote/offer-alex-flat-1",
            "/book/offer-alex-flat-1",
            {"term_cid": act1.ACT1_TERM_CID},
        )
        assert booking.status_code == 200
        assert "INDETERMINATE" in booking.text
        assert "Stage: UNKNOWN" in booking.text
        assert "EFFECT_UNKNOWN" in booking.text

        stay = client.get("/stay")
        assert "UNKNOWN — DO NOT RETRY BLINDLY" in stay.text
        match = re.search(r'action="/operations/([^/]+)/reconcile"', stay.text)
        assert match is not None
        operation_id = match.group(1)
        reconciled = _submit(
            client,
            "/stay",
            f"/operations/{operation_id}/reconcile",
        )
        assert reconciled.status_code == 200
        assert f"Operation {operation_id} reconciled: CONFIRMED" in reconciled.text
        assert "CONFIRMED" in reconciled.text

        access = client.get("/stay/access")
        assert act1.ACT1_SEALED_ID in access.text
        reveal = _submit(
            client,
            "/stay/access",
            "/stay/access/reveal",
            {"sealed_id": act1.ACT1_SEALED_ID},
        )
        assert reveal.status_code == 200
        assert act1.ACT1_SEALED_PLAINTEXT["access_code"] in reveal.text
        assert "static, not person-bound" in reveal.text
        assert "no-store" in reveal.headers.get("cache-control", "")

        checkout = _submit(client, "/stay/checkout", "/stay/checkout")
        assert checkout.status_code == 200
        assert "Stage: SETTLED" in checkout.text

        receipt = client.get("/stay/receipt")
        assert receipt.status_code == 200
        assert act1.ACT1_RECEIPT_DIGEST[:16] in receipt.text
        assert "COMPLETE_FOR_DECLARED_CLOSURE" in receipt.text
        assert _amounts(receipt) == [
            "500.391598 KNC",
            "400.000000 KNC",
            "100.033558 KNC",
            "400.179054 KNC",
            "400.000000 KNC",
            "0.134292 KNC",
            "0.178986 KNC",
            "0.044762 KNC",
            "100.033558 KNC",
        ]

        drafts = _draft_requests(recorder)
        assert [item["action_kind"] for item in drafts].count("PAY_HOLD") == 1
        assert all(
            item["proposed_params"]["app_terms"]["app_schema_cid"] == act1.ACT1_APP_SCHEMA_CID
            for item in drafts
        )
        assert any(
            method == "POST" and path == "/agent/v1/app-schemas"
            for method, path, _ in recorder.requests
        )
        reconcile_paths = [
            path
            for method, path, _ in recorder.requests
            if method == "POST" and path.endswith("/reconcile")
        ]
        assert reconcile_paths == [f"/agent/v1/operations/{operation_id}/reconcile"]
    assert not port.polling


def test_no_domain_vocabulary_leaks_outside_app_terms() -> None:
    """Recorded protocol fields stay generic; rental data is opaque app data."""
    with _node_client() as (client, port, _, recorder):
        _submit(
            client,
            "/mandate",
            "/mandate/request",
            {"max_budget_micro": act1.ACT1_MANDATE_LIMIT, "duration_days": "7"},
        )
        _submit(
            client,
            "/search",
            "/search",
            {
                "region_coarse": "metro:central",
                "check_in": "2026-12-18",
                "check_out": "2026-12-21",
            },
        )
        _submit(
            client,
            "/quote/offer-alex-flat-1",
            "/book/offer-alex-flat-1",
            {"term_cid": act1.ACT1_TERM_CID},
        )
        port.create_terms_draft(
            TermsDraftInput(
                protocol_terms=act1.ACT1_DEFAULT_PROTOCOL_TERMS,
                app_schema_cid=act1.ACT1_APP_SCHEMA_CID,
                app_terms=act1.ACT1_DEFAULT_APP_TERMS["body"],
            ),
            idempotency_key="terms-vocabulary-check",
        )

    forbidden = (
        "openstay",
        "listing",
        "region_coarse",
        "check_in",
        "check_out",
        "booking",
        "checkout",
        "access_code",
    )

    def without_opaque_data(value: Any, key: str = "") -> Any:
        if key in {"app_terms", "schema_document"}:
            return None
        if isinstance(value, dict):
            return {k: without_opaque_data(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [without_opaque_data(item) for item in value]
        return value

    for _, _, body in recorder.requests:
        protocol_visible = json.dumps(without_opaque_data(body)).lower()
        for word in forbidden:
            assert word not in protocol_visible


def test_banner_and_attached_node_in_standalone_and_sdk_modes() -> None:
    """Sample mode is explicit; node mode names the node and never shows the banner."""
    sample, _ = make_client("pre_import")
    sample_page = sample.get("/")
    assert "Standalone sample data" in sample_page.text

    with _node_client() as (client, _, _, _):
        page = client.get("/")
        assert page.status_code == 200
        assert "Standalone sample data" not in page.text
        assert "Attached to node sam-node" in page.text


@pytest.mark.parametrize(
    ("token", "expected_status"),
    [("wrong-token", 401), ("no-read", 403)],
)
def test_node_auth_errors_are_explicit_and_retryable(token: str, expected_status: int) -> None:
    """401 and 403 produce an error page, never a sample-data fallback."""
    tokens = [StubToken(token="no-read", app_id="nomad-test", capabilities=())]
    stub = StubNode(tokens=tokens)
    recorder = RecordingTransport(stub)
    port = _port(stub, recorder, token=token)
    with TestClient(create_app(port)) as client:
        page = client.get("/")
    assert page.status_code == expected_status
    assert f"Node authentication failed (HTTP {expected_status})" in page.text
    assert "Retry node connection" in page.text
    assert "Standalone sample data" not in page.text
    assert "Sunlit Canal Flat" not in page.text


def test_unreachable_node_is_explicit_and_retryable() -> None:
    """A transport failure returns a plain node error with a retry link."""
    port = SdkNomadPort(
        node_url="http://sam-node:7100",
        app_token="stub-token-full",
        transport=UnreachableTransport(),
    )
    with TestClient(create_app(port)) as client:
        page = client.get("/")
    assert page.status_code == 503
    assert "Node unreachable" in page.text
    assert "Retry node connection" in page.text
    assert "Standalone sample data" not in page.text


def test_event_display_twin_preserves_exact_pointer() -> None:
    """An event amount uses the supplied display verbatim at its indexed pointer."""
    event = AgentEvent(
        seq="4",
        event_id="evt-display",
        kind="hold.updated",
        payload={
            "state": "SETTLED",
            "demurrage": "134292",
            "demurrage_display": "0.134292 KNC",
        },
        verification=EventVerification(verified=True),
    )
    port = SdkNomadPort(node_url="http://sam-node:7100", app_token="unused")
    amount = port._event_amount(event, 3, "demurrage")
    assert amount is not None
    assert amount.display == "0.134292 KNC"
    assert amount.node_route == "GET /agent/v1/events"
    assert amount.node_pointer == "/events/3/payload/demurrage_display"
    asyncio.run(port.stop())


def test_background_poll_answers_requests_without_auto_accepting() -> None:
    """Request replies carry in_reply_to; a payment request is never auto-accepted."""
    stub = build_act1_stub_node()
    recorder = RecordingTransport(stub)
    port = _port(stub, recorder)
    stub._append_event(
        "request.observation",
        episode_id=act1.ACT1_OFFER_EPISODE_DIGEST,
        payload={"action_kind": "OBSERVE"},
    )
    missed = stub._append_event(
        "request.quote",
        episode_id=act1.ACT1_QUOTE_EPISODE_DIGEST,
        payload={"action_kind": "PAY_HOLD"},
    )
    missed["deadline"] = "0"
    port.poll_pending_events()
    drafts = _draft_requests(recorder)
    assert len(drafts) == 1
    assert drafts[0]["action_kind"] == "OBSERVE"
    assert drafts[0]["proposed_params"]["in_reply_to"] == act1.ACT1_OFFER_EPISODE_DIGEST
    asyncio.run(port.stop())


@pytest.mark.parametrize(
    "case",
    [
        "import",
        "operation-reconcile",
        "access-reseal",
        "access-reveal",
        "checkout",
        "dispute-accept",
        "mandate-request",
        "search",
    ],
)
@pytest.mark.parametrize(
    ("origin", "expected_status"),
    [
        (DEFAULT_PUBLIC_ORIGIN, 200),
        ("null", 403),
        ("http://testserver", 403),
    ],
)
def test_node_mode_forms_enforce_origin_and_csrf(
    case: str,
    origin: str,
    expected_status: int,
) -> None:
    """The complete form-origin matrix also runs against the SDK adapter."""
    with _node_client() as (client, port, _, _):
        page_path = f"/{case}"
        submit_path = page_path
        fields: dict[str, str] = {}
        if case == "import":
            page_path = "/import"
            fields["bundle_text"] = "opaque active state"
        elif case == "operation-reconcile":
            operation_id = _prepare_unknown(port)
            page_path = "/stay"
            submit_path = f"/operations/{operation_id}/reconcile"
        elif case in {"access-reseal", "access-reveal", "checkout", "dispute-accept"}:
            _prepare_booked(port)
            if case == "access-reseal":
                page_path = "/stay/access"
                submit_path = "/stay/access/reseal"
            elif case == "access-reveal":
                page_path = "/stay/access"
                submit_path = "/stay/access/reveal"
                fields["sealed_id"] = act1.ACT1_SEALED_ID
            elif case == "checkout":
                page_path = submit_path = "/stay/checkout"
            else:
                page_path = "/stay/access"
                submit_path = "/stay/dispute/accept"
                fields = {
                    "dispute_id": "node-dispute",
                    "term_cid": act1.ACT1_TERM_CID,
                    "hold_id": act1.ACT1_HOLD_PRIMARY_ID,
                }
        elif case == "mandate-request":
            page_path = "/mandate"
            submit_path = "/mandate/request"
            fields = {"max_budget_micro": act1.ACT1_MANDATE_LIMIT, "duration_days": "7"}
        elif case == "search":
            page_path = submit_path = "/search"
            fields = {
                "region_coarse": "metro:central",
                "check_in": "2026-12-18",
                "check_out": "2026-12-21",
            }
        response = _submit(client, page_path, submit_path, fields, origin=origin)
        assert response.status_code == expected_status
        assert response.headers["referrer-policy"] == "same-origin"


def test_sdk_bundle_import_screen_uses_only_node_report() -> None:
    """The import page shows API v1 status/report fields without fixture-only claims."""
    with _node_client() as (client, _, _, _):
        response = _submit(
            client,
            "/import",
            "/import",
            {"bundle_text": "opaque active state"},
        )
        assert response.status_code == 200
        assert "IMPORTED" in response.text
        assert "Items verified" in response.text
        assert "Manifest digest" in response.text
        assert "Writer fence" in response.text
        assert "nomad-verify2 (stdlib verify-only)" not in response.text
        assert _amounts(response) == [
            "600.000000 KNC",
            "0.000000 KNC",
            "0.000000 KNC",
            "600.000000 KNC",
        ]

        resumed = client.get("/import")
        assert resumed.status_code == 200
        assert "IMPORTED" in resumed.text
        assert "Items verified" in resumed.text


def test_node_dispute_projection_is_available() -> None:
    """Structured dispute events carry the disputed display amount and provenance."""
    stub = build_act1_stub_node()
    recorder = RecordingTransport(stub)
    port = _port(stub, recorder)
    stub.push_event(
        "notice.dispute",
        operation_id="op-act1-dispute",
        term_cid=act1.ACT1_TERM_CID,
        dispute={
            "case_id": "dispute-act1",
            "hold_id": act1.ACT1_HOLD_PRIMARY_ID,
            "state": "OPEN",
            "asset_id": act1.FIXTURE_ASSET_ID,
            "exponent": act1.FIXTURE_ASSET_EXPONENT,
            "deadline_epoch": "168",
            "disputed_amount": "50000000",
            "disputed_amount_display": "50.000000 KNC",
            "alleged_rule": "openstay:heating",
            "disposition_digest": None,
        },
    )
    dispute = port.get_active_dispute()
    assert dispute is not None
    assert dispute.dispute_id == "dispute-act1"
    assert dispute.frozen_slice_micro.display == "50.000000 KNC"
    assert dispute.frozen_slice_micro.node_pointer == "/events/0/dispute/disputed_amount_display"
    asyncio.run(port.stop())


def test_latest_bundle_import_resumes_after_adapter_restart() -> None:
    """Document the frozen API's missing latest-bundle lookup for process resume."""
    stub = build_act1_stub_node()
    recorder = RecordingTransport(stub)
    first = _port(stub, recorder)
    imported = first.submit_bundle_import("opaque", idempotency_key="import-before-restart")
    first_id = imported.bundle_id
    asyncio.run(first.stop())

    second = _port(stub, recorder)
    resumed = second.get_latest_bundle_import()
    assert resumed is not None
    assert resumed.bundle_id == first_id
    asyncio.run(second.stop())


def test_runtime_token_file_selection_and_standalone_default(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Environment selects node mode by token file, or sample mode with no node URL."""
    monkeypatch.delenv("WWAA_NODE_URL", raising=False)
    monkeypatch.delenv("WWAA_APP_TOKEN", raising=False)
    monkeypatch.delenv("WWAA_APP_TOKEN_FILE", raising=False)
    monkeypatch.delenv("WWAA_DEMO_MODE", raising=False)
    from nomad_client.__main__ import build_runtime_port

    assert isinstance(build_runtime_port(), InMemoryNomadPort)

    token_file = tmp_path / "app-token"
    token_file.write_text("stub-token-full\n", encoding="utf-8")
    monkeypatch.setenv("WWAA_NODE_URL", "http://sam-node:7100")
    monkeypatch.setenv("WWAA_APP_TOKEN_FILE", str(token_file))
    selected = build_runtime_port()
    assert isinstance(selected, SdkNomadPort)
    asyncio.run(selected.stop())
