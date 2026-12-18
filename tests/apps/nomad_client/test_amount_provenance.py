"""Ruling 17 amount provenance, empty-node, and fixture identifier tests."""

from __future__ import annotations

import ast
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from nomad_client import InMemoryNomadPort, SdkNomadPort, create_app
from wwaa_app_sdk import AgentClient, load_openapi_snapshot

from tests.apps.nomad_client.conftest import ALL_GET_ROUTES, ALL_SCENARIOS, make_client
from tests.apps.nomad_client.test_sdk_node_mode import _node_client, _submit
from tests.stubnode import StubNode, act1, build_act1_stub_node

pytestmark = pytest.mark.apps

AMOUNT_TEXT = re.compile(r"(?<![A-Za-z0-9_.])[0-9]+\.[0-9]{6}(?: KNC)?(?![A-Za-z0-9_])")
HOLD_ID = re.compile(r"[a-z0-9][a-z0-9._:-]{0,127}\Z")


class AmountPageParser(HTMLParser):
    """Collect marked amount elements and all text outside them."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.markers: list[dict[str, Any]] = []
        self.outside_text: list[str] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if "data-wwaa-amount" not in values:
            return
        assert self._current is None, "amount marker elements must not nest"
        self._current = {
            "tag": tag,
            "display": values["data-wwaa-amount"],
            "route": values.get("data-wwaa-node-route"),
            "pointer": values.get("data-wwaa-node-pointer"),
            "text": [],
        }
        self.markers.append(self._current)

    def handle_data(self, data: str) -> None:
        if self._current is None:
            self.outside_text.append(data)
        else:
            self._current["text"].append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._current is not None and self._current["tag"] == tag:
            self._current = None


def _parse_page(response: httpx.Response) -> AmountPageParser:
    assert response.status_code in {200, 286}
    parser = AmountPageParser()
    parser.feed(response.text)
    for marker in parser.markers:
        assert "".join(marker["text"]) == marker["display"]
        assert marker["route"], marker
        assert marker["pointer"], marker
    assert AMOUNT_TEXT.search("".join(parser.outside_text)) is None
    return parser


def _resolve_pointer(body: Any, pointer: str) -> Any:
    current = body
    assert pointer.startswith("/")
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        current = current[int(part)] if isinstance(current, list) else current[part]
    return current


def _concrete_route_in_snapshot(snapshot: dict[str, Any], method: str, path: str) -> bool:
    """Match a concrete path the way the stack probe matches committed templates.

    ``{param}`` becomes ``[^/]+``, the same substitution as
    ``tools/stack_probe/contracts.concrete_route_exists``.
    """
    concrete = path.split("?", 1)[0]
    for template, operations in (snapshot.get("paths") or {}).items():
        if method.lower() not in operations:
            continue
        pattern = "^" + re.sub(r"\{[^/]+\}", "[^/]+", template) + "$"
        if re.match(pattern, concrete):
            return True
    return False


_TERMS_CONCRETE = re.compile(r"^/agent/v1/terms/([^/]+)$")


def _node_response(client: AgentClient, route: str) -> Any:
    method, path = route.split(" ", 1)
    terms = _TERMS_CONCRETE.fullmatch(path)
    if (method, path) == ("GET", "/agent/v1/principal"):
        response = client.get_principal()
    elif (method, path) == ("GET", "/agent/v1/balances"):
        response = client.get_balances()
    elif (method, path) == ("GET", "/agent/v1/holds"):
        response = client.list_holds()
    elif method == "GET" and terms is not None and "{" not in terms.group(1):
        response = client.get_terms(terms.group(1))
    elif (method, path) == ("GET", "/agent/v1/events"):
        response = client.get_events(wait_ms=0)
    else:
        raise AssertionError(f"no recorded stub response mapping for {route}")
    return response.model_dump(mode="json")


def _act1_amount_pages() -> tuple[dict[str, httpx.Response], dict[str, dict[str, Any]]]:
    pages: dict[str, httpx.Response] = {}
    history: dict[str, dict[str, Any]] = {}
    with _node_client() as (client, _, stub, _):
        with AgentClient("http://sam-node:7100", stub.token, transport=stub.transport()) as node:
            def capture(name: str, page: httpx.Response) -> None:
                pages[name] = page
                parsed = AmountPageParser()
                parsed.feed(page.text)
                routes = [
                    "GET /agent/v1/principal",
                    "GET /agent/v1/balances",
                    "GET /agent/v1/holds",
                    "GET /agent/v1/events",
                ]
                for marker in parsed.markers:
                    route = marker["route"]
                    if isinstance(route, str) and "{" not in route and route not in routes:
                        routes.append(route)
                history[name] = {route: _node_response(node, route) for route in routes}

            capture("welcome", client.get("/"))
            capture("mandate", client.get("/mandate"))
            capture("import", client.get("/import"))
            capture("dispute", client.get("/stay/dispute"))
            capture(
                "search",
                _submit(
                    client,
                    "/search",
                    "/search",
                    {
                        "region_coarse": "metro:central",
                        "check_in": "2026-12-18",
                        "check_out": "2026-12-21",
                    },
                ),
            )
            capture("quote", client.get("/quote/offer-alex-flat-1"))
            capture(
                "booking",
                _submit(
                    client,
                    "/quote/offer-alex-flat-1",
                    "/book/offer-alex-flat-1",
                    {"term_cid": act1.ACT1_TERM_CID},
                ),
            )
            stay = client.get("/stay")
            capture("stay-unknown", stay)
            match = re.search(r'action="/operations/([^/]+)/reconcile"', stay.text)
            assert match is not None
            capture(
                "stay",
                _submit(client, "/stay", f"/operations/{match.group(1)}/reconcile"),
            )
            capture("checkout", client.get("/stay/checkout"))
            capture("access", client.get("/stay/access"))
            capture("checkout-settled", _submit(client, "/stay/checkout", "/stay/checkout"))
            capture("receipt", client.get("/stay/receipt"))
            capture(
                "import-post",
                _submit(client, "/import", "/import", {"bundle_text": "opaque active state"}),
            )
    return pages, history


def test_node_amount_markers_resolve_to_stub_and_cover_all_amount_text() -> None:
    """Every marked string resolves through its route and pointer in the stub body."""
    pages, history = _act1_amount_pages()
    expected_counts = {
        "welcome": 2,
        "mandate": 6,
        "import": 0,
        "dispute": 0,
        "search": 3,
        "quote": 3,
        "booking": 3,
        "stay-unknown": 0,
        "stay": 1,
        "checkout": 2,
        "access": 0,
        "checkout-settled": 2,
        "receipt": 9,
        "import-post": 10,
    }
    snapshot = load_openapi_snapshot()
    for page_name, page in pages.items():
        parser = _parse_page(page)
        assert len(parser.markers) == expected_counts[page_name], page_name
        for marker in parser.markers:
            route = marker["route"]
            assert "{" not in route, route
            method, path = route.split(" ", 1)
            assert _concrete_route_in_snapshot(snapshot, method, path), route
            body = history[page_name][route]
            assert _resolve_pointer(body, marker["pointer"]) == marker["display"]


def test_receipt_uses_event_display_twins_for_all_settlement_figures() -> None:
    """Payee, returned, demurrage, rebate and net cost resolve in GET events."""
    pages, history = _act1_amount_pages()
    parser = _parse_page(pages["receipt"])
    assert [marker["display"] for marker in parser.markers] == [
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
    for marker in parser.markers[1:]:
        assert marker["route"] == "GET /agent/v1/events"
        body = history["receipt"][marker["route"]]
        assert _resolve_pointer(body, marker["pointer"]) == marker["display"]


def test_sample_pages_wrap_every_amount_without_unmarked_amount_text() -> None:
    """The built-in sample screens obey the same one-element amount contract."""
    for scenario in ALL_SCENARIOS:
        client, _ = make_client(scenario)
        for route in ALL_GET_ROUTES:
            _parse_page(client.get(route))


def test_amount_formatting_helpers_and_template_filters_are_gone() -> None:
    """Nomad keeps text safety helpers only and has no amount display filters."""
    package = Path(__file__).resolve().parents[3] / "apps" / "nomad_client" / "nomad_client"
    formatting = ast.parse((package / "formatting.py").read_text(encoding="utf-8"))
    functions = {node.name for node in formatting.body if isinstance(node, ast.FunctionDef)}
    assert functions == {"shorten_digest", "cap_untrusted_text"}
    for template in (package / "templates").rglob("*.html"):
        source = template.read_text(encoding="utf-8")
        assert "| knc" not in source
        assert "format_micro" not in source


class EmptyPrincipalTransport(httpx.BaseTransport):
    """Serve the stub's valid empty-mandate/empty-budget principal state."""

    def __init__(self, stub: StubNode) -> None:
        self.stub = stub

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self.stub.transport().handle_request(request)
        if request.method == "GET" and request.url.path == "/agent/v1/principal":
            body = response.json()
            body["mandates"] = []
            body["budgets"] = []
            return httpx.Response(200, json=body, headers={"Content-Type": "application/json"})
        return response


def test_fresh_node_without_mandate_or_budget_renders_welcome_and_import() -> None:
    """A normal fresh node renders empty states instead of failing with HTTP 500."""
    stub = build_act1_stub_node()
    port = SdkNomadPort(
        node_url="http://sam-node:7100",
        app_token=stub.token,
        transport=EmptyPrincipalTransport(stub),
    )
    with TestClient(create_app(port)) as client:
        for route in ("/", "/import"):
            response = client.get(route)
            assert response.status_code == 200
            assert "No mandate or budget reported by the node" in response.text


def test_fixture_hold_identifiers_follow_frozen_lowercase_grammar() -> None:
    """Every fixture hold reference is a wire-safe lowercase identifier."""
    for scenario in ALL_SCENARIOS:
        port = InMemoryNomadPort(scenario=scenario)
        holds = list(port.list_holds())
        stay = port.get_active_stay()
        dispute = port.get_active_dispute()
        if stay is not None and stay.hold_id is not None:
            assert HOLD_ID.fullmatch(stay.hold_id)
        if dispute is not None:
            assert HOLD_ID.fullmatch(dispute.hold_id)
        for hold in holds:
            assert HOLD_ID.fullmatch(hold.hold_id)
            if hold.dispute_id is not None:
                assert HOLD_ID.fullmatch(hold.dispute_id)
