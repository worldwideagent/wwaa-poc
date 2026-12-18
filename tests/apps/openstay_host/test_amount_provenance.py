"""Every displayed amount is verbatim node text with resolvable provenance."""

import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
from conftest import ClientFactory
from openstay_host.models import DraftIntent
from openstay_host.sdk_adapter import SdkHostDataPort
from test_sdk_adapter import RecordingTransport, create_unknown_operation, make_rig

from tests.stubnode import act1, build_act1_provider_stub_node

AMOUNT_TEXT = re.compile(r"(?<![\w.])\d+\.\d{6}(?:\s+[A-Z][A-Z0-9]{1,15})?(?![\w.])")


class AmountParser(HTMLParser):
    """Collect marked amount elements and reject amount-like text elsewhere."""

    def __init__(self) -> None:
        super().__init__()
        self.amounts: list[dict[str, str]] = []
        self.unmarked_text: list[str] = []
        self._current: dict[str, str] | None = None
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if "data-wwaa-amount" not in attributes:
            return
        assert self._current is None, "amount elements must not nest"
        self._current = {
            "tag": tag,
            "amount": attributes["data-wwaa-amount"] or "",
            "route": attributes.get("data-wwaa-node-route") or "",
            "pointer": attributes.get("data-wwaa-node-pointer") or "",
        }
        self._parts = []

    def handle_data(self, data: str) -> None:
        if self._current is None:
            self.unmarked_text.append(data)
        else:
            self._parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._current is None or tag != self._current["tag"]:
            return
        self._current["text"] = "".join(self._parts).strip()
        self.amounts.append(self._current)
        self._current = None
        self._parts = []


def resolve_pointer(document: Any, pointer: str) -> Any:
    value = document
    if pointer == "":
        return value
    assert pointer.startswith("/")
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def assert_provenance(response: httpx.Response, stub) -> int:
    parser = AmountParser()
    parser.feed(response.text)
    assert parser.amounts, "expected at least one marked amount"
    for data in parser.unmarked_text:
        assert AMOUNT_TEXT.search(data) is None, data

    with httpx.Client(
        base_url="http://stub-node",
        transport=stub.transport(),
        headers={"Authorization": f"Bearer {stub.token}"},
    ) as client:
        responses: dict[str, Any] = {}
        for element in parser.amounts:
            method, path = element["route"].split(" ", 1)
            assert stub.validator.match(method, path) is not None, element
            if element["route"] not in responses:
                node_response = client.request(method, path)
                assert node_response.status_code == 200, element
                responses[element["route"]] = node_response.json()
            actual = resolve_pointer(responses[element["route"]], element["pointer"])
            assert actual == element["amount"], element
            assert element["text"] == element["amount"], element
    return len(parser.amounts)


def provider_rig(client_factory: ClientFactory):
    stub = build_act1_provider_stub_node()
    transport = RecordingTransport(stub)
    port = SdkHostDataPort("http://alex-node:7100", stub.token, transport=transport)
    client = client_factory(port=port)
    return stub, port, client


def test_listing_amounts_have_verbatim_node_provenance(client_factory: ClientFactory) -> None:
    stub, _, client = provider_rig(client_factory)
    response = client.get("/listings")
    assert response.status_code == 200
    assert assert_provenance(response, stub) == 4


def test_feed_amounts_have_verbatim_node_provenance(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    unknown = create_unknown_operation(rig.stub)
    assert unknown.stage.value == "UNKNOWN"
    rig.port._poll_once()
    response = rig.client.get("/stays")
    assert response.status_code == 200
    assert assert_provenance(response, rig.stub) == 1


def test_earnings_amounts_have_verbatim_node_provenance(client_factory: ClientFactory) -> None:
    stub, port, client = provider_rig(client_factory)
    listing = port.get_listing()
    operation = port.submit_draft(
        DraftIntent(
            action_kind="OBSERVE",
            term_cid=listing.term_cid or "",
            in_reply_to=None,
            app_terms=listing.terms_draft.app_terms,
            recipient_authority_id="acct-sam",
            expires_at="168",
        ),
        operation_key="0123456789abcdef0123456789",
    )
    assert operation.stage.value == "SETTLED"
    port._poll_once()
    response = client.get("/earnings")
    assert response.status_code == 200
    assert "Display string not supplied by node" not in response.text
    assert "0.134292 KNC" in response.text
    assert assert_provenance(response, stub) == 8


def test_acceptance_and_hold_figures_have_verbatim_event_provenance(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory, provider=True)
    listing = rig.port.get_listing()
    rig.port.submit_draft(
        DraftIntent(
            action_kind="QUOTE_OFFER",
            term_cid=listing.term_cid or act1.ACT1_TERM_CID,
            in_reply_to=act1.ACT1_QUOTE_REQUEST_EPISODE_DIGEST,
            app_terms=listing.terms_draft.app_terms,
            recipient_authority_id=act1.ACT1_SAM_ACCOUNT,
            expires_at="168",
        ),
        operation_key="0123456789abcdef0123456789",
    )
    rig.port._poll_once()
    response = rig.client.get("/stays")
    assert response.status_code == 200
    assert assert_provenance(response, rig.stub) == 3
    parser = AmountParser()
    parser.feed(response.text)
    assert [(element["amount"], element["pointer"]) for element in parser.amounts] == [
        ("500.391598 KNC", "/events/2/payload/max_total_display"),
        ("400.000000 KNC", "/events/3/payload/principal_amount_display"),
        ("400.313278 KNC", "/events/3/payload/locked_amount_display"),
    ]
    assert {element["route"] for element in parser.amounts} == {"GET /agent/v1/events"}


def test_release_figures_have_verbatim_event_provenance(client_factory: ClientFactory) -> None:
    stub, port, client = provider_rig(client_factory)
    listing = port.get_listing()
    for action, key in (("OBSERVE", "0123456789abcdef0123456789"), ("HOLD_RELEASE", "abcdef0123456789abcdef012345")):
        operation = port.submit_draft(
            DraftIntent(
                action_kind=action,
                term_cid=listing.term_cid or act1.ACT1_TERM_CID,
                in_reply_to=None,
                app_terms=listing.terms_draft.app_terms,
                recipient_authority_id=act1.ACT1_SAM_ACCOUNT,
                expires_at="168",
            ),
            operation_key=key,
        )
        assert operation.stage.value == "SETTLED"
    port._poll_once()
    response = client.get("/earnings")
    assert response.status_code == 200
    assert "100.033558 KNC" in response.text
    assert "400.179054 KNC" in response.text
    assert "Bond lien released" in response.text
    assert "Carry returned to guest" in response.text
    assert "Carry rebate" not in response.text
    assert "Display string not supplied by node" not in response.text
    assert assert_provenance(response, stub) == 11


def test_no_amount_formatting_or_arithmetic_helper_remains() -> None:
    root = Path("apps/openstay_host/openstay_host")
    assert not (root / "formatting.py").exists()
    sources = "\n".join(path.read_text() for path in root.rglob("*.py"))
    for helper in ("format_money", "amount_from_parts", "amount_from_sdk", "_knc", "Decimal"):
        assert helper not in sources


def test_fresh_node_renders_empty_listing_editor(client_factory: ClientFactory) -> None:
    stub = build_act1_provider_stub_node()
    stub._terms.clear()
    stub._revisions.clear()
    port = SdkHostDataPort("http://alex-node:7100", stub.token, transport=stub.transport())
    client = client_factory(port=port)
    response = client.get("/", follow_redirects=True)
    assert response.status_code == 200
    assert "No published offer" in response.text
    assert "Publish offer as unsigned draft" in response.text
    assert "Node returned no offer terms" not in response.text
