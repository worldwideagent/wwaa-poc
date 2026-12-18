"""Ruling 17: pages show the node's display string and nothing they computed.

Every amount on a page is the display string from the stub, wrapped with the
Local Agent route and the JSON pointer it came from.
"""

from __future__ import annotations

import ast
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from test_forms import _post
from test_node import _LISTING, _bind, _op_id, _settings
from wwaa_app_sdk import load_openapi_snapshot
from wwaaa_client.app import create_app

from tests.stubnode import build_act1_stub_node

# Digits, a decimal point and six places, optionally followed by KNC.
_AMOUNT_TEXT = re.compile(r"(?<![0-9])(?:0|[1-9][0-9]{0,19})\.[0-9]{6}(?: KNC)?(?![0-9A-Za-z])")
_ROUTE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE) (/agent/v1/\S+)$")
_AMOUNT_TOKENS = frozenset(
    {
        "amount",
        "amounts",
        "balance",
        "balances",
        "bond",
        "budget",
        "cost",
        "fee",
        "fees",
        "lien",
        "micros",
        "microunits",
        "payment",
        "payout",
        "price",
        "quote",
        "rebate",
        "royalty",
        "subtotal",
        "total",
    }
)
_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
_HELPERS = frozenset({"format_amount", "show_money", "asset_label"})
_MARKED_TEMPLATES = (
    "mandate.html",
    "operation_panel.html",
    "quote.html",
    "receipt.html",
    "search.html",
    "wallet.html",
)


class _PageAmounts(HTMLParser):
    """Split visible text into marked amounts and everything outside them."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.markers: list[tuple[dict[str, str], str]] = []
        self.outside: list[str] = []
        self._frames: list[dict[str, object] | None] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        found = {key: value or "" for key, value in attrs}
        if "data-wwaa-amount" in found:
            self._frames.append({"attrs": found, "text": []})
        else:
            self._frames.append(None)

    def handle_endtag(self, tag: str) -> None:
        if not self._frames:
            return
        frame = self._frames.pop()
        if frame is None:
            return
        text = "".join(frame["text"])  # type: ignore[arg-type]
        self.markers.append((frame["attrs"], text))  # type: ignore[arg-type]

    def handle_data(self, data: str) -> None:
        for frame in reversed(self._frames):
            if frame is not None:
                bucket = frame["text"]
                assert isinstance(bucket, list)
                bucket.append(data)
                return
        self.outside.append(data)


def _name_tokens(name: str) -> set[str]:
    tokens: set[str] = set()
    for part in name.split("_"):
        tokens.update(token.lower() for token in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", part))
    return tokens


def _route_exists(snapshot: dict[str, object], route: str) -> bool:
    matched = _ROUTE.fullmatch(route)
    if matched is None:
        return False
    method = matched.group(1).lower()
    path = matched.group(2).split("?", 1)[0]
    paths = snapshot.get("paths")
    if not isinstance(paths, dict):
        return False
    for template, operations in paths.items():
        if not isinstance(operations, dict) or method not in operations:
            continue
        pattern = "^" + re.sub(r"\{[^/]+\}", "[^/]+", str(template)) + "$"
        if re.match(pattern, path):
            return True
    return False


def _pointer(document: object, pointer: str) -> tuple[object, str | None]:
    if pointer == "":
        return document, None
    if not pointer.startswith("/"):
        return None, "JSON pointer must start with /"
    current = document
    for raw in pointer[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list):
            try:
                current = current[int(token)]
            except (ValueError, IndexError):
                return None, "list index " + token + " is absent"
        else:
            return None, "token " + token + " is absent"
    return current, None


def _fetch(stub: object, method: str, path: str) -> dict[str, object]:
    transport = stub.transport()  # type: ignore[attr-defined]
    request = httpx.Request(
        method,
        "http://sam-node:7100" + path,
        headers={"Authorization": "Bearer " + stub.token},  # type: ignore[attr-defined]
    )
    response = transport.handle_request(request)
    assert response.status_code == 200, (method, path, response.status_code)
    body = json.loads(response.content)
    assert isinstance(body, dict)
    return body


def _check_page(html: str, stub: object, snapshot: dict[str, object]) -> int:
    parser = _PageAmounts()
    parser.feed(html)
    parser.close()
    leaked = _AMOUNT_TEXT.findall("".join(parser.outside))
    assert leaked == [], leaked
    seen: dict[tuple[str, str], dict[str, object]] = {}
    for attrs, text in parser.markers:
        display = attrs["data-wwaa-amount"]
        route = attrs["data-wwaa-node-route"]
        pointer = attrs["data-wwaa-node-pointer"]
        assert text == display
        assert _route_exists(snapshot, route), route
        matched = _ROUTE.fullmatch(route)
        assert matched is not None
        key = (matched.group(1), matched.group(2).split("?", 1)[0])
        if key not in seen:
            seen[key] = _fetch(stub, key[0], key[1])
        supplied, error = _pointer(seen[key], pointer)
        assert error is None, (route, pointer, error)
        assert supplied == display
    return len(parser.markers)


def test_package_does_not_format_or_calculate_amounts() -> None:
    """No formatting helper, and no arithmetic on an amount-like name."""
    import wwaaa_client

    package = Path(wwaaa_client.__file__).resolve().parent
    problems: list[str] = []
    for path in sorted(package.rglob("*.py")):
        # The proposer is out of scope this round and is not part of this check.
        if "proposer" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in _HELPERS:
                problems.append(path.name + " defines " + node.name)
            if isinstance(node, ast.BinOp) and isinstance(node.op, _BINOPS):
                for child in ast.walk(node):
                    name = ""
                    if isinstance(child, ast.Name):
                        name = child.id
                    elif isinstance(child, ast.Attribute):
                        name = child.attr
                    if name and _name_tokens(name) & _AMOUNT_TOKENS:
                        problems.append(path.name + " arithmetic on " + name)
                        break
    templates = package / "templates"
    for path in sorted(templates.glob("*.html")):
        text = path.read_text(encoding="utf-8")
        if "show_money" in text:
            problems.append(path.name + " calls show_money")
        for filter_name in ("abs", "ceil", "float", "floor", "int", "max", "min", "round", "sum"):
            if "| " + filter_name in text or "|" + filter_name in text:
                problems.append(path.name + " uses |" + filter_name)
    assert problems == []


def test_amount_templates_mark_the_node_display_string() -> None:
    import wwaaa_client

    templates = Path(wwaaa_client.__file__).resolve().parent / "templates"
    for name in _MARKED_TEMPLATES:
        text = (templates / name).read_text(encoding="utf-8")
        assert "data-wwaa-amount" in text
        assert "data-wwaa-node-route" in text
        assert "data-wwaa-node-pointer" in text
        assert "show_money" not in text


def _settlement_markers(html: str) -> tuple[list[str], list[str]]:
    """Event-payload field names and allocation pointers marked on one page."""
    parser = _PageAmounts()
    parser.feed(html)
    parser.close()
    event_fields: list[str] = []
    allocation_pointers: list[str] = []
    for attrs, text in parser.markers:
        assert text == attrs["data-wwaa-amount"]
        route = attrs["data-wwaa-node-route"]
        pointer = attrs["data-wwaa-node-pointer"]
        if route == "GET /agent/v1/events":
            matched = re.fullmatch(r"/events/[0-9]+/payload/([a-z0-9_]+)", pointer)
            assert matched is not None, pointer
            event_fields.append(matched.group(1))
        if route.startswith("GET /agent/v1/allocations/"):
            allocation_pointers.append(pointer)
    return event_fields, allocation_pointers


@pytest.mark.xfail(
    strict=True,
    reason=(
        "The receipt still omits hold.updated and receipt.final display twins "
        "and the allocation the stub now serves."
    ),
)
def test_act1_pages_show_only_marked_node_display_strings() -> None:
    """Every Act 1 amount on screen is the stub's display string, at its pointer."""
    stub = build_act1_stub_node(simulate_lost_ack=True)
    port, _recorder = _bind(stub)
    snapshot = load_openapi_snapshot()
    app = create_app(port, _settings(stub.token))
    counts: dict[str, int] = {}
    with TestClient(app) as client:
        assert port.inbox is not None
        port.inbox.stop()

        def take(label: str, html: str) -> None:
            counts[label] = _check_page(html, stub, snapshot)

        mandate = client.get("/mandate")
        take("mandate", mandate.text)
        take("wallet-before", client.get("/wallet").text)
        search = client.get("/search")
        found = _post(client, "/search", search.text, region="metro:central")
        take("search", found.text)
        quote = client.get("/quotes/" + _LISTING)
        take("quote", quote.text)
        take("listing", client.get("/listings/" + _LISTING).text)
        booked = _post(client, "/quotes/" + _LISTING + "/book", quote.text)
        op_id = _op_id(booked.url)
        take("agent", booked.text)
        trip = client.get("/trips/" + op_id)
        take("trip-unknown", trip.text)
        reconciled = _post(client, "/trips/" + op_id + "/reconcile", trip.text)
        take("trip", reconciled.text)
        take("wallet-open", client.get("/wallet").text)
        take("access", client.get("/access/sealed-act1-door").text)
        checkout = client.get("/checkout/" + op_id)
        take("checkout", checkout.text)
        receipt = _post(client, "/checkout/" + op_id, checkout.text)
        take("receipt", receipt.text)
        event_fields, allocation_pointers = _settlement_markers(receipt.text)
        assert "payer_net_cost_display" in event_fields
        assert "payee_amount_display" in event_fields
        assert event_fields.count("demurrage_display") >= 2
        assert "rebate_display" in event_fields
        assert "returned_display" in event_fields
        assert "/gross_amount_display" in allocation_pointers
        assert "/legs/0/amount_display" in allocation_pointers
        assert "/legs/4/amount_display" in allocation_pointers
        assert "display string not supplied by node" not in receipt.text.casefold()
        take("wallet-settled", client.get("/wallet").text)
    assert counts["mandate"] == 2
    assert counts["wallet-before"] == 2
    assert counts["search"] == 1
    assert counts["quote"] == 8
    assert counts["listing"] == 0
    assert counts["agent"] == 1
    assert counts["trip-unknown"] == 1
    assert counts["trip"] == 1
    assert counts["wallet-open"] == 4
    assert counts["access"] == 0
    assert counts["checkout"] == 0
    assert counts["receipt"] == 21
    assert counts["wallet-settled"] == 4
