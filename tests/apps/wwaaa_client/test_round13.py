"""Round 13: names, trip stages, and the receipt line a guest can see.

Accessible name here is the explicit one: aria-label, aria-labelledby, or a
label whose for matches the control's id. A label that only wraps an input
does not count. Hidden inputs are not controls on the page.
"""

from __future__ import annotations

import json
from html import unescape
from html.parser import HTMLParser

import httpx
from conftest import client_at
from test_round12 import _accept, _book, _Guest, _guest, _host, _links, _post
from wwaa_app_sdk import ActionKind, AgentClient, SealedCreateRequest
from wwaaa_client.fixture import STORY_STATES

from tests.stubnode import act1
from tests.stubnode.server import StubNode

_PATHS = (
    "/search",
    "/search?region=lakes",
    "/search?region=!!!",
    "/listings/offer-act1",
    "/listings/missing-offer",
    "/quotes/offer-act1",
    "/agent",
    "/trips",
    "/trips/op-1",
    "/trips/not-an-operation",
    "/access/sealed-act1",
    "/access/missing-sealed",
    "/checkout/op-1",
    "/receipts/op-1",
    "/mandate",
    "/wallet",
)
_NAMED = {"input", "select", "textarea", "button"}
_VOID = {"input", "img", "br", "meta", "link", "hr", "source"}


class _Node:
    def __init__(self, tag: str, attrs: dict[str, str]) -> None:
        self.tag = tag
        self.attrs = attrs
        self.children: list[_Node | str] = []


class _Tree(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _Node("document", {})
        self._stack = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = _Node(tag, {key: value or "" for key, value in attrs})
        self._stack[-1].children.append(node)
        if tag not in _VOID:
            self._stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self._stack) - 1, 0, -1):
            if self._stack[index].tag == tag:
                del self._stack[index:]
                return

    def handle_data(self, data: str) -> None:
        self._stack[-1].children.append(data)


def _text(node: _Node) -> str:
    parts: list[str] = []

    def walk(current: _Node) -> None:
        for child in current.children:
            if isinstance(child, str):
                parts.append(child)
            elif child.tag not in {"input", "select", "textarea", "script", "style"}:
                walk(child)

    walk(node)
    return " ".join("".join(parts).split())


def _by_id(root: _Node) -> dict[str, _Node]:
    found: dict[str, _Node] = {}

    def walk(node: _Node) -> None:
        ident = node.attrs.get("id", "")
        if ident and ident not in found:
            found[ident] = node
        for child in node.children:
            if isinstance(child, _Node):
                walk(child)

    walk(root)
    return found


def _labels_for(root: _Node) -> dict[str, str]:
    found: dict[str, str] = {}

    def walk(node: _Node) -> None:
        if node.tag == "label":
            target = node.attrs.get("for", "")
            if target:
                found[target] = _text(node)
        for child in node.children:
            if isinstance(child, _Node):
                walk(child)

    walk(root)
    return found


def _accessible_name(node: _Node, labels: dict[str, str], by_id: dict[str, _Node]) -> str:
    labelled = node.attrs.get("aria-labelledby", "")
    if labelled:
        names = [_text(by_id[token]) for token in labelled.split() if token in by_id]
        joined = " ".join(name for name in names if name)
        if joined:
            return joined
    aria = node.attrs.get("aria-label", "").strip()
    if aria:
        return aria
    ident = node.attrs.get("id", "")
    if ident and labels.get(ident, "").strip():
        return labels[ident].strip()
    if node.tag == "button":
        return _text(node)
    if node.tag == "input" and node.attrs.get("type", "").lower() in {"submit", "button", "reset"}:
        return node.attrs.get("value", "").strip()
    return ""


def _controls(root: _Node) -> list[_Node]:
    found: list[_Node] = []

    def walk(node: _Node) -> None:
        if node.tag in _NAMED:
            kind = node.attrs.get("type", "").lower()
            if not (node.tag == "input" and kind == "hidden"):
                found.append(node)
        for child in node.children:
            if isinstance(child, _Node):
                walk(child)

    walk(root)
    return found


def _unnamed(html: str) -> list[str]:
    tree = _Tree()
    tree.feed(html)
    labels = _labels_for(tree.root)
    named = _by_id(tree.root)
    missing: list[str] = []
    for control in _controls(tree.root):
        if _accessible_name(control, labels, named):
            continue
        missing.append(
            f"{control.tag} name={control.attrs.get('name', '')!r} id={control.attrs.get('id', '')!r}"
        )
    return missing


def test_search_region_label_uses_for_and_id() -> None:
    """The coarse-region text is the text box's accessible name."""
    client, _port = client_at("ready")
    html = client.get("/search").text
    tree = _Tree()
    tree.feed(html)
    labels = _labels_for(tree.root)
    region = next(
        control
        for control in _controls(tree.root)
        if control.tag == "input" and control.attrs.get("name") == "region"
    )
    ident = region.attrs.get("id", "")
    assert ident
    assert labels.get(ident) == "Coarse region"
    assert _accessible_name(region, labels, _by_id(tree.root)) == "Coarse region"


def test_every_form_control_on_every_page_has_an_accessible_name() -> None:
    """Buttons, text fields, and selects on each guest page name themselves."""
    problems: list[str] = []
    seen: set[str] = set()
    for state in STORY_STATES:
        client, _port = client_at(state)
        paths = list(_PATHS)
        if state == "ready":
            agent = client.get("/agent")
            paths.extend(
                href.split(" ", 1)[0]
                for href in _hrefs(agent.text)
                if href.startswith("/agent?case=")
            )
        for path in paths:
            if path in seen and state != "ready":
                # The same template is rendered again from another beat on purpose.
                pass
            page = client.get(path)
            if page.status_code != 200 or "<" not in page.text:
                problems.append(f"{state} {path} status {page.status_code}")
                continue
            for item in _unnamed(page.text):
                problems.append(f"{state} {path} {item}")
            seen.add(path)
    assert problems == []


def test_standalone_trip_list_follows_the_scripted_beat() -> None:
    """Each standalone beat names the stage that beat has reached."""
    unknown, _port = client_at("unknown")
    lost = unknown.get("/trips").text
    assert "Booking status changed" in lost
    assert "Door code received" not in lost
    assert "Open booking" in _links(lost)

    confirmed, _port = client_at("confirmed")
    door = confirmed.get("/trips").text
    assert "Door code received" in door
    assert "Booking status changed" not in door
    assert "Open booking" in _links(door)

    checked, _port = client_at("checked_out")
    waiting = checked.get("/trips").text
    assert "Checked out (waiting for host)" in waiting
    assert "Stay paid to host" not in waiting

    settled, _port = client_at("settled")
    returned = settled.get("/trips").text
    assert "Refundable hold returned" in returned
    assert "Booking status changed" not in returned
    detail = settled.get("/trips/op-1").text
    assert "Stage CONFIRMED" in detail or "Stage SETTLED" in detail
    assert "This stay is complete. See the receipt." in detail
    assert "Unsigned draft · UNSIGNED" not in detail
    assert "Booked once" not in detail


def _hold_display(payer: StubNode, state: str, field: str) -> tuple[str, str]:
    """The node's display twin and its index on the first events page."""
    token = payer.token
    transport = payer.transport()
    with AgentClient("http://sam-node:7100", token, transport=transport) as client:
        page = client.get_events(wait_ms=0, limit=50)
    for index, event in enumerate(page.events):
        if str(event.kind) != "hold.updated":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if payload.get("state") != state:
            continue
        shown = payload.get(field)
        if isinstance(shown, str) and shown:
            return shown, f"/events/{index}/payload/{field}"
    raise AssertionError(f"no {state} {field} on the node")


def _deliver_door_code(guest: _Guest) -> None:
    provider = guest.provider
    with AgentClient("http://alex-node:7100", provider.token, transport=provider.transport()) as host:
        host.create_sealed(
            SealedCreateRequest(
                term_cid=act1.ACT1_TERM_CID,
                recipient_authority_id="sam",
                plaintext={"secret": "code-184206", "disclosure": "static_not_person_bound"},
                valid_not_before="0",
                valid_expires_at="168",
            ),
            idempotency_key="r13-seal",
        )


def test_trip_list_names_the_stage_the_node_events_reached() -> None:
    """The list follows sealed, checkout, settle, and release. Amounts stay the node's."""
    with _guest(quote=True) as guest:
        _accept(guest)
        booking = _book(guest)
        booked = guest.client.get("/trips").text
        assert "Booked" in booked
        assert "Booking status changed" not in booked
        assert 'data-state="CONFIRMED"' not in booked
        assert act1.ACT1_DEFAULT_APP_TERMS["body"]["title"] in booked
        assert _links(booked).count("Open booking") == 1
        detail = guest.client.get("/trips/" + booking).text
        assert "Stage CONFIRMED" in detail
        assert "Booked once" in detail

        _deliver_door_code(guest)
        door = guest.client.get("/trips").text
        assert "Door code received" in door
        assert "Booked" not in door.replace("Door code received", "")

        form = guest.client.get("/checkout/" + booking)
        posted = _post(guest.client, "/checkout/" + booking, form.text, follow=True)
        assert posted.status_code == 200, posted.text
        waiting = guest.client.get("/trips").text
        assert "Checked out (waiting for host)" in waiting
        assert "Stay paid to host" not in waiting
        assert "Booking status changed" not in waiting

        _host(guest, ActionKind.OBSERVE, "action:observe", "r13-host-observe")
        payee, payee_pointer = _hold_display(guest.payer, "SETTLED", "payee_amount_display")
        paid = guest.client.get("/trips").text
        assert "Stay paid to host" in paid
        assert f'data-wwaa-amount="{payee}"' in paid
        assert 'data-wwaa-node-route="GET /agent/v1/events"' in paid
        assert f'data-wwaa-node-pointer="{payee_pointer}"' in paid
        assert "Checked out (waiting for host)" not in paid

        _host(guest, ActionKind.HOLD_RELEASE, "action:release", "r13-release")
        returned, returned_pointer = _hold_display(guest.payer, "RELEASED", "returned_display")
        done = guest.client.get("/trips").text
        assert "Refundable hold returned" in done
        assert f'data-wwaa-amount="{returned}"' in done
        assert f'data-wwaa-node-pointer="{returned_pointer}"' in done
        assert f'data-wwaa-amount="{payee}"' not in done
        assert "Stay paid to host" not in done
        assert "Booking status changed" not in done
        assert _links(done).count("Open booking") == 1
        still = guest.client.get("/trips/" + booking).text
        assert "This stay is complete. See the receipt." in still
        assert "Unsigned draft · UNSIGNED" not in still
        assert "Booked once" not in still
        assert "Stage CONFIRMED" in still


_FIXTURE_RELIANCE = (
    "Your agent relied on: alex's offer · alex's quote · "
    "your mandate (complete for declared closure)"
)
_CABIN_RELIANCE = (
    "Your agent relied on: maya's offer · alex's quote · "
    "your mandate (complete for declared closure)"
)
_RECORDED_RELIANCE = (
    "Your agent relied on: acct-alex's offer · acct-alex's quote "
    "(complete for declared closure)"
)


class _CabinBom(httpx.BaseTransport):
    """Rewrite the recorded bill of materials into account ids the real node uses.

    The offer issuer is maya, not alex, so a hardcoded sentence cannot pass.
    """

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self._inner.handle_request(request)
        path = request.url.path
        if isinstance(path, bytes):
            path = path.decode("utf-8")
        if response.status_code != 200 or "/agent/v1/spine/boms/" not in path:
            return response
        body = json.loads(response.content)
        offer, quote = body["dependencies"]
        mandate = json.loads(json.dumps(quote))
        offer["ref"]["issuer"] = "maya"
        offer["ref"]["revision_id"] = "advert-cabin"
        quote["ref"]["issuer"] = "alex"
        quote["ref"]["revision_id"] = "quote-cabin"
        mandate["ordinal"] = "2"
        mandate["ref"]["issuer"] = "sam"
        mandate["ref"]["revision_id"] = "mandate-cabin"
        mandate["ref"]["digest"] = "s512:" + ("ab" * 64)
        body["dependencies"] = [offer, quote, mandate]
        return httpx.Response(200, json=body, request=request)


def _before_details(html: str) -> tuple[str, str]:
    """Text before and inside the collapsed detail, with entities decoded."""
    head, details = html.split("<details>", 1)
    return unescape(head), unescape(details)


def test_standalone_receipt_summarizes_the_bill_of_materials() -> None:
    """The fixture receipt names each relied-on record without opening the detail."""
    client, _port = client_at("settled")
    head, details = _before_details(client.get("/receipts/op-1").text)
    assert _FIXTURE_RELIANCE in head
    assert "ep-offer-act1" not in head
    assert "COMPLETE_FOR_DECLARED_CLOSURE" not in head
    assert "ep-offer-act1" in details
    assert "ep-quote-act1" in details
    assert "COMPLETE_FOR_DECLARED_CLOSURE" in details
    assert "Protocol detail" in details


def test_receipt_summary_uses_the_node_bom_kinds_and_issuers() -> None:
    """Kinds and issuers come from the bill of materials. The mandate is not invented."""
    with _guest(quote=True) as guest:
        _accept(guest)
        booking = _book(guest)
        recorded = guest.client.get("/receipts/" + booking).text
    recorded_head, recorded_detail = _before_details(recorded)
    assert _RECORDED_RELIANCE in recorded_head
    assert "your mandate" not in recorded_head
    assert "ep-offer-1" in recorded_detail
    assert "ep-quote-1" in recorded_detail
    assert "COMPLETE_FOR_DECLARED_CLOSURE" in recorded_detail

    with _guest(quote=True, outer=_CabinBom) as guest:
        _accept(guest)
        booking = _book(guest)
        page = guest.client.get("/receipts/" + booking).text
    head, details = _before_details(page)
    assert _CABIN_RELIANCE in head
    assert "advert-cabin" not in head
    assert "maya's offer" in head
    assert "advert-cabin" in details
    assert "quote-cabin" in details
    assert "mandate-cabin" in details
    assert "COMPLETE_FOR_DECLARED_CLOSURE" in details
    assert "Protocol detail" in details


def _hrefs(html: str) -> list[str]:
    tree = _Tree()
    tree.feed(html)
    found: list[str] = []

    def walk(node: _Node) -> None:
        if node.tag == "a":
            href = node.attrs.get("href", "")
            if href:
                found.append(href)
        for child in node.children:
            if isinstance(child, _Node):
                walk(child)

    walk(tree.root)
    return found
