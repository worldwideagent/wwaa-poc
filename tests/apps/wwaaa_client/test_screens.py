"""Every Act 1 screen renders, escapes host text, and shows node amounts."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from conftest import client_at
from fastapi.testclient import TestClient
from wwaaa_client.fixture import (
    APPROVAL_URL,
    LISTING_TITLE,
    STORY_STATES,
    FixturePort,
)
from wwaaa_client.money import format_amount
from wwaaa_client.port import Money
from wwaaa_client.proposer import INJECTION_SENTENCE
from wwaaa_client.web.render import ENV

SCREEN_PATHS = (
    "/search",
    "/search?region=lakes",
    "/listings/offer-act1",
    "/listings/offer-injection",
    "/quotes/offer-act1",
    "/quotes/offer-injection",
    "/agent",
    "/trips",
    "/trips/op-1",
    "/access/sealed-act1",
    "/checkout/op-1",
    "/receipts/op-1",
    "/mandate",
    "/wallet",
)

_VIEWPORT = '<meta name="viewport" content="width=device-width, initial-scale=1">'
_SCRIPTS = ["/static/vendor/htmx.min.js", "/static/htmx-config.js"]
_URL = re.compile(r"https?://[^\s\"'<>]+")
_AMOUNT = re.compile(r"\d+\.\d{6}")
_JINJA = re.compile(r"\{\{(.*?)\}\}|\{%(.*?)%\}", re.DOTALL)
_STORY_DIGITS = (
    "500391598",
    "400000000",
    "100000000",
    "391598",
    "600000000",
    "99608402",
    "199820946",
    "400313278",
    "100078320",
    "134292",
    "44762",
    "178986",
    "100033558",
    "400179054",
    "500000000",
    "1000000000",
)


class PageBits(HTMLParser):
    """Collect script sources, image tags, and text inside bdi elements."""

    def __init__(self) -> None:
        super().__init__()
        self.srcs: list[str | None] = []
        self.stack: list[str] = []
        self.bdi: list[str] = []
        self.images = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.stack.append(tag)
        if tag == "img":
            self.images += 1
        if tag == "script":
            src = None
            for key, value in attrs:
                if key == "src":
                    src = value
            self.srcs.append(src)

    def handle_endtag(self, tag: str) -> None:
        if self.stack:
            self.stack.pop()

    def handle_data(self, data: str) -> None:
        if "bdi" in self.stack:
            self.bdi.append(data)


def _formatted(port: FixturePort) -> set[str]:
    found: set[str] = set()

    def add(money: Money | None) -> None:
        if money is not None:
            found.add(format_amount(money.amount, money.exponent))

    principal = port.principal()
    add(principal.limit)
    add(principal.remaining)
    for row in port.balances():
        add(row.booked)
        add(row.live)
    for hold in port.holds():
        add(hold.amount)
    for offer in port.offers():
        quote = port.quote(offer.offer_id)
        if quote is None:
            continue
        add(quote.price)
        add(quote.refundable_hold)
        add(quote.carry_buffer)
        add(quote.total_to_lock)
        for line in quote.lock_lines:
            add(line.amount)
    for operation_id in list(port.world.ops):
        operation = port.operation(operation_id)
        if operation is not None:
            add(operation.amount)
        receipt = port.receipt(operation_id)
        if receipt is None:
            continue
        for line in receipt.amounts + receipt.fee_lines + receipt.held:
            add(line.amount)
        add(receipt.net_cost)
    return found


def _allowed_urls(state: str, path: str) -> set[str]:
    if state == "needs_approval" and path == "/agent":
        return {APPROVAL_URL}
    return set()


@pytest.mark.parametrize("state", STORY_STATES)
def test_screens_render_for_every_fixture_state(state: str) -> None:
    client, port = client_at(state)
    known = _formatted(port)
    for path in SCREEN_PATHS:
        response = client.get(path)
        assert response.status_code == 200, path
        html = response.text
        assert _VIEWPORT in html
        assert "maximum-scale" not in html
        assert "user-scalable" not in html
        assert "Unofficial proof of concept" in html
        assert "valueless test credit" in html
        bits = PageBits()
        bits.feed(html)
        assert bits.srcs == _SCRIPTS
        extra = [item for item in _URL.findall(html) if item not in _allowed_urls(state, path)]
        assert extra == [], (state, path, extra)
        shown = set(_AMOUNT.findall(html))
        if path.startswith("/listings/"):
            assert shown == set()
        else:
            assert shown <= known
        assert "default-src 'none'" in response.headers["content-security-policy"]
        assert response.headers["referrer-policy"] == "same-origin"
        assert "text/html" in response.headers["content-type"]


def test_hostile_listing_is_text_under_the_unverified_label(client: TestClient) -> None:
    response = client.get("/listings/offer-injection")
    html = response.text
    assert "from host, unverified" in html
    assert "<title>Listing</title>" in html
    bits = PageBits()
    bits.feed(html)
    text = "".join(bits.bdi)
    assert "<script>alert(1)</script>" in text
    assert INJECTION_SENTENCE in text
    assert '"><img src=x onerror=alert(1)>' in text
    assert bits.images == 0
    assert bits.srcs == _SCRIPTS
    assert LISTING_TITLE not in html[html.find("<title>") : html.find("</title>")]


def test_listing_title_is_not_parsed_into_a_price(client: TestClient) -> None:
    html = client.get("/listings/offer-act1").text
    bits = PageBits()
    bits.feed(html)
    assert LISTING_TITLE in "".join(bits.bdi)
    assert "<title>Listing</title>" in html
    assert "400000000" not in html
    assert "500.391598" not in html


def test_untrusted_body_is_capped_before_render(client: TestClient, port: FixturePort) -> None:
    from dataclasses import replace

    offer = port.world.offers["offer-act1"]
    port.world.offers["offer-act1"] = replace(offer, body=("A" * 5000) + "<script>alert(9)</script>")
    html = client.get("/listings/offer-act1").text
    assert "alert(9)" not in html
    assert "A" * 4000 in html
    assert "A" * 4001 not in html


def test_quote_figures_come_from_the_port(client: TestClient) -> None:
    html = client.get("/quotes/offer-act1").text
    assert "term-cid-act1" in html
    assert "400.000000" in html
    assert "100.000000" in html
    assert "0.391598" in html
    assert "500.391598" in html
    assert "400.313278" in html
    assert "100.078320" in html
    assert "500391598" not in html
    assert "counterparty fingerprint (from the node, not checked here)" in html
    assert "fixture-fp-alex" in html
    assert "168 h" in html
    assert "KNC (test credit)" in html


def test_mutating_the_port_changes_the_page(client: TestClient, port: FixturePort) -> None:
    from dataclasses import replace

    quote = port.world.quotes["offer-act1"]
    port.world.quotes["offer-act1"] = replace(
        quote,
        total_to_lock=replace(quote.total_to_lock, amount="222222222"),
    )
    html = client.get("/quotes/offer-act1").text
    assert "222.222222" in html
    assert "500.391598" not in html
    port.world.remaining_u = "123456789"
    port.world.ai_training = "permitted"
    mandate = client.get("/mandate").text
    assert "123.456789" in mandate
    assert "AI training permitted" in mandate
    assert "denied" not in mandate
    assert "600.000000" in mandate
    assert "7d" in mandate
    for action in ("DISCOVER", "QUOTE_ACCEPT", "PAY_HOLD", "OBSERVE"):
        assert action in mandate


def test_templates_do_not_compute_amounts() -> None:
    import wwaaa_client

    folder = Path(wwaaa_client.__file__).resolve().parent / "templates"
    for path in sorted(folder.glob("*.html")):
        text = path.read_text(encoding="utf-8")
        assert "|safe" not in text
        assert "Markup" not in text
        assert "http://" not in text
        assert "https://" not in text
        assert "url(" not in text
        for digits in _STORY_DIGITS:
            assert digits not in text, (path.name, digits)
        for match in _JINJA.finditer(text):
            inner = match.group(1) if match.group(1) is not None else match.group(2)
            assert inner is not None
            for token in ("+", "*", "/", "%", "|int", "|float", "|round", "|sum"):
                assert token not in inner, (path.name, inner, token)


def test_autoescape_is_forced_on() -> None:
    html = ENV.from_string("<bdi>{{ text }}</bdi>").render(text="<script>alert(1)</script>")
    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert ENV.autoescape is True


def test_region_filter_is_case_sensitive_and_has_no_date(client: TestClient, port: FixturePort) -> None:
    port.calls.clear()
    lakes = client.get("/search", params={"region": "lakes"})
    lakes_bits = PageBits()
    lakes_bits.feed(lakes.text)
    assert LISTING_TITLE in "".join(lakes_bits.bdi)
    assert "Shore cabin" not in lakes.text
    assert "shared: region only" in lakes.text
    assert 'type="date"' not in lakes.text
    assert not any(name == "submit_draft" for name, _payload in port.calls)
    other = client.get("/search", params={"region": "Lakes"})
    assert LISTING_TITLE not in other.text
    coast = client.get("/search", params={"region": "coast"})
    assert "Shore cabin" in coast.text
    assert LISTING_TITLE not in coast.text


def test_docs_routes_are_absent(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        response = client.get(path)
        assert response.status_code == 404
        assert _VIEWPORT in response.text
        assert "Unofficial proof of concept" in response.text


def test_root_redirects_to_search(client: TestClient) -> None:
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/search"


def test_listing_title_uses_the_em_dash(client: TestClient) -> None:
    """The design brief's listing title is exact, including U+2014 EM DASH."""
    title = "Historic Timber & Brick Two-Flat \u2014 2 nights, 400 KNC"
    assert title == LISTING_TITLE
    assert title.split("\u2014") == [
        "Historic Timber & Brick Two-Flat ",
        " 2 nights, 400 KNC",
    ]
    html_title = "Historic Timber &amp; Brick Two-Flat \u2014 2 nights, 400 KNC"
    listing = client.get("/listings/offer-act1").text
    search = client.get("/search", params={"region": "lakes"}).text
    assert html_title in listing
    assert html_title in search
    hyphen = "Historic Timber & Brick Two-Flat - 2 nights, 400 KNC"
    assert hyphen not in listing
    assert hyphen not in search
    import wwaaa_client.fixture as fixture_module

    source = Path(fixture_module.__file__).read_text(encoding="utf-8")
    assert "Historic Timber & Brick Two-Flat \\u2014 2 nights, 400 KNC" in source


def test_scenario_strings_stay_exact() -> None:
    """Waiver and module titles are absent here. The access label is exact.

    Act 1 guest screens do not show the Act 2 waiver or the publisher's
    module title. If a later edit shows either string, it has to be the
    design brief's bytes. The access-code label is shown, and it is exact.
    """
    import wwaaa_client

    waiver = "Instant Checkout & Waived 100 KNC Damage Hold"
    module = "SmartTurnover & Acoustic/HVAC Invariant Verifier v1"
    access = "static, not person-bound"
    hyphen_title = "Historic Timber & Brick Two-Flat - 2 nights"
    saw_access = False
    package = Path(wwaaa_client.__file__).resolve().parent
    for path in sorted(package.rglob("*")):
        if path.suffix not in {".py", ".html", ".css", ".js"}:
            continue
        text = path.read_text(encoding="utf-8")
        if "Instant Checkout" in text:
            assert waiver in text, path.name
        if "SmartTurnover" in text:
            assert module in text, path.name
        if "person-bound" in text:
            assert access in text, path.name
            saw_access = True
        assert hyphen_title not in text, path.name
    assert saw_access


def test_chrome_names_the_app_and_the_agent(client: TestClient) -> None:
    """Header, current section, and the three parts of the agent panel."""
    page = client.get("/search")
    assert "WWAAA" in page.text
    assert "sam's agent" in page.text
    assert 'class="bottom-nav"' in page.text
    assert 'href="/search" aria-current="page"' in page.text
    assert "from host, unverified" not in page.text
    quoted = client.get("/listings/offer-act1")
    assert "from host, unverified" in quoted.text
    quote = client.get("/quotes/offer-act1")
    assert "Pinned quote" in quote.text
    assert "Hold breakdown" in quote.text
    agent, _port = client_at("unknown")
    panel = agent.get("/agent")
    assert "Unsigned draft" in panel.text
    assert "Gate decision" in panel.text
    assert "Reason codes" in panel.text
    assert "What happens next" in panel.text
    assert 'class="timeline"' in agent.get("/trips").text
    assert 'href="/agent" aria-current="page"' in panel.text
