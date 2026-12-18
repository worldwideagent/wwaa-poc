"""An idle operation notice is not a blank rounded bar.

/stays renders the notice slot under the intro and above the stay card so a
later result can replace it. With nothing to say, that slot looked like an
empty text input. A result still shows in the same place.
"""

from html.parser import HTMLParser

from conftest import ClientFactory, csrf_token
from openstay_host import FixtureState, InMemoryHostDataPort
from test_round12_mobile import APP_CSS, _css_block


class _NoticeParser(HTMLParser):
    """Read the operation-notice element, including a valueless hidden attribute."""

    def __init__(self) -> None:
        super().__init__()
        self.found = False
        self.tag = ""
        self.classes = ""
        self.hidden = False
        self._parts: list[str] = []
        self._depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._depth:
            self._depth += 1
            return
        attributes = dict(attrs)
        if attributes.get("id") != "operation-notice":
            return
        self.found = True
        self.tag = tag
        self.classes = attributes.get("class") or ""
        self.hidden = "hidden" in attributes
        self._depth = 1

    def handle_endtag(self, tag: str) -> None:
        if self._depth:
            self._depth -= 1

    def handle_data(self, data: str) -> None:
        if self._depth:
            self._parts.append(data)

    @property
    def text(self) -> str:
        return " ".join("".join(self._parts).split())


def _notice(page: str) -> _NoticeParser:
    parser = _NoticeParser()
    parser.feed(page)
    return parser


def test_idle_notice_is_hidden_above_the_stay_card(client) -> None:
    page = client.get("/stays").text
    intro = page.index("The app polls its own node")
    notice_at = page.index('id="operation-notice"')
    feed = page.index('id="stay-feed"')
    assert intro < notice_at < feed
    notice = _notice(page)
    assert notice.found
    assert notice.tag == "section"
    assert notice.hidden
    assert "notice-idle" in notice.classes.split()
    assert notice.text == ""


def test_idle_notice_css_does_not_look_like_an_input() -> None:
    block = _css_block(APP_CSS.read_text(), ".notice.notice-idle")
    assert "display: none" in block
    assert "border: 0" in block
    assert "border-radius: 0" in block
    assert "background: transparent" in block
    assert "min-height: 0" in block


def test_listings_idle_notice_is_hidden_too(client) -> None:
    notice = _notice(client.get("/listings").text)
    assert notice.found
    assert notice.hidden
    assert "notice-idle" in notice.classes.split()
    assert notice.text == ""


def test_operation_result_notice_stays_visible(client_factory: ClientFactory) -> None:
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
        headers={"HX-Request": "true"},
    )
    assert response.status_code == 200
    notice = _notice(response.text)
    assert notice.found
    assert not notice.hidden
    assert "notice-idle" not in notice.classes.split()
    assert "CONFIRMED" in notice.text
    assert "ALLOW" in notice.text
