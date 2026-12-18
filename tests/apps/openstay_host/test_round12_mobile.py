"""Stay inbox layout at a phone width.

A 375px viewport measured the finished stay card at 433px of scroll width.
The Holds table was the piece that stretched the card, the heading and the
story list. These checks lock the mobile structure and the CSS that keeps
every line inside the column.
"""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

import pytest
from openstay_host import FixtureState

APP_CSS = Path("apps/openstay_host/openstay_host/static/app.css")
_HOLD_LABELS = frozenset({"Hold", "Principal", "Locked total", "State"})


@dataclass
class _Block:
    classes: set[str]
    labels: list[str] = field(default_factory=list)


@dataclass
class _Table:
    classes: set[str]
    in_stay: bool
    caption: str = ""
    blocks: list[_Block] = field(default_factory=list)


class StayLayoutParser(HTMLParser):
    """Collect stay cards, story lists and ledger tables from one page."""

    def __init__(self) -> None:
        super().__init__()
        self.stay_cards = 0
        self.stories = 0
        self.stories_in_stay = 0
        self.tables: list[_Table] = []
        self._stay_depth = 0
        self._table: _Table | None = None
        self._block: _Block | None = None
        self._in_caption = False
        self._caption_parts: list[str] = []
        self._in_label = False
        self._label_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name: value or "" for name, value in attrs}
        classes = set(attributes.get("class", "").split())
        if tag == "article" and "stay-card" in classes:
            self._stay_depth += 1
            self.stay_cards += 1
        elif tag == "ol" and "story" in classes:
            self.stories += 1
            if self._stay_depth:
                self.stories_in_stay += 1
        elif tag == "table":
            self._table = _Table(classes=classes, in_stay=self._stay_depth > 0)
            self.tables.append(self._table)
        elif tag == "caption" and self._table is not None:
            self._in_caption = True
            self._caption_parts = []
        elif tag == "tr" and self._table is not None:
            self._block = _Block(classes=classes)
            self._table.blocks.append(self._block)
        elif tag == "span" and "cell-label" in classes and self._block is not None:
            self._in_label = True
            self._label_parts = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "article" and self._stay_depth:
            self._stay_depth -= 1
        elif tag == "caption" and self._in_caption and self._table is not None:
            self._table.caption = " ".join("".join(self._caption_parts).split())
            self._in_caption = False
        elif tag == "span" and self._in_label:
            text = " ".join("".join(self._label_parts).split())
            if text and self._block is not None:
                self._block.labels.append(text)
            self._in_label = False
        elif tag == "tr":
            self._block = None
        elif tag == "table":
            self._table = None

    def handle_data(self, data: str) -> None:
        if self._in_caption:
            self._caption_parts.append(data)
        elif self._in_label:
            self._label_parts.append(data)


def _parse(page: str) -> StayLayoutParser:
    parser = StayLayoutParser()
    parser.feed(page)
    return parser


def _css_block(css: str, selector: str) -> str:
    """Return the declaration block whose selector list contains ``selector``."""
    for selectors, body in re.findall(r"([^{}]+)\{([^}]*)\}", css):
        parts = [part.strip() for part in selectors.split(",")]
        if selector in parts:
            return body
    raise AssertionError(f"missing CSS rule {selector}")


@pytest.mark.parametrize("state", tuple(FixtureState), ids=lambda state: state.value)
def test_every_stays_table_uses_the_mobile_stack(client_factory, state: FixtureState) -> None:
    """Every table on /stays is a stacked, labelled block inside the stay card."""
    page = client_factory(state).get("/stays").text
    parsed = _parse(page)
    assert parsed.stories_in_stay == parsed.stories
    for table in parsed.tables:
        assert table.in_stay, table.caption
        assert "ledger-stack" in table.classes, table.caption
        assert table.blocks, table.caption
        for block in table.blocks:
            assert "ledger-block" in block.classes, table.caption
            assert block.labels, table.caption
        if table.caption == "Holds":
            for block in table.blocks:
                assert _HOLD_LABELS <= set(block.labels)


def test_finished_stay_card_stacks_holds_and_settled_amounts(client_factory) -> None:
    page = client_factory(FixtureState.RELEASED).get("/stays").text
    parsed = _parse(page)
    assert parsed.stay_cards >= 1
    assert parsed.stories_in_stay >= 1
    captions = {table.caption for table in parsed.tables}
    assert {"Holds", "Settled amounts"} <= captions


def test_mobile_css_stacks_ledger_tables_and_wraps_the_story() -> None:
    """Same kind of stylesheet contract as the viewport and touch-target check."""
    css = APP_CSS.read_text()
    stay = _css_block(css, ".stay-card")
    assert "min-width: 0" in stay
    assert "overflow-wrap: anywhere" in stay
    story = _css_block(css, ".story li")
    assert "overflow-wrap: anywhere" in story
    assert "min-width: 0" in story
    stack = _css_block(css, ".ledger-stack")
    assert "display: block" in stack
    assert "overflow-wrap: anywhere" in stack
    assert "min-width: 0" in _css_block(css, ".feed > *")
    assert "overflow-x: auto" not in css
    assert "white-space: nowrap" not in css
