"""Check host-facing controls against the narrative JSON without importing it."""

import json
from html.parser import HTMLParser
from pathlib import Path

from conftest import ClientFactory
from openstay_host import FixtureState

_STEP_PAGES = {
    "host-open-listing": (FixtureState.DRAFT, "/listings"),
    "alex-request-mandate": (FixtureState.EMPTY, "/listings"),
    "alex-approve-mandate": (FixtureState.EMPTY, "/listings"),
    "alex-reopen-listing": (FixtureState.DRAFT, "/listings"),
    "host-publish-offer": (FixtureState.DRAFT, "/listings"),
    "host-check-bond": (FixtureState.DRAFT, "/listings"),
    "alex-open-stays-for-quote": (FixtureState.PUBLISHED, "/listings"),
    "alex-issue-quote": (FixtureState.PUBLISHED, "/stays"),
    "alex-open-stays": (FixtureState.HOLD_CONFIRMED, "/listings"),
    "alex-stay-inbox": (FixtureState.HOLD_CONFIRMED, "/listings"),
    "alex-send-access": (FixtureState.HOLD_CONFIRMED, "/stays"),
    "alex-open-stays-for-checkout": (FixtureState.ACCESS_SENT, "/listings"),
    "alex-submit-observation": (FixtureState.ACCESS_SENT, "/stays"),
    "alex-verify-settlement": (FixtureState.OBSERVED, "/stays"),
    "alex-await-settlement": (FixtureState.SETTLED, "/earnings"),
    "alex-open-stays-for-release": (FixtureState.SETTLED, "/listings"),
    "alex-release-hold": (FixtureState.SETTLED, "/stays"),
}


class ControlParser(HTMLParser):
    """Collect visible link, button and associated form-label text."""

    def __init__(self) -> None:
        super().__init__()
        self.links: set[str] = set()
        self.buttons: set[str] = set()
        self.labels: dict[str, str] = {}
        self.control_ids: set[str] = set()
        self._capture: str | None = None
        self._parts: list[str] = []
        self._label_for = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag in {"a", "button", "label"}:
            self._capture = tag
            self._parts = []
            self._label_for = attributes.get("for") or ""
        if tag in {"input", "textarea", "select"} and attributes.get("id"):
            self.control_ids.add(attributes["id"] or "")

    def handle_data(self, data: str) -> None:
        if self._capture is not None:
            self._parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag != self._capture:
            return
        text = " ".join("".join(self._parts).split())
        if tag == "a":
            self.links.add(text)
        elif tag == "button":
            self.buttons.add(text)
        else:
            self.labels[text] = self._label_for
        self._capture = None
        self._parts = []


def test_every_scripted_host_control_exists_on_its_page(client_factory: ClientFactory) -> None:
    steps = json.loads(Path("scenarios/narrative/act1.json").read_text())["steps"]
    host_steps = [step for step in steps if step.get("persona") == "alex"]
    assert {step["id"] for step in host_steps} <= set(_STEP_PAGES)

    for step in host_steps:
        state, path = _STEP_PAGES[step["id"]]
        client = client_factory(state)
        response = client.get(path)
        assert response.status_code == 200, step["id"]
        parser = ControlParser()
        parser.feed(response.text)
        if step["action"] == "click":
            assert step["label"] in parser.links, step["id"]
        elif step["action"] == "fill_submit":
            assert step["button"] in parser.buttons, step["id"]
            for field_label in step.get("fields", {}):
                assert field_label in parser.labels, step["id"]
                assert parser.labels[field_label] in parser.control_ids, step["id"]
        elif step["action"] == "open":
            for expectation in step["expectation"]:
                assert expectation in response.text, step["id"]
