"""Round 13: names, trip stages, and the receipt line a guest can see.

Accessible name here is the explicit one: aria-label, aria-labelledby, or a
label whose for matches the control's id. A label that only wraps an input
does not count. Hidden inputs are not controls on the page.
"""

from __future__ import annotations

from html.parser import HTMLParser

from conftest import client_at
from wwaaa_client.fixture import STORY_STATES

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
