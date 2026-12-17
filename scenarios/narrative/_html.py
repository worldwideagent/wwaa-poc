"""Standard-library HTML parsing for the scripted user's visible-page model."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from html.parser import HTMLParser

_VOID_ELEMENTS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)
_INVISIBLE_ELEMENTS = frozenset({"script", "style", "template", "noscript"})


@dataclass
class Element:
    """One parsed HTML element; text children remain separate from child elements."""

    tag: str
    attrs: dict[str, str]
    parent: Element | None = None
    children: list[Element | str] = dataclass_field(default_factory=list)

    def descendants(self) -> Iterator[Element]:
        """Yield this element and its element children in document order."""
        yield self
        for child in self.children:
            if isinstance(child, Element):
                yield from child.descendants()


class _TreeParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Element("document", {})
        self.stack = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        element = Element(tag.lower(), {key: value or "" for key, value in attrs}, self.stack[-1])
        self.stack[-1].children.append(element)
        if tag.lower() not in _VOID_ELEMENTS:
            self.stack.append(element)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        element = Element(tag.lower(), {key: value or "" for key, value in attrs}, self.stack[-1])
        self.stack[-1].children.append(element)

    def handle_endtag(self, tag: str) -> None:
        wanted = tag.lower()
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == wanted:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        self.stack[-1].children.append(data)


@dataclass(frozen=True)
class LinkData:
    """A link, its human-accessible label, and its nearest card's visible text."""

    href: str
    label: str
    context: str


@dataclass(frozen=True)
class FieldData:
    """One form control that a person could edit or that a form would submit."""

    name: str
    label: str
    value: str
    input_type: str
    disabled: bool
    checked: bool
    options: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ButtonData:
    """A submit control within a form."""

    label: str
    name: str
    value: str
    disabled: bool


@dataclass(frozen=True)
class FormData:
    """The submission attributes and controls of one parsed form."""

    action: str
    method: str
    enctype: str
    fields: tuple[FieldData, ...]
    buttons: tuple[ButtonData, ...]


@dataclass(frozen=True)
class Document:
    """Parsed page text, links, forms, and explicitly identified text elements."""

    text: str
    links: tuple[LinkData, ...]
    forms: tuple[FormData, ...]
    identified_text: dict[str, str]


def normalized_text(element: Element) -> str:
    """Return visible descendant text with browser-like whitespace collapsing."""
    parts: list[str] = []

    def collect(node: Element) -> None:
        if node.tag in _INVISIBLE_ELEMENTS or "hidden" in node.attrs:
            return
        if node.tag == "input" and node.attrs.get("type", "text").lower() not in {
            "hidden",
            "password",
            "checkbox",
            "radio",
        }:
            parts.append(node.attrs.get("value", ""))
        for child in node.children:
            if isinstance(child, Element):
                collect(child)
            else:
                parts.append(child)

    collect(element)
    return " ".join("".join(parts).split())


def _label_text(element: Element) -> str:
    """Return label wording without the current value of its embedded controls."""
    parts: list[str] = []

    def collect(node: Element) -> None:
        if node.tag in _INVISIBLE_ELEMENTS | {"input", "select", "textarea"}:
            return
        for child in node.children:
            if isinstance(child, Element):
                collect(child)
            else:
                parts.append(child)

    collect(element)
    return " ".join("".join(parts).split())


def parse_document(source: str) -> Document:
    """Parse one HTML page without executing markup or loading subresources."""
    parser = _TreeParser()
    parser.feed(source)
    parser.close()
    elements = list(parser.root.descendants())
    by_id = {element.attrs["id"]: element for element in elements if element.attrs.get("id")}

    def aria_name(element: Element) -> str:
        labelled_by = element.attrs.get("aria-labelledby", "")
        if labelled_by:
            return " ".join(normalized_text(by_id[token]) for token in labelled_by.split() if token in by_id)
        return element.attrs.get("aria-label", "").strip()

    def accessible_name(element: Element) -> str:
        return aria_name(element) or normalized_text(element)

    label_for = {
        element.attrs["for"]: _label_text(element)
        for element in elements
        if element.tag == "label" and element.attrs.get("for")
    }

    def wrapping_label(element: Element) -> str:
        parent = element.parent
        while parent is not None:
            if parent.tag == "label":
                return _label_text(parent)
            parent = parent.parent
        return ""

    def field_label(element: Element) -> str:
        direct = aria_name(element)
        if direct:
            return direct
        element_id = element.attrs.get("id", "")
        return label_for.get(element_id) or wrapping_label(element)

    def field_value(element: Element) -> str:
        if element.tag == "textarea":
            return normalized_text(element)
        if element.tag == "select":
            options = list(element.descendants())
            choices = [option for option in options if option.tag == "option" and "disabled" not in option.attrs]
            selected = next((option for option in choices if "selected" in option.attrs), choices[0] if choices else None)
            if selected is None:
                return ""
            return selected.attrs.get("value", normalized_text(selected))
        return element.attrs.get("value", "")

    def select_options(element: Element) -> tuple[tuple[str, str], ...]:
        if element.tag != "select":
            return ()
        return tuple(
            (option.attrs.get("value", normalized_text(option)), normalized_text(option))
            for option in element.descendants()
            if option.tag == "option"
        )

    forms: list[FormData] = []
    for form in (element for element in elements if element.tag == "form"):
        controls = [
            element
            for element in form.descendants()
            if element is not form and element.tag in {"input", "textarea", "select", "button"}
        ]
        fields: list[FieldData] = []
        buttons: list[ButtonData] = []
        for control in controls:
            input_type = control.attrs.get("type", "text" if control.tag == "input" else control.tag).lower()
            if control.tag == "button" or (control.tag == "input" and input_type in {"submit", "button", "reset", "image"}):
                label = accessible_name(control) or control.attrs.get("value", "")
                buttons.append(
                    ButtonData(
                        label=label,
                        name=control.attrs.get("name", ""),
                        value=control.attrs.get("value", ""),
                        disabled="disabled" in control.attrs,
                    )
                )
                continue
            fields.append(
                FieldData(
                    name=control.attrs.get("name", ""),
                    label=field_label(control),
                    value=field_value(control),
                    input_type=input_type,
                    disabled="disabled" in control.attrs,
                    checked="checked" in control.attrs,
                    options=select_options(control),
                )
            )
        forms.append(
            FormData(
                action=form.attrs.get("action", ""),
                method=form.attrs.get("method", "get").upper(),
                enctype=form.attrs.get("enctype", "application/x-www-form-urlencoded").lower(),
                fields=tuple(fields),
                buttons=tuple(buttons),
            )
        )

    def link_context(element: Element) -> str:
        parent = element.parent
        while parent is not None:
            if parent.tag in {"article", "section", "li"}:
                return normalized_text(parent)
            parent = parent.parent
        return ""

    links = tuple(
        LinkData(href=element.attrs["href"], label=accessible_name(element), context=link_context(element))
        for element in elements
        if element.tag == "a" and element.attrs.get("href")
    )
    identified = {
        element.attrs["id"]: normalized_text(element)
        for element in elements
        if element.attrs.get("id") and element.tag not in {"input", "textarea", "select"}
    }
    return Document(
        text=normalized_text(parser.root),
        links=links,
        forms=tuple(forms),
        identified_text=identified,
    )


def find_link(document: Document, label: str, *, within: str = "") -> LinkData:
    """Find exactly one link by accessible name and optional containing-card text."""
    matches = [
        link
        for link in document.links
        if link.label == label and (not within or within in link.context)
    ]
    if len(matches) > 1 and len({link.href for link in matches}) == 1:
        return matches[0]
    if len(matches) != 1:
        raise LookupError(f"expected one link labelled {label!r}, found {len(matches)}")
    return matches[0]


def find_form(document: Document, button_label: str) -> tuple[FormData, ButtonData]:
    """Find exactly one form through its submit button's accessible name."""
    matches = [
        (form, button)
        for form in document.forms
        for button in form.buttons
        if button.label == button_label
    ]
    if len(matches) != 1:
        raise LookupError(f"expected one submit button labelled {button_label!r}, found {len(matches)}")
    return matches[0]


def fill_values(form: FormData, values: dict[str, str]) -> dict[str, str]:
    """Resolve field labels or names to values, rejecting unknown and ambiguous controls."""
    resolved: dict[str, str] = {}
    for label, value in values.items():
        matches = [field for field in form.fields if not field.disabled and label in {field.label, field.name}]
        if len(matches) != 1:
            raise LookupError(f"expected one editable field labelled {label!r}, found {len(matches)}")
        field = matches[0]
        if not field.name:
            raise LookupError(f"field labelled {label!r} has no submission name")
        if field.input_type == "select" and value not in {item for pair in field.options for item in pair}:
            raise ValueError(f"{value!r} is not an option for field {label!r}")
        if field.options:
            value = next((option_value for option_value, option_label in field.options if value in {option_value, option_label}), value)
        resolved[field.name] = value
    return resolved


def successful_controls(form: FormData, button: ButtonData, overrides: dict[str, str]) -> list[tuple[str, str]]:
    """Return the controls a browser would submit for one clicked button."""
    if button.disabled:
        raise ValueError(f"submit button {button.label!r} is disabled")
    controls: list[tuple[str, str]] = []
    for field in form.fields:
        if field.disabled or not field.name or field.name in overrides:
            continue
        if field.input_type in {"checkbox", "radio"} and not field.checked:
            continue
        if field.input_type in {"file", "button", "reset"}:
            continue
        controls.append((field.name, field.value))
    controls.extend(overrides.items())
    if button.name:
        controls.append((button.name, button.value))
    return controls
