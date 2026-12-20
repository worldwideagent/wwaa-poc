"""A strict, HTML-only page driver for scripted people using the demo.

Each instance is one persona and owns one ``httpx`` cookie jar. It follows only
links and forms found on loaded pages, configured entry pages, and same-origin
redirects. This is PoC harness machinery, not a browser or a protocol client.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

import httpx

from ._html import Document, fill_values, find_form, find_link, parse_document, successful_controls

OriginKey = tuple[str, str, int]


class BrowserError(RuntimeError):
    """Base error for a page action that cannot be completed safely."""


class UnreachableURLError(BrowserError):
    """Raised when a script tries to bypass links, forms, entries, or redirects."""


class ForeignOriginError(BrowserError):
    """Raised when a URL leaves the page origins configured for this persona."""


class ExpectationError(BrowserError):
    """Raised when visible page text does not contain required text."""

    def __init__(self, expected: str, page: Page) -> None:
        self.expected = expected
        self.page_text = page.text
        super().__init__(f"expected visible text {expected!r}; page excerpt: {page.excerpt()!r}")


def _origin_key(url: str) -> OriginKey:
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"} or parsed.hostname is None:
        raise ForeignOriginError(f"not an HTTP page URL: {url!r}")
    if parsed.username or parsed.password:
        raise ForeignOriginError("page URLs containing credentials are refused")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ForeignOriginError(f"invalid page URL port: {url!r}") from exc
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return parsed.scheme.lower(), parsed.hostname.lower(), port


def _origin_text(url: str) -> str:
    scheme, host, port = _origin_key(url)
    default = 443 if scheme == "https" else 80
    netloc = host if port == default else f"{host}:{port}"
    return f"{scheme}://{netloc}"


def _normalized_url(url: str) -> str:
    _origin_key(url)
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    scheme, _, port = _origin_key(url)
    default = 443 if scheme == "https" else 80
    netloc = host if port == default else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))


@dataclass
class Page:
    """One loaded HTML page and the actions its markup makes available."""

    browser: Browser
    url: str
    text: str
    referrer_policy: str
    document: Document
    _edits: dict[str, dict[str, str]] = field(default_factory=dict)

    def excerpt(self, limit: int = 280) -> str:
        """Return short visible text, redacting explicitly identified codes and tokens."""
        text = self.text
        for element_id, value in self.document.identified_text.items():
            if value and ("code" in element_id.lower() or "token" in element_id.lower()):
                text = text.replace(value, "[redacted]")
        return text if len(text) <= limit else text[:limit] + "…"

    def expect(self, *expected: str) -> Page:
        """Require every string in the page's normalized visible text."""
        for text in expected:
            if " ".join(text.split()) not in self.text:
                raise ExpectationError(text, self)
        return self

    def fill(self, field: str, value: str, *, form: str) -> Page:
        """Validate and remember an edit for the next submission of this form."""
        self.browser.fill(form, {field: value})
        self._edits.setdefault(form, {})[field] = value
        return self

    def submit(self, button: str, *, fields: Mapping[str, str] | None = None) -> Page:
        """Submit this page's form through its named button."""
        return self.browser.submit(button, fields=fields)

    def click(self, label: str, *, within: str = "") -> Page:
        """Follow this page's link with the given visible or accessible name."""
        return self.browser.click(label, within=within)

    def text_for_id(self, element_id: str) -> str:
        """Read visible text from an explicitly identified page element."""
        try:
            value = self.document.identified_text[element_id]
        except KeyError as exc:
            raise BrowserError(f"page has no visible element with id {element_id!r}") from exc
        if not value:
            raise BrowserError(f"page element {element_id!r} has no visible text")
        return value


class Browser:
    """Drive one persona through reachable HTML pages using a private cookie jar."""

    def __init__(
        self,
        persona: str,
        entries: Iterable[str],
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.persona = persona
        self._entries: dict[OriginKey, str] = {}
        self._allowed: set[OriginKey] = set()
        self._reachable: set[str] = set()
        for entry in entries:
            normalized = _normalized_url(entry)
            key = _origin_key(normalized)
            self._entries[key] = normalized
            self._allowed.add(key)
            self._reachable.add(normalized)
        if not self._entries:
            raise ValueError("a browser needs at least one configured entry page")
        self._client = httpx.Client(transport=transport, timeout=timeout, follow_redirects=False)
        self._page: Page | None = None

    @property
    def page(self) -> Page:
        """Return the persona's current page, or fail before any page was opened."""
        if self._page is None:
            raise BrowserError(f"{self.persona} has not opened an entry page")
        return self._page

    def close(self) -> None:
        """Close this persona's HTTP client and cookie jar."""
        self._client.close()

    def __enter__(self) -> Browser:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()

    def open_entry(self, origin: str) -> Page:
        """Open the configured entry URL for one allowed public page origin."""
        key = _origin_key(origin)
        try:
            entry = self._entries[key]
        except KeyError as exc:
            raise ForeignOriginError(f"{origin!r} is not a configured page origin") from exc
        return self._request("GET", entry)

    def get(self, url: str) -> Page:
        """Reload or open a URL only if a page already made that exact URL reachable."""
        return self._request("GET", url)

    def reload(self) -> Page:
        """Reload the current page without inventing a new destination."""
        return self.get(self.page.url)

    def click(self, label: str, *, within: str = "") -> Page:
        """Follow exactly one link by accessible name and optional card text."""
        link = find_link(self.page.document, label, within=within)
        target = self._target(self.page.url, link.href)
        return self._request("GET", target)

    def download(self, label: str) -> bytes:
        """Accept a private JSON attachment only from a discovered POST form."""
        form, button = find_form(self.page.document, label)
        if form.method != "POST" or form.enctype != "application/x-www-form-urlencoded":
            raise BrowserError("expected an attachment POST")
        url = self._check_target(self._target(self.page.url, form.action))
        response = self._client.post(
            url, headers=self._headers("POST", url, self.page, form.enctype),
            content=urlencode(successful_controls(form, button, {})).encode("ascii"),
        )
        if (response.status_code != 200 or not response.headers.get("content-type", "").startswith("application/json")
                or not response.headers.get("content-disposition", "").startswith("attachment")
                or not 0 < len(response.content) <= 16 * 1024 * 1024):
            raise BrowserError(f"expected private bundle attachment, received HTTP {response.status_code}")
        return response.content

    def upload(self, label: str, field: str, content: bytes) -> Page:
        """Attach the original bytes to a visible multipart form."""
        form, button = find_form(self.page.document, label)
        if (form.method != "POST" or form.enctype != "multipart/form-data" or
                not any(f.name == field and f.input_type == "file" and not f.disabled for f in form.fields)):
            raise BrowserError("expected a file upload")
        return self._request("POST", self._target(self.page.url, form.action),
                             controls=successful_controls(form, button, {}), enctype=form.enctype,
                             attachment=(field, content))

    def fill(self, button: str, fields: Mapping[str, str]) -> None:
        """Check that all named edits exist on the selected form."""
        form, _ = find_form(self.page.document, button)
        fill_values(form, dict(fields))

    def submit(self, button_label: str, *, fields: Mapping[str, str] | None = None) -> Page:
        """Submit real form controls, hidden anti-forgery fields, and supplied edits."""
        form, button = find_form(self.page.document, button_label)
        edits = dict(self.page._edits.get(button_label, {}))
        edits.update(fields or {})
        overrides = fill_values(form, edits)
        controls = successful_controls(form, button, overrides)
        target = self._target(self.page.url, form.action or self.page.url)
        if form.method not in {"GET", "POST"}:
            raise BrowserError(f"unsupported form method {form.method!r}")
        return self._request(form.method, target, controls=controls, enctype=form.enctype)

    def expect(self, *expected: str) -> Page:
        """Assert text on the current page."""
        return self.page.expect(*expected)

    def poll(
        self,
        *expected: str,
        attempts: int = 8,
        interval: float = 0.25,
        timeout: float = 5.0,
        retry_while: str | None = None,
    ) -> Page:
        """Reload with GET, optionally only while the page shows a known waiting state."""
        if attempts < 1:
            raise ValueError("poll attempts must be at least one")
        if interval < 0 or timeout < 0:
            raise ValueError("poll interval and timeout cannot be negative")
        deadline = time.monotonic() + timeout
        for attempt in range(attempts):
            page = self.page if attempt == 0 else self.reload()
            try:
                return page.expect(*expected)
            except ExpectationError:
                if retry_while is not None and retry_while not in page.text:
                    raise
                if attempt + 1 == attempts:
                    raise
                if interval > 0:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise
                    time.sleep(min(interval, remaining))
        raise AssertionError("unreachable")

    def _target(self, base: str, reference: str) -> str:
        return _normalized_url(urljoin(base, reference))

    def _check_target(self, target: str) -> str:
        normalized = _normalized_url(target)
        key = _origin_key(normalized)
        if key not in self._allowed:
            raise ForeignOriginError(f"refusing URL outside configured page origins: {_origin_text(normalized)}")
        if normalized not in self._reachable:
            raise UnreachableURLError(f"refusing URL not obtained from an entry, link, form, or redirect: {normalized}")
        return normalized

    def _discover(self, page: Page) -> None:
        references = [link.href for link in page.document.links]
        references.extend(form.action for form in page.document.forms if form.action)
        for reference in references:
            try:
                target = self._target(page.url, reference)
            except BrowserError:
                continue
            if _origin_key(target) in self._allowed:
                self._reachable.add(target)
        self._reachable.add(page.url)

    def _headers(
        self,
        method: str,
        target: str,
        source: Page | None,
        enctype: str,
    ) -> dict[str, str]:
        headers = {"Accept": "text/html,application/xhtml+xml"}
        if source is not None:
            policy = source.referrer_policy.lower()
            same_origin = _origin_key(source.url) == _origin_key(target)
            if policy != "no-referrer" and (same_origin or policy != "same-origin"):
                headers["Referer"] = source.url if same_origin else _origin_text(source.url) + "/"
            if method != "GET":
                headers["Origin"] = _origin_text(source.url)
        if method == "POST" and enctype == "application/x-www-form-urlencoded":
            headers["Content-Type"] = enctype
        return headers

    def _request(
        self,
        method: str,
        url: str,
        *,
        controls: list[tuple[str, str]] | None = None,
        enctype: str = "application/x-www-form-urlencoded",
        attachment: tuple[str, bytes] | None = None,
    ) -> Page:
        target = self._check_target(url)
        source = self._page
        request_method = method
        request_controls = controls
        for _ in range(6):
            headers = self._headers(request_method, target, source, enctype)
            content = None
            data = None
            files = None
            params = None
            if request_method == "GET":
                if request_controls:
                    query = urlencode(request_controls)
                    separator = "&" if urlsplit(target).query else "?"
                    target = _normalized_url(target + separator + query)
                    self._reachable.add(target)
            elif enctype == "application/x-www-form-urlencoded":
                content = urlencode(request_controls or []).encode("ascii")
            elif enctype == "multipart/form-data":
                files = [(name, (None, value)) for name, value in request_controls or []]
                if attachment:
                    files.append((attachment[0], ("transfer.json", attachment[1], "application/json")))
            else:
                raise BrowserError(f"unsupported form content type {enctype!r}")
            response = self._client.request(
                request_method,
                target,
                headers=headers,
                content=content,
                data=data,
                files=files,
                params=params,
            )
            if response.status_code in {301, 302, 303, 307, 308}:
                if attachment and response.status_code in {307, 308}:
                    raise BrowserError("refusing to forward a private file")
                attachment = None
                location = response.headers.get("location")
                if not location:
                    raise BrowserError(f"redirect from {target} has no Location header")
                redirected = self._target(target, location)
                if _origin_key(redirected) != _origin_key(target):
                    raise ForeignOriginError("refusing a redirect to another origin")
                if _origin_key(redirected) not in self._allowed:
                    raise ForeignOriginError("refusing a redirect outside configured page origins")
                self._reachable.add(redirected)
                target = redirected
                if response.status_code == 303 or (
                    response.status_code in {301, 302} and request_method == "POST"
                ):
                    request_method = "GET"
                    request_controls = None
                continue
            if response.status_code < 200 or response.status_code >= 300:
                raise BrowserError(f"page request failed with HTTP {response.status_code}: {target}")
            content_type = response.headers.get("content-type", "")
            if "text/html" not in content_type.lower():
                raise BrowserError(f"expected an HTML page, received {content_type or 'no content type'}")
            document = parse_document(response.text)
            page = Page(
                browser=self,
                url=target,
                text=document.text,
                referrer_policy=response.headers.get("referrer-policy", "strict-origin-when-cross-origin"),
                document=document,
            )
            self._discover(page)
            self._page = page
            return page
        raise BrowserError("too many same-origin redirects")
