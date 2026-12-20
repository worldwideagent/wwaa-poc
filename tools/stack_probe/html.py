# ruff: noqa: UP006, UP031, UP035, UP045
"""Bounded standard-library HTML crawling and security marker extraction."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set, Tuple

from tools.stack_probe.access import AccessError, HTTPResult, StackAccess

CSS_URL = re.compile(r"url\(\s*(['\"]?)(.*?)\1\s*\)", re.IGNORECASE)
URL_ATTRIBUTES = {"src", "href", "action", "formaction", "poster"}


@dataclass
class AmountMarker:
    path: str
    display: str
    node_route: str
    node_pointer: str
    actual_text: str = ""


@dataclass
class ScriptMarker:
    path: str
    attributes: Dict[str, str]
    text: str = ""


@dataclass
class FormMarker:
    path: str
    action: str
    method: str
    fields: Dict[str, str] = field(default_factory=dict)
    displayed_code: str = ""


class PageParser(HTMLParser):
    def __init__(self, path: str):
        super().__init__(convert_charrefs=True)
        self.path = path
        self.issues: List[str] = []
        self.references: List[Tuple[str, str, str]] = []
        self.links: List[str] = []
        self.amounts: List[AmountMarker] = []
        self.forms: List[FormMarker] = []
        self.scripts: List[ScriptMarker] = []
        self.metas: List[Dict[str, str]] = []
        self.demo_banner = False
        self.outside_text = ""
        self.approval_code = ""
        self._amount: Optional[AmountMarker] = None
        self._form: Optional[FormMarker] = None
        self._script: Optional[ScriptMarker] = None
        self._quiet: List[str] = []
        self._approval_depth = 0

    def handle_starttag(self, tag: str, attrs_list: List[Tuple[str, Optional[str]]]) -> None:
        attrs = {key.lower(): value or "" for key, value in attrs_list}
        lower_tag = tag.lower()
        if lower_tag == "script":
            self._script = ScriptMarker(self.path, attrs)
            self.scripts.append(self._script)
        if lower_tag == "meta":
            self.metas.append(attrs)
        for name, value in attrs.items():
            if name.startswith("on"):
                self.issues.append("%s <%s> has inline handler %s" % (self.path, lower_tag, name))
            if name in URL_ATTRIBUTES:
                self.references.append((lower_tag, name, value))
                if value.strip().lower().startswith("javascript:"):
                    self.issues.append("%s <%s %s> uses javascript: URL" % (self.path, lower_tag, name))
            if name == "style":
                for match in CSS_URL.finditer(value):
                    self.references.append((lower_tag, "style url()", match.group(2)))
        if lower_tag == "a" and "href" in attrs:
            self.links.append(attrs["href"])
        if lower_tag == "link" and "href" in attrs:
            self.links.append(attrs["href"])
        if "src" in attrs:
            self.links.append(attrs["src"])
        if attrs.get("data-wwaa-demo-hooks", "").lower() in ("1", "true", "on", "enabled"):
            self.demo_banner = True
        if attrs.get("id") == "hook-banner":
            self.demo_banner = True
        if lower_tag == "script" or "data-wwaa-amount" in attrs:
            self._quiet.append(lower_tag)
        if "data-wwaa-amount" in attrs:
            marker = AmountMarker(
                self.path,
                attrs["data-wwaa-amount"],
                attrs.get("data-wwaa-node-route", ""),
                attrs.get("data-wwaa-node-pointer", ""),
            )
            self.amounts.append(marker)
            self._amount = marker
        if attrs.get("id") == "approval-code-display" or self._approval_depth:
            self._approval_depth += 1
        if lower_tag == "form":
            self._form = FormMarker(self.path, attrs.get("action", ""), attrs.get("method", "get").lower())
            self.forms.append(self._form)
        if lower_tag == "input" and self._form is not None and attrs.get("name"):
            self._form.fields[attrs["name"]] = attrs.get("value", "")

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() == "form":
            self._form = None
        if self._amount is not None:
            self._amount = None
        if tag.lower() == "script":
            self._script = None

    def handle_endtag(self, tag: str) -> None:
        lower_tag = tag.lower()
        if lower_tag == "form":
            self._form = None
        if lower_tag == "script":
            self._script = None
        if self._quiet and self._quiet[-1] == lower_tag:
            self._quiet.pop()
        if self._approval_depth:
            self._approval_depth -= 1
        self._amount = None

    def handle_data(self, data: str) -> None:
        if self._amount is not None:
            self._amount.actual_text += data
        if self._script is not None:
            self._script.text += data
        if self._approval_depth:
            self.approval_code += data
        if not self._quiet:
            self.outside_text += data


@dataclass
class CrawledPage:
    path: str
    response: HTTPResult
    parser: PageParser


@dataclass
class Crawl:
    origin: str
    pages: Dict[str, CrawledPage] = field(default_factory=dict)
    problems: List[str] = field(default_factory=list)
    truncated: bool = False


def origin_parts(origin: str) -> Tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(origin)
    return parsed.scheme or "http", parsed.hostname or "", parsed.port or (443 if parsed.scheme == "https" else 80)


def same_origin(reference: str, origin: str, aliases: Set[str]) -> bool:
    if not reference or reference.startswith("#"):
        return True
    parsed = urllib.parse.urlsplit(reference)
    if not parsed.scheme and not parsed.netloc:
        return True
    scheme, host, port = origin_parts(origin)
    if parsed.scheme and parsed.scheme != scheme:
        return False
    candidate_port = parsed.port or (443 if parsed.scheme == "https" else port)
    return parsed.hostname in aliases | {host, "127.0.0.1", "localhost"} and candidate_port == port


def local_path(reference: str, current: str, origin: str, aliases: Set[str]) -> Optional[str]:
    if not same_origin(reference, origin, aliases):
        return None
    absolute = urllib.parse.urljoin(origin + current, reference)
    parsed = urllib.parse.urlsplit(absolute)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return path


def crawl(
    access: StackAccess,
    port: int,
    origin: str,
    aliases: Set[str],
    start: str = "/",
    limit: int = 20,
) -> Crawl:
    result = Crawl(origin)
    queue = [start]
    seen = set()
    while queue and len(result.pages) < limit:
        path = queue.pop(0)
        path = path.split("#", 1)[0]
        if path in seen:
            continue
        seen.add(path)
        try:
            # A rendered trip or earnings page can require several node reads.
            # Use the story's page budget even on a busy Docker host.
            response = access.fetch_url(port, path, timeout=30.0)
        except (AccessError, OSError) as exc:
            result.problems.append("%s fetch failed: %s" % (path, type(exc).__name__))
            continue
        parser = PageParser(path)
        content_type = response.headers.get("content-type", "")
        if "html" in content_type.lower() or response.body.lstrip().lower().startswith(("<!doctype html", "<html")):
            parser.feed(response.body)
            parser.close()
        if "css" in content_type.lower() or path.split("?", 1)[0].endswith(".css"):
            for match in CSS_URL.finditer(response.body):
                parser.references.append(("style", "url()", match.group(2)))
        result.pages[path] = CrawledPage(path, response, parser)
        if response.status in (301, 302, 303, 307, 308):
            location = response.headers.get("location", "")
            parser.references.append(("http", "location", location))
            if not location:
                result.problems.append("%s redirect without Location" % path)
            else:
                destination = local_path(location, path, origin, aliases)
                if destination is None:
                    result.problems.append("%s redirects to other origin %s" % (path, location))
                elif destination not in seen and destination not in queue:
                    queue.append(destination)
            continue
        if response.status != 200:
            result.problems.append("%s returned HTTP %d" % (path, response.status))
            continue
        for reference in parser.links:
            destination = local_path(reference, path, origin, aliases)
            if destination is not None and destination not in seen and destination not in queue:
                queue.append(destination)
    if queue:
        result.truncated = True
    return result


def _explicit_origin(reference: str) -> Optional[str]:
    parsed = urllib.parse.urlsplit(reference)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.port is None:
        return None
    return "%s://%s:%d" % (parsed.scheme.lower(), parsed.hostname.lower(), parsed.port)


def crawl_issues(
    crawl_result: Crawl,
    allowed_script: Optional[str] = None,
    check_scripts: bool = True,
    allowed_navigation: Optional[Set[str]] = None,
    console_origin: str = "",
) -> List[str]:
    problems = list(crawl_result.problems)
    aliases = {origin_parts(crawl_result.origin)[1]}
    allowed = {_explicit_origin(item) for item in (allowed_navigation or set())}
    allowed.discard(None)
    on_console = bool(console_origin) and _explicit_origin(crawl_result.origin) == _explicit_origin(console_origin)
    for path, page in sorted(crawl_result.pages.items()):
        problems.extend(page.parser.issues)
        if check_scripts:
            for script in page.parser.scripts:
                source = script.attributes.get("src", "")
                if source != allowed_script or script.text.strip():
                    label = " src=" + source if source else " inline"
                    problems.append("%s contains forbidden <script%s>" % (path, label))
        for tag, attribute, reference in page.parser.references:
            # Application pages may link to the inspector and the owner console.
            # The console itself keeps the no-remote-links rule. Every other
            # attribute stays strictly same-origin.
            target = _explicit_origin(reference)
            if (
                not on_console
                and (tag, attribute) == ("a", "href")
                and target is not None
                and target in allowed
            ):
                continue
            if not same_origin(reference, crawl_result.origin, aliases):
                problems.append("%s <%s %s> references other origin %s" % (path, tag, attribute, reference))
    return problems


def _sha384_token(body: str) -> str:
    """sha384 SRI token of a UTF-8 response body.

    The loopback fetch decodes as UTF-8. The vendored htmx file is UTF-8, so this
    digest matches the file bytes the page pins with its integrity attribute.
    """
    digest = hashlib.sha384(body.encode("utf-8")).digest()
    return "sha384-" + base64.b64encode(digest).decode("ascii")


def _script_filename(source: str) -> str:
    return urllib.parse.urlsplit(source).path.rsplit("/", 1)[-1]


def _htmx_config_problem(page: CrawledPage) -> Optional[str]:
    """htmx reads the first htmx-config meta before it inserts indicator styles.

    The crawler runs no JavaScript, so that meta is the marker. A later meta
    cannot repair an earlier one, matching querySelector.
    """
    referenced = any(_script_filename(script.attributes.get("src", "")) == "htmx.min.js" for script in page.parser.scripts)
    if not referenced:
        return None
    configs = [meta.get("content", "") for meta in page.parser.metas if meta.get("name", "").lower() == "htmx-config"]
    if not configs:
        return "%s references htmx.min.js without an htmx-config meta setting includeIndicatorStyles to false" % page.path
    try:
        parsed = json.loads(configs[0])
    except ValueError:
        return "%s htmx-config meta is not JSON and does not set includeIndicatorStyles to false" % page.path
    if not isinstance(parsed, dict) or parsed.get("includeIndicatorStyles") is not False:
        return "%s htmx-config does not set includeIndicatorStyles to false" % page.path
    return None


def script_asset_issues(access: StackAccess, port: int, crawl_result: Crawl) -> List[str]:
    """Same-origin script bodies must answer 200 and match their sha384 integrity.

    A page that loads htmx.min.js must set includeIndicatorStyles false. The CSP
    forbids the inline style htmx would otherwise insert, and this crawler cannot
    see that insertion because it does not run JavaScript.
    """
    problems = []
    aliases = {origin_parts(crawl_result.origin)[1]}
    for path, page in sorted(crawl_result.pages.items()):
        config_problem = _htmx_config_problem(page)
        if config_problem:
            problems.append(config_problem)
        for script in page.parser.scripts:
            source = script.attributes.get("src", "")
            if not source:
                continue
            destination = local_path(source, path, crawl_result.origin, aliases)
            if destination is None:
                continue
            try:
                response = access.fetch_url(port, destination)
            except (AccessError, OSError) as exc:
                problems.append("%s script %s fetch failed: %s" % (path, destination, type(exc).__name__))
                continue
            if response.status != 200:
                problems.append("%s script %s returned HTTP %d" % (path, destination, response.status))
                continue
            tokens = [token for token in script.attributes.get("integrity", "").split() if token.startswith("sha384-")]
            if not tokens:
                problems.append("%s script %s has no sha384 integrity" % (path, destination))
            elif _sha384_token(response.body) not in tokens:
                problems.append("%s script %s sha384 does not match integrity" % (path, destination))
    return problems


def json_pointer(document: object, pointer: str) -> Tuple[Optional[object], Optional[str]]:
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
                return None, "list index %s is absent" % token
        else:
            return None, "token %s is absent" % token
    return current, None
