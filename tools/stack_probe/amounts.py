# ruff: noqa: UP006, UP031, UP035, UP045
"""Rule 15: marked on-screen amounts must equal node display strings exactly."""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple

from tools.stack_probe import snippets
from tools.stack_probe.access import StackAccess
from tools.stack_probe.contracts import concrete_route_exists
from tools.stack_probe.core import (
    NOT_RUN,
    StackProbeOptions,
    app_pairs,
    exec_json,
    failures,
    listener_port,
    outcome,
    published_ports,
    running_containers,
)
from tools.stack_probe.html import crawl, json_pointer


# Ruling 17 node display: six fractional digits, optional asset code.
AMOUNT_TEXT = re.compile(r"(?<![\w.])[0-9]+\.[0-9]{6}(?: [A-Z][A-Z0-9]*)?(?!\w)")


def _options(options: Optional[StackProbeOptions]) -> StackProbeOptions:
    return options if options is not None else StackProbeOptions()


def parse_node_route(value: str) -> Tuple[Optional[Tuple[str, str]], Optional[str]]:
    """Split an amount marker route into GET and a concrete path.

    Apps set ``data-wwaa-node-route`` to ``GET /path``. Markers that still
    carry only the path stay valid and are read with GET. Any other method
    is not a balance read.
    """
    if " " in value:
        method, path = value.split(" ", 1)
        if not method or not path or " " in path or path[:1].isspace():
            return None, "expected '<METHOD> <path>' with one space, or an absolute path"
        if method != "GET":
            return None, "amount route method must be uppercase GET"
    else:
        method, path = "GET", value
    if not path.startswith("/") or any(char.isspace() for char in path):
        return None, "amount route path must be absolute and contain no whitespace"
    if "?" in path or "#" in path:
        return None, "amount route path must not contain a query string or fragment"
    return (method, path), None


def node_amounts(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    ports = published_ports(manifest, opts)
    problems = []
    unavailable = []
    notes: List[str] = []
    checked = 0
    for _volume, _runtime, node, app in app_pairs(manifest):
        if app not in running or node not in running or app not in ports:
            unavailable.append("%s/%s page or container unavailable" % (app, node))
            continue
        publication = next(item for item in manifest["published_ports"] if item["backend"] == app)
        origin = "http://%s:%d" % (publication["alias"], ports[app])
        result = crawl(access, ports[app], origin, {publication["alias"]}, limit=20)
        markers = [marker for page in result.pages.values() for marker in page.parser.amounts]
        if not markers:
            # Ruling 22: an empty start is a state, not a failure. A crawl that
            # never saw the pages, or a truncated crawl, stays unavailable.
            if result.problems or result.truncated:
                unavailable.append(
                    "%s has no data-wwaa-amount/data-wwaa-node-route/data-wwaa-node-pointer markers" % app
                )
                continue
            unmarked = []
            for path, page in sorted(result.pages.items()):
                for match in AMOUNT_TEXT.finditer(page.parser.outside_text):
                    unmarked.append((path, match.group(0)))
            if unmarked:
                for path, text in unmarked:
                    problems.append("%s %s shows unmarked amount %s" % (app, path, text))
            else:
                notes.append("%s shows no amounts" % app)
            continue
        documents = {}
        for marker in markers:
            if not marker.node_route or not marker.node_pointer:
                problems.append("%s %s amount marker lacks node route or JSON pointer" % (app, marker.path))
                continue
            if marker.actual_text.strip() != marker.display:
                problems.append("%s %s visible amount %r != marker display %r" % (
                    app, marker.path, marker.actual_text.strip(), marker.display))
            parsed_route, route_error = parse_node_route(marker.node_route)
            if parsed_route is None:
                problems.append("%s %s amount route %s: %s" % (
                    app, marker.path, marker.node_route, route_error))
                continue
            method, concrete_path = parsed_route
            api = opts.snapshots.get("api") or {}
            if not concrete_route_exists(api, concrete_path, method.lower()):
                problems.append("%s %s amount route %s is absent from the committed API snapshot" % (
                    app, marker.path, marker.node_route))
                continue
            if not marker.node_pointer.rsplit("/", 1)[-1].endswith("_display"):
                problems.append("%s %s pointer %s does not name a <field>_display string" % (
                    app, marker.path, marker.node_pointer))
                continue
            if marker.node_route not in documents:
                service = (manifest.get("services") or {}).get(node) or {}
                port = None
                for item in service.get("endpoints") or []:
                    for listener in item.get("listeners") or []:
                        if listener.get("name") == "api":
                            port = listener_port(listener, opts)
                container = str(running[app].get("Name") or "").lstrip("/")
                answer, error = exec_json(
                    access,
                    container,
                    snippets.HTTP,
                    {"url": "http://%s:%s%s" % (node, port, concrete_path), "method": method, "token_file": True},
                    timeout=10.0,
                )
                if error or not isinstance(answer, dict) or answer.get("status") != 200:
                    unavailable.append("%s node route %s: HTTP %s (%s)" % (
                        app, marker.node_route, (answer or {}).get("status"), error))
                    documents[marker.node_route] = None
                else:
                    try:
                        documents[marker.node_route] = json.loads(answer.get("body") or "")
                    except ValueError:
                        unavailable.append("%s node route %s returned invalid JSON" % (app, marker.node_route))
                        documents[marker.node_route] = None
            document = documents[marker.node_route]
            if document is None:
                continue
            supplied, pointer_error = json_pointer(document, marker.node_pointer)
            if pointer_error or not isinstance(supplied, str):
                problems.append("%s %s node pointer %s on %s is unavailable: %s" % (
                    app, marker.path, marker.node_pointer, marker.node_route, pointer_error or "not a string"))
                continue
            checked += 1
            if marker.actual_text.strip() != supplied or marker.display != supplied:
                problems.append("%s %s amount %r != node-supplied display %r at %s#%s" % (
                    app, marker.path, marker.actual_text.strip(), supplied, marker.node_route, marker.node_pointer))
    if problems:
        return failures(15, "amounts.node-values", problems, "", opts)
    if unavailable:
        return outcome(15, "amounts.node-values", NOT_RUN, "; ".join(unavailable[:20]), opts)
    if checked == 0:
        return outcome(15, "amounts.node-values", NOT_RUN, "no marked app amounts", opts)
    detail = "%d on-screen amounts equal node display strings" % checked
    if notes:
        detail += "; " + "; ".join(notes)
    return outcome(15, "amounts.node-values", "PASS", detail, opts)
