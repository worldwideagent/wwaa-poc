# ruff: noqa: UP006, UP031, UP035, UP045
"""Rule 11: trusted content, same-origin pages, and read/write governance."""
from __future__ import annotations

import json
import urllib.parse
from typing import Dict, Optional, Set, Tuple

from tools.stack_probe import snippets
from tools.stack_probe.access import AccessError, StackAccess
from tools.stack_probe.contracts import routes
from tools.stack_probe.core import (
    NOT_RUN,
    StackProbeOptions,
    exec_json,
    failures,
    listener_port,
    outcome,
    published_ports,
    running_containers,
)
from tools.stack_probe.html import Crawl, FormMarker, PageParser, crawl, crawl_issues, script_asset_issues

TRUSTED_BACKENDS = ("owner-console", "inspector")
INSPECTOR_HTMX = "/static/vendor/htmx.min.js"
NON_GET_METHODS = ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD")


def _options(options: Optional[StackProbeOptions]) -> StackProbeOptions:
    return options if options is not None else StackProbeOptions()


def _pages(manifest: Dict, opts: StackProbeOptions) -> Dict[str, Dict]:
    ports = published_ports(manifest, opts)
    descriptions = {}
    for item in manifest.get("published_ports") or []:
        backend = item["backend"]
        descriptions[backend] = {
            "port": ports[backend],
            "origin": "http://%s:%d" % (item["alias"], ports[backend]),
            "aliases": {item["alias"]},
        }
    return descriptions


def _handoff_origins(manifest: Dict, opts: StackProbeOptions) -> Tuple[Set[str], str]:
    """Inspector and owner-console origins an application page may link to."""
    ports = published_ports(manifest, opts)
    origins = set()
    console = ""
    for item in manifest.get("published_ports") or []:
        if item["backend"] not in ("inspector", "owner-console"):
            continue
        origin = "http://%s:%d" % (item["alias"], ports[item["backend"]])
        origins.add(origin)
        if item["backend"] == "owner-console":
            console = origin
    return origins, console


def _crawl(access: StackAccess, description: Dict) -> Crawl:
    return crawl(
        access,
        description["port"],
        description["origin"],
        set(description["aliases"]),
        limit=20,
    )


def trusted_content(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    problems = []
    unavailable = []
    count = 0
    for backend, description in _pages(manifest, opts).items():
        if backend not in TRUSTED_BACKENDS:
            continue
        result = _crawl(access, description)
        if not result.pages:
            unavailable.append("%s start page is unpublished" % backend)
            continue
        count += len(result.pages)
        allowed = INSPECTOR_HTMX if backend == "inspector" else None
        problems.extend(crawl_issues(result, allowed_script=allowed))
        problems.extend(script_asset_issues(access, description["port"], result))
    if problems:
        return failures(11, "pages.trusted-content", problems, "", opts)
    if unavailable:
        return outcome(11, "pages.trusted-content", NOT_RUN, "; ".join(unavailable), opts)
    return outcome(11, "pages.trusted-content", "PASS", (
        "%d trusted pages: console script-free; inspector htmx is sha384-pinned and indicator styles are off" % count
    ), opts)


def same_origin(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    problems = []
    unavailable = []
    count = 0
    handoff, console_origin = _handoff_origins(manifest, opts)
    for backend, description in _pages(manifest, opts).items():
        result = _crawl(access, description)
        if not result.pages:
            unavailable.append("%s start page is unpublished" % backend)
            continue
        count += len(result.pages)
        problems.extend(crawl_issues(
            result,
            check_scripts=False,
            allowed_navigation=handoff,
            console_origin=console_origin,
        ))
        problems.extend(script_asset_issues(access, description["port"], result))
    if problems:
        return failures(11, "pages.same-origin", problems, "", opts)
    if unavailable:
        return outcome(11, "pages.same-origin", NOT_RUN, "; ".join(unavailable), opts)
    return outcome(
        11, "pages.same-origin", "PASS",
        "%d pages across seven origins reference only their own origin; same-origin scripts match sha384; "
        "htmx pages set includeIndicatorStyles false" % count,
        opts,
    )


def security_headers(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    problems = []
    unavailable = []
    checked = 0
    for backend, description in _pages(manifest, opts).items():
        if backend not in TRUSTED_BACKENDS:
            continue
        result = _crawl(access, description)
        if not result.pages:
            unavailable.append("%s start page is unpublished" % backend)
            continue
        for path, page in result.pages.items():
            checked += 1
            headers = page.response.headers
            csp = headers.get("content-security-policy", "").lower().replace(" ", "")
            required_script = "script-src'self'" if backend == "inspector" else "script-src'none'"
            directives = [item.strip() for item in csp.split(";")]
            if required_script not in directives:
                problems.append("%s %s CSP does not set exactly %s" % (backend, path, required_script))
            if "frame-ancestors'none'" not in csp or headers.get("x-frame-options", "").upper() != "DENY":
                problems.append("%s %s does not forbid framing" % (backend, path))
    if problems:
        return failures(11, "pages.security-headers", problems, "", opts)
    if unavailable:
        return outcome(11, "pages.security-headers", NOT_RUN, "; ".join(unavailable), opts)
    return outcome(11, "pages.security-headers", "PASS", "%d trusted responses forbid script and framing" % checked, opts)


def inspector_methods(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    document = opts.snapshots.get("inspect")
    description = _pages(manifest, opts).get("inspector")
    if document is None or description is None:
        return outcome(11, "pages.inspector-get-only", NOT_RUN, "inspector snapshot or published port missing", opts)
    problems = []
    checked = 0
    for path in routes(document, "get"):
        for method in NON_GET_METHODS:
            try:
                response = access.fetch_url(description["port"], path, method=method, body="" if method != "HEAD" else None)
            except (AccessError, OSError) as exc:
                return outcome(11, "pages.inspector-get-only", NOT_RUN, "%s %s: %s" % (method, path, exc), opts)
            checked += 1
            if response.status != 405:
                problems.append("inspector %s %s returned %d, expected 405" % (method, path, response.status))
    return failures(11, "pages.inspector-get-only", problems, "%d non-GET requests returned 405" % checked, opts)


def _checkpoint(access: StackAccess, manifest: Dict, inspector: Dict, opts: StackProbeOptions):
    sequencer = (manifest.get("services") or {}).get("ledger-sequencer") or {}
    port = None
    for item in sequencer.get("endpoints") or []:
        for listener in item.get("listeners") or []:
            if listener.get("name") == "sequencer":
                port = listener_port(listener, opts)
    if port is None:
        return None, "ledger-sequencer mesh listener missing"
    container = str(inspector.get("Name") or "").lstrip("/")
    answer, error = exec_json(
        access,
        container,
        snippets.HTTP,
        {"url": "http://ledger-sequencer:%d/ledger/v1/checkpoints/latest" % port},
    )
    if error or not isinstance(answer, dict) or answer.get("status") != 200:
        return None, "checkpoint status %s (%s)" % ((answer or {}).get("status"), error)
    return answer.get("body") or "", None


def inspector_read_only(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    if "inspector" not in running:
        return outcome(11, "pages.inspector-read-only", NOT_RUN, "inspector is not running", opts)
    before, error = _checkpoint(access, manifest, running["inspector"], opts)
    if error:
        return outcome(11, "pages.inspector-read-only", NOT_RUN, error, opts)
    description = _pages(manifest, opts)["inspector"]
    result = _crawl(access, description)
    problems = list(result.problems)
    after, error = _checkpoint(access, manifest, running["inspector"], opts)
    if error:
        return outcome(11, "pages.inspector-read-only", NOT_RUN, error, opts)
    if before != after:
        problems.append("ledger latest checkpoint changed during inspector GET crawl")
    return failures(11, "pages.inspector-read-only", problems, "latest checkpoint is identical after %d GETs" % len(
        result.pages), opts)


_SEED_APP = "turnover-oracle-app"
_SEED_NODE = "maya-node"
_SEED_KEY = "boundary-probe-seed-maya"
_SEED_WINDOW = 168
_SEED_ASSET = "knc:fixture:wwaa-poc"
_SEED_LIMIT = "2000000000"


def _form_from_parser(parser: PageParser) -> Optional[FormMarker]:
    for form in parser.forms:
        if form.method == "post" and "/approve/" in form.action and "decision" in form.fields:
            return form
    return None


def _approval_form(crawl_result: Crawl) -> Optional[FormMarker]:
    for page in crawl_result.pages.values():
        found = _form_from_parser(page.parser)
        if found is not None:
            return found
    return None


def _api_port(manifest: Dict, node: str, opts: StackProbeOptions) -> Optional[int]:
    service = (manifest.get("services") or {}).get(node) or {}
    for item in service.get("endpoints") or []:
        for listener in item.get("listeners") or []:
            if listener.get("name") == "api":
                return listener_port(listener, opts)
    return None


def _load_json(answer: object) -> Optional[Dict]:
    if not isinstance(answer, dict):
        return None
    body = answer.get("body")
    if not isinstance(body, str) or not body:
        return None
    try:
        parsed = json.loads(body)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _http_ok(answer: object) -> bool:
    if not isinstance(answer, dict):
        return False
    try:
        status = int(answer.get("status") or 0)
    except (TypeError, ValueError):
        return False
    return 200 <= status < 300


def _seed_approval(
    access: StackAccess,
    manifest: Dict,
    opts: StackProbeOptions,
    description: Dict,
    running: Dict,
) -> Tuple[Optional[FormMarker], str, Optional[str]]:
    """POST one OBSERVE mandate request and load its console card.

    Ruling 22: expires_at is the principal watermark plus N epochs. The caller
    declines this request afterwards. A decline does not reach the ledger.
    """
    if _SEED_APP not in running or _SEED_NODE not in running:
        missing = _SEED_APP if _SEED_APP not in running else _SEED_NODE
        return None, "", "seed: %s is not running" % missing
    port = _api_port(manifest, _SEED_NODE, opts)
    if port is None:
        return None, "", "seed: %s api listener missing" % _SEED_NODE
    container = str(running[_SEED_APP].get("Name") or "").lstrip("/")
    base = "http://%s:%d" % (_SEED_NODE, port)
    principal, error = exec_json(
        access, container, snippets.HTTP,
        {"url": base + "/agent/v1/principal", "method": "GET", "token_file": True},
        timeout=10.0,
    )
    document = _load_json(principal)
    watermark = document.get("watermark") if document else None
    if error or not _http_ok(principal) or not str(watermark or "").isdigit():
        status = principal.get("status") if isinstance(principal, dict) else error
        return None, "", "seed: principal read failed (%s)" % status
    peers, error = exec_json(
        access, container, snippets.HTTP,
        {"url": base + "/agent/v1/peers", "method": "GET", "token_file": True},
        timeout=10.0,
    )
    peers_doc = _load_json(peers)
    peer_rows = peers_doc.get("peers") if peers_doc else None
    if error or not _http_ok(peers) or not isinstance(peer_rows, list):
        status = peers.get("status") if isinstance(peers, dict) else error
        return None, "", "seed: peers read failed (%s)" % status
    recipients = []
    for row in peer_rows:
        account_id = row.get("account_id") if isinstance(row, dict) else None
        if isinstance(account_id, str) and account_id:
            recipients.append(account_id)
    payload = {
        "allowed_actions": ["OBSERVE"],
        "recipient_rules": recipients,
        "purpose_rules": ["action:observe"],
        "data_scope": ["action:unspecified"],
        "per_asset_limits": [{"asset_id": _SEED_ASSET, "max_amount": _SEED_LIMIT}],
        "window_epochs": str(_SEED_WINDOW),
        "expires_at": str(int(watermark) + _SEED_WINDOW),
    }
    answer, error = exec_json(
        access, container, snippets.HTTP,
        {
            "url": base + "/agent/v1/mandate-requests",
            "method": "POST",
            "token_file": True,
            "headers": {"Content-Type": "application/json", "Idempotency-Key": _SEED_KEY},
            "body": json.dumps(payload, sort_keys=True),
        },
        timeout=10.0,
    )
    created = _load_json(answer)
    if error or not _http_ok(answer) or created is None:
        status = answer.get("status") if isinstance(answer, dict) else error
        return None, "", "seed: mandate request returned HTTP %s" % status
    approval = created.get("approval") if isinstance(created.get("approval"), dict) else created
    digest = approval.get("approval_request_digest") if isinstance(approval, dict) else None
    account = approval.get("account_id") if isinstance(approval, dict) else None
    if not isinstance(digest, str) or not digest or not isinstance(account, str) or not account:
        return None, "", "seed: mandate response has no approval hand-off"
    path = "/approve/%s?owner=%s" % (digest, urllib.parse.quote(account, safe=""))
    try:
        response = access.fetch_url(description["port"], path)
    except (AccessError, OSError) as exc:
        return None, "", "seed: approve page fetch failed: %s" % exc
    if response.status != 200:
        return None, "", "seed: approve page returned HTTP %d" % response.status
    parser = PageParser(path)
    parser.feed(response.body)
    parser.close()
    form = _form_from_parser(parser)
    if form is None:
        return None, "", "seed: approve page has no pending approval form"
    return form, response.headers.get("set-cookie", ""), None


def _fresh_form(access: StackAccess, description: Dict, form: FormMarker, cookie: str) -> Tuple[Optional[FormMarker], str, Optional[str]]:
    headers = {"Cookie": cookie} if cookie else {}
    try:
        response = access.fetch_url(description["port"], form.path, headers=headers)
    except (AccessError, OSError) as exc:
        return None, cookie, str(exc)
    parser = PageParser(form.path)
    parser.feed(response.body)
    parser.close()
    fresh = next((candidate for candidate in parser.forms if candidate.action == form.action), None)
    new_cookie = response.headers.get("set-cookie", cookie)
    return fresh, new_cookie, None


def console_write_guards(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    description = _pages(manifest, opts)["owner-console"]
    initial = _crawl(access, description)
    form = _approval_form(initial)
    if form is None and not opts.seed_approval:
        return outcome(11, "pages.console-write-guards", NOT_RUN, "no pending approval form with an approval code", opts)
    if "inspector" not in running:
        return outcome(11, "pages.console-write-guards", NOT_RUN, "inspector needed for state comparison is not running", opts)
    seeded = False
    cookie = ""
    if form is None:
        form, cookie, seed_error = _seed_approval(access, manifest, opts, description, running)
        if seed_error or form is None:
            return outcome(11, "pages.console-write-guards", NOT_RUN, seed_error or "seed: approval card missing", opts)
        seeded = True
    else:
        for page in initial.pages.values():
            if page.response.headers.get("set-cookie"):
                cookie = page.response.headers["set-cookie"]
                break
    before, error = _checkpoint(access, manifest, running["inspector"], opts)
    if error:
        return outcome(11, "pages.console-write-guards", NOT_RUN, error, opts)
    csrf_name = next((name for name in form.fields if "csrf" in name.lower()), "csrf_token")
    cases = ("missing-origin", "foreign-origin", "missing-csrf", "missing-approval-code")
    problems = []
    checked = 0
    for case in cases:
        fresh, fresh_cookie, fetch_error = _fresh_form(access, description, form, cookie)
        if fresh is None:
            return outcome(11, "pages.console-write-guards", NOT_RUN, "approval form refresh failed: %s" % fetch_error, opts)
        cookie = fresh_cookie
        csrf = fresh.fields.get(csrf_name, "")
        approval_code = fresh.fields.get("approval_code", "")
        opts.redactor.add(csrf)
        opts.redactor.add(approval_code)
        opts.redactor.add(cookie)
        fields = dict(fresh.fields)
        fields["decision"] = "approve"
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": description["origin"],
        }
        if cookie:
            headers["Cookie"] = cookie
        if case == "missing-origin":
            headers.pop("Origin", None)
        elif case == "foreign-origin":
            headers["Origin"] = "http://foreign.invalid"
        elif case == "missing-csrf":
            fields.pop(csrf_name, None)
        elif case == "missing-approval-code":
            fields.pop("approval_code", None)
        body = urllib.parse.urlencode(fields)
        action = urllib.parse.urlsplit(fresh.action).path or fresh.path
        try:
            response = access.fetch_url(description["port"], action, method="POST", headers=headers, body=body)
        except (AccessError, OSError) as exc:
            return outcome(11, "pages.console-write-guards", NOT_RUN, "%s request failed: %s" % (case, exc), opts)
        checked += 1
        if not 400 <= response.status < 500:
            problems.append("console POST %s returned %d, expected 4xx" % (case, response.status))
    after, error = _checkpoint(access, manifest, running["inspector"], opts)
    if error:
        return outcome(11, "pages.console-write-guards", NOT_RUN, error, opts)
    if before != after:
        problems.append("console refused POST checks changed the latest checkpoint")
    clean = "%d missing/foreign Origin, CSRF and code checks refused" % checked
    if problems or not seeded:
        return failures(11, "pages.console-write-guards", problems, clean, opts)
    fresh, cookie, fetch_error = _fresh_form(access, description, form, cookie)
    if fresh is None:
        return outcome(
            11, "pages.console-write-guards", NOT_RUN,
            "seed: approval form refresh failed: %s" % fetch_error, opts,
        )
    csrf = fresh.fields.get(csrf_name, "")
    approval_code = fresh.fields.get("approval_code", "")
    opts.redactor.add(csrf)
    opts.redactor.add(approval_code)
    opts.redactor.add(cookie)
    fields = dict(fresh.fields)
    fields["decision"] = "decline"
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": description["origin"],
    }
    if cookie:
        headers["Cookie"] = cookie
    body = urllib.parse.urlencode(fields)
    action = urllib.parse.urlsplit(fresh.action).path or fresh.path
    try:
        response = access.fetch_url(description["port"], action, method="POST", headers=headers, body=body)
    except (AccessError, OSError) as exc:
        return outcome(11, "pages.console-write-guards", NOT_RUN, "seed: decline request failed: %s" % exc, opts)
    if response.status != 200:
        problems.append("seeded decline returned %d, expected 200" % response.status)
    declined, error = _checkpoint(access, manifest, running["inspector"], opts)
    if error:
        return outcome(11, "pages.console-write-guards", NOT_RUN, error, opts)
    if before != declined:
        problems.append("seeded decline changed the latest checkpoint")
    return failures(11, "pages.console-write-guards", problems, clean + "; seeded decline accepted", opts)
