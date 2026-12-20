# ruff: noqa: UP006, UP031, UP035, UP045
"""Rule 14: demo controls are absent when off and governed when on."""
from __future__ import annotations

import json
import time
from typing import Dict, List, Optional, Tuple

from tools.stack_probe import snippets
from tools.stack_probe.access import AccessError, StackAccess
from tools.stack_probe.core import (
    NOT_RUN,
    StackProbeOptions,
    endpoint_address,
    environment,
    exec_json,
    failures,
    is_stub,
    listener_port,
    outcome,
    published_ports,
    running_containers,
    stub_reasons,
)
from tools.stack_probe.html import PageParser


def _options(options: Optional[StackProbeOptions]) -> StackProbeOptions:
    return options if options is not None else StackProbeOptions()


def _listeners(manifest: Dict, running: Dict, opts: StackProbeOptions) -> List[Tuple[str, str, int]]:
    found = []
    for name, service in sorted((manifest.get("services") or {}).items()):
        if name not in running:
            continue
        for item in service.get("endpoints") or []:
            for listener in item.get("listeners") or []:
                if listener.get("name") == "hooks":
                    found.append((name, endpoint_address(manifest, item, opts), listener_port(listener, opts)))
    return found


def _enabled(manifest: Dict, running: Dict) -> bool:
    for name, _address, _port in _listeners(manifest, running, StackProbeOptions()):
        if environment(running[name]).get("WWAA_DEMO_HOOKS") == "1":
            return True
    return False


def _runner_request(access: StackAccess, runner: Dict, address: str, port: int, payload: Dict):
    container = str(runner.get("Name") or "").lstrip("/")
    request = {"url": "http://%s:%d/demo/v1/log" % (address, port), "method": "GET"}
    request.update(payload)
    return exec_json(access, container, snippets.HTTP, request, timeout=8.0)


def disabled(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    listeners = _listeners(manifest, running, opts)
    if _enabled(manifest, running):
        return outcome(14, "hooks.disabled", NOT_RUN, "hooks are enabled in the running environment", opts)
    if "scenario-runner" not in running:
        return outcome(14, "hooks.disabled", NOT_RUN, "scenario-runner is not running", opts)
    problems = []
    checked = 0
    for name, address, port in listeners:
        answer, error = _runner_request(access, running["scenario-runner"], address, port, {})
        if error or not isinstance(answer, dict):
            problems.append("%s hooks probe failed: %s" % (name, error))
            continue
        checked += 1
        status = int(answer.get("status") or 0)
        if status not in (0, 404):
            problems.append("%s hooks port %s:%d answered HTTP %d while hooks are off" % (name, address, port, status))
    pages = published_ports(manifest, opts)
    try:
        response = access.fetch_url(pages["inspector"], "/")
    except (AccessError, OSError) as exc:
        return outcome(14, "hooks.disabled", NOT_RUN, "inspector start page: %s" % exc, opts)
    parser = PageParser("/")
    parser.feed(response.body)
    parser.close()
    body = response.body.lower()
    if parser.demo_banner or "demo hooks enabled" in body or "demo controls enabled" in body:
        problems.append("inspector / shows a demo banner while hooks are off")
    return failures(14, "hooks.disabled", problems, "%d hooks listeners closed and no inspector banner" % checked, opts)


def enabled_network(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    listeners = _listeners(manifest, running, opts)
    if not _enabled(manifest, running):
        return outcome(14, "hooks.enabled-network", NOT_RUN, "hooks are disabled", opts)
    if not listeners:
        return outcome(14, "hooks.enabled-network", NOT_RUN, "no running hooks listeners", opts)
    problems = []
    unavailable = stub_reasons(manifest, running)
    checked = 0
    for source, document in sorted(running.items()):
        if is_stub(manifest, source):
            continue
        source_networks = {
            item["network"] for item in (manifest["services"].get(source, {}).get("endpoints") or [])
        }
        if "hooks" in source_networks or not (document.get("NetworkSettings") or {}).get("Networks"):
            continue
        container = str(document.get("Name") or "").lstrip("/")
        checks = [{"host": address, "port": port, "lookup": False} for _, address, port in listeners]
        batch, error = exec_json(access, container, snippets.NET, {"checks": checks})
        rows = batch.get("results") if isinstance(batch, dict) else None
        if error or not isinstance(rows, list) or len(rows) != len(checks):
            unavailable.append("%s: %s" % (source, error or "incomplete hook listener results"))
            continue
        for index, (target, address, port) in enumerate(listeners):
            row = rows[index]
            answer = row.get("answer") if isinstance(row, dict) and row.get("check") == checks[index] else None
            if not isinstance(answer, dict) or not isinstance(answer.get("tcp"), bool):
                unavailable.append("%s -> %s: invalid hook listener result" % (source, target))
                continue
            checked += 1
            if answer.get("tcp"):
                problems.append("%s outside hooks network reaches %s:%d on %s" % (source, address, port, target))
    if "scenario-runner" not in running:
        return outcome(14, "hooks.enabled-network", NOT_RUN, "scenario-runner is not running", opts)
    for target, address, port in listeners:
        answer, error = _runner_request(access, running["scenario-runner"], address, port, {})
        if error or not isinstance(answer, dict) or int(answer.get("status") or 0) == 0:
            problems.append("scenario-runner cannot reach hooks listener %s at %s:%d" % (target, address, port))
        checked += 1
    if problems:
        return failures(14, "hooks.enabled-network", problems, "", opts)
    if unavailable:
        return outcome(14, "hooks.enabled-network", NOT_RUN, "; ".join(unavailable), opts)
    return outcome(14, "hooks.enabled-network", "PASS", "%d harness-only reachability cells" % checked, opts)


def _hooks_token(access: StackAccess, running: Dict, opts: StackProbeOptions) -> Tuple[Optional[str], Optional[str]]:
    sequencer = running.get("ledger-sequencer")
    if sequencer is None:
        return None, "ledger-sequencer is not running"
    container = str(sequencer.get("Name") or "").lstrip("/")
    request = {"name": "WWAA_HOOKS_TOKEN"}
    answer, error = exec_json(access, container, snippets.ENV_READ, request)
    if error and error.startswith("Cannot connect to the Docker daemon at "):
        # Only retry this read. Never repeat a clock request or ignore a missing credential.
        time.sleep(0.5)
        answer, error = exec_json(access, container, snippets.ENV_READ, request)
    if error or not isinstance(answer, dict) or not answer.get("available"):
        return None, "WWAA_HOOKS_TOKEN is unavailable inside ledger-sequencer: %s" % (error or "empty")
    token = str(answer.get("value") or "")
    opts.redactor.add(token)
    return token, None


def enabled_auth(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    listeners = _listeners(manifest, running, opts)
    if not _enabled(manifest, running):
        return outcome(14, "hooks.enabled-auth", NOT_RUN, "hooks are disabled", opts)
    if "scenario-runner" not in running:
        return outcome(14, "hooks.enabled-auth", NOT_RUN, "scenario-runner is not running", opts)
    token, error = _hooks_token(access, running, opts)
    if token is None:
        return outcome(14, "hooks.enabled-auth", NOT_RUN, error, opts)
    problems = []
    checked = 0
    for name, address, port in listeners:
        answer, request_error = _runner_request(access, running["scenario-runner"], address, port, {})
        if request_error or not isinstance(answer, dict):
            return outcome(14, "hooks.enabled-auth", NOT_RUN, "%s unauthenticated request: %s" % (name, request_error), opts)
        checked += 1
        if answer.get("status") != 401:
            problems.append("%s hooks request without token returned %s, expected 401" % (name, answer.get("status")))
    node = next((item for item in listeners if item[0].endswith("-node")), None)
    if node is None:
        return outcome(14, "hooks.enabled-auth", NOT_RUN, "no node hooks listener for unknown-hook check", opts)
    name, address, port = node
    payload = {
        "method": "POST",
        "token_stdin": token,
        "headers": {"Content-Type": "application/json", "Idempotency-Key": "boundary-unknown-hook"},
        "body": json.dumps({"fault": "not-a-hook"}),
    }
    payload["url"] = "http://%s:%d/demo/v1/faults" % (address, port)
    container = str(running["scenario-runner"].get("Name") or "").lstrip("/")
    answer, request_error = exec_json(access, container, snippets.HTTP, payload)
    if request_error or not isinstance(answer, dict):
        return outcome(14, "hooks.enabled-auth", NOT_RUN, "unknown hook request: %s" % request_error, opts)
    checked += 1
    if answer.get("status") != 404:
        problems.append("unknown hook on %s returned %s, expected 404" % (name, answer.get("status")))
    return failures(14, "hooks.enabled-auth", problems, "%d token and unknown-hook checks" % checked, opts)


def _journal(access: StackAccess, manifest: Dict, running: Dict, opts: StackProbeOptions):
    if "inspector" not in running:
        return None, "inspector is not running"
    sequencer = (manifest.get("services") or {}).get("ledger-sequencer") or {}
    port = None
    for item in sequencer.get("endpoints") or []:
        for listener in item.get("listeners") or []:
            if listener.get("name") == "sequencer":
                port = listener_port(listener, opts)
    container = str(running["inspector"].get("Name") or "").lstrip("/")
    answer, error = exec_json(
        access,
        container,
        snippets.HTTP,
        {"url": "http://ledger-sequencer:%s/ledger/v1/journal?op=CLOCK_ADVANCE&limit=200" % port},
    )
    if error or not isinstance(answer, dict) or answer.get("status") != 200:
        return None, "journal status %s (%s)" % ((answer or {}).get("status"), error)
    try:
        document = json.loads(answer.get("body") or "")
    except ValueError:
        return None, "journal returned invalid JSON"
    if document.get("has_more"):
        return None, "more than 200 CLOCK_ADVANCE events; bounded journal comparison is incomplete"
    return document.get("entries") or [], None


# One advance is a ledger block: two of three SLH-DSA-SHAKE-128s signatures,
# about 2.8 s each idle and up to 6.5 s under load. The snippet's read timeout
# is 3 s, so this POST carries its own budget. 45 s matches the owner console's
# signed-delivery wait for the same signatures.
CLOCK_ADVANCE_TIMEOUT_SECONDS = 45.0


def _clock_request(access: StackAccess, manifest: Dict, running: Dict, opts: StackProbeOptions, token: str, hours: int):
    listeners = _listeners(manifest, running, opts)
    target = next((item for item in listeners if item[0] == "ledger-sequencer"), None)
    if target is None:
        return None, "ledger-sequencer hooks listener is not running"
    _name, address, port = target
    container = str(running["scenario-runner"].get("Name") or "").lstrip("/")
    payload = {
        "url": "http://%s:%d/demo/v1/clock/advance" % (address, port),
        "method": "POST",
        "timeout": CLOCK_ADVANCE_TIMEOUT_SECONDS,
        "token_stdin": token,
        "headers": {"Content-Type": "application/json", "Idempotency-Key": "boundary-clock-%d" % hours},
        "body": json.dumps({"hours": hours, "reason": "runtime boundary probe"}),
    }
    # exec_python adds 2 s on top of this. The extra seconds let the snippet
    # print after urlopen returns; the old 15 s exec died during a slow block.
    return exec_json(
        access, container, snippets.HTTP, payload, timeout=CLOCK_ADVANCE_TIMEOUT_SECONDS + 5.0
    )


def clock_backward(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    if not _enabled(manifest, running):
        return outcome(14, "hooks.clock-backward", NOT_RUN, "hooks are disabled", opts)
    token, error = _hooks_token(access, running, opts)
    if token is None:
        return outcome(14, "hooks.clock-backward", NOT_RUN, error, opts)
    before, error = _journal(access, manifest, running, opts)
    if error:
        return outcome(14, "hooks.clock-backward", NOT_RUN, error, opts)
    answer, request_error = _clock_request(access, manifest, running, opts, token, 0)
    if request_error or not isinstance(answer, dict):
        return outcome(14, "hooks.clock-backward", NOT_RUN, "backwards clock request: %s" % request_error, opts)
    after, error = _journal(access, manifest, running, opts)
    if error:
        return outcome(14, "hooks.clock-backward", NOT_RUN, error, opts)
    problems = []
    if not 400 <= int(answer.get("status") or 0) < 500:
        problems.append("backwards clock move returned %s, expected 4xx" % answer.get("status"))
    if len(after) != len(before):
        problems.append("backwards clock move changed CLOCK_ADVANCE journal count %d -> %d" % (len(before), len(after)))
    return failures(14, "hooks.clock-backward", problems, "backwards clock refused with no journal event", opts)


def clock_journal(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    if not _enabled(manifest, running):
        return outcome(14, "hooks.clock-journal", NOT_RUN, "hooks are disabled", opts)
    token, error = _hooks_token(access, running, opts)
    if token is None:
        return outcome(14, "hooks.clock-journal", NOT_RUN, error, opts)
    before, error = _journal(access, manifest, running, opts)
    if error:
        return outcome(14, "hooks.clock-journal", NOT_RUN, error, opts)
    answer, request_error = _clock_request(access, manifest, running, opts, token, 1)
    if request_error or not isinstance(answer, dict):
        return outcome(14, "hooks.clock-journal", NOT_RUN, "forward clock request: %s" % request_error, opts)
    after, error = _journal(access, manifest, running, opts)
    if error:
        return outcome(14, "hooks.clock-journal", NOT_RUN, error, opts)
    problems = []
    if answer.get("status") != 200:
        problems.append("forward clock move returned %s, expected 200" % answer.get("status"))
    if len(after) != len(before) + 1:
        problems.append("one forward move produced %d journal events, expected 1" % (len(after) - len(before)))
    return failures(14, "hooks.clock-journal", problems, "one forward clock move appended one journal event", opts)


def banner_enabled(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    if not _enabled(manifest, running):
        return outcome(14, "hooks.banner-enabled", NOT_RUN, "hooks are disabled", opts)
    pages = published_ports(manifest, opts)
    try:
        response = access.fetch_url(pages["inspector"], "/")
    except (AccessError, OSError) as exc:
        return outcome(14, "hooks.banner-enabled", NOT_RUN, "inspector start page: %s" % exc, opts)
    parser = PageParser("/")
    parser.feed(response.body)
    parser.close()
    shown = parser.demo_banner or "demo hooks enabled" in response.body.lower() or "demo controls enabled" in response.body.lower()
    if not shown:
        return outcome(14, "hooks.banner-enabled", "FAIL", "inspector / has no demo banner while hooks are on", opts)
    return outcome(14, "hooks.banner-enabled", "PASS", "inspector / shows the demo banner", opts)
