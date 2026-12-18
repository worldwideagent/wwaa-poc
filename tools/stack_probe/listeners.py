# ruff: noqa: UP006, UP031, UP035, UP045
"""Rule 9: separate authenticated listeners and scoped API capabilities."""
from __future__ import annotations

from typing import Dict, Optional, Tuple

from tools.stack_probe import snippets
from tools.stack_probe.access import StackAccess
from tools.stack_probe.contracts import operation_capabilities
from tools.stack_probe.core import (
    NOT_RUN,
    StackProbeOptions,
    app_pairs,
    endpoint_address,
    exec_json,
    failures,
    is_stub,
    listener_port,
    outcome,
    running_containers,
    stub_reasons,
)

API_HEALTH = "/agent/v1/health"
ALLOWED_CAPABILITIES = {"read", "draft", "ingest", "sealed.open"}


def _options(options: Optional[StackProbeOptions]) -> StackProbeOptions:
    return options if options is not None else StackProbeOptions()


def _listener(manifest: Dict, service: str, name: str) -> Optional[Tuple[Dict, Dict]]:
    described = (manifest.get("services") or {}).get(service) or {}
    for item in described.get("endpoints") or []:
        for listener in item.get("listeners") or []:
            if listener.get("name") == name:
                return item, listener
    return None


def _connect(access: StackAccess, document: Dict, host: str, port: int):
    container = str(document.get("Name") or "").lstrip("/")
    return exec_json(
        access, container, snippets.NET, {"host": host, "port": port, "lookup": False}, timeout=5.0
    )


def separation(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    problems = []
    unavailable = stub_reasons(manifest, running)
    checked = 0
    pairs = app_pairs(manifest)
    for _volume, _runtime, node, app in pairs:
        if node not in running or app not in running:
            unavailable.append("%s/%s not running" % (node, app))
            continue
        api = _listener(manifest, node, "api")
        border = _listener(manifest, node, "wwap")
        if api is None or border is None:
            unavailable.append("%s lacks api/wwap listener declarations" % node)
            continue
        api_address = endpoint_address(manifest, api[0], opts)
        border_address = endpoint_address(manifest, border[0], opts)
        border_port = listener_port(border[1], opts)
        answer, error = _connect(access, running[app], border_address, border_port)
        if error or not isinstance(answer, dict):
            unavailable.append("%s -> %s border: %s" % (app, node, error))
        else:
            checked += 1
            if answer.get("tcp"):
                problems.append("%s reaches its node %s border %s:%d" % (app, node, border_address, border_port))
        for mesh_name, mesh_doc in sorted(running.items()):
            if is_stub(manifest, mesh_name):
                continue
            mesh_networks = {
                item["network"] for item in (manifest["services"].get(mesh_name, {}).get("endpoints") or [])
            }
            if "mesh" not in mesh_networks or mesh_networks & {"app-sam", "app-nomad", "app-alex", "app-maya"}:
                continue
            api_port = listener_port(api[1], opts)
            answer, error = _connect(access, mesh_doc, api_address, api_port)
            if error or not isinstance(answer, dict):
                unavailable.append("%s -> %s api: %s" % (mesh_name, node, error))
            else:
                checked += 1
                if answer.get("tcp"):
                    problems.append("mesh container %s reaches %s API %s:%d" % (
                        mesh_name, node, api_address, api_port))
    if problems:
        return failures(9, "listeners.separation", problems, "", opts)
    if unavailable:
        return outcome(9, "listeners.separation", NOT_RUN, "; ".join(unavailable[:20]), opts)
    return outcome(9, "listeners.separation", "PASS", "%d API/border isolation cells refused" % checked, opts)


def _status(access: StackAccess, app_doc: Dict, url: str, token_file: bool = False, token: Optional[str] = None):
    container = str(app_doc.get("Name") or "").lstrip("/")
    payload = {"url": url, "method": "GET"}
    if token_file:
        payload["token_file"] = True
    if token is not None:
        payload["token_stdin"] = token
    answer, error = exec_json(access, container, snippets.HTTP, payload, timeout=8.0)
    if error or not isinstance(answer, dict):
        return None, error or "invalid HTTP response"
    return int(answer.get("status") or 0), None


def tokens(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    pairs = app_pairs(manifest)
    problems = []
    unavailable = []
    checked = 0
    for index, (_volume, _runtime, node, app) in enumerate(pairs):
        if node not in running or app not in running:
            unavailable.append("%s/%s not running" % (node, app))
            continue
        listener = _listener(manifest, node, "api")
        if listener is None:
            unavailable.append("%s has no API listener" % node)
            continue
        port = listener_port(listener[1], opts)
        url = "http://%s:%d%s" % (node, port, API_HEALTH)
        own, own_error = _status(access, running[app], url, token_file=True)
        anonymous, anonymous_error = _status(access, running[app], url)
        wrong, wrong_error = _status(access, running[app], url, token="boundary-probe-wrong-token")
        if own_error or anonymous_error or wrong_error:
            unavailable.append("%s auth requests: %s" % (app, own_error or anonymous_error or wrong_error))
        else:
            checked += 3
            if own != 200:
                problems.append("%s own token on %s returned %s, expected 200" % (app, node, own))
            if anonymous != 401:
                problems.append("%s without token on %s returned %s, expected 401" % (app, node, anonymous))
            if wrong != 401:
                problems.append("%s wrong token on %s returned %s, expected 401" % (app, node, wrong))
        donor = pairs[(index + 1) % len(pairs)][3]
        if donor not in running:
            unavailable.append("token donor %s not running" % donor)
            continue
        donor_container = str(running[donor].get("Name") or "").lstrip("/")
        secret, error = exec_json(access, donor_container, snippets.TOKEN_READ)
        if error or not isinstance(secret, dict) or not secret.get("available"):
            unavailable.append("%s cannot supply another app token: %s" % (donor, error or "missing token"))
            continue
        donor_token = str(secret.get("token") or "")
        opts.redactor.add(donor_token)
        foreign, foreign_error = _status(access, running[app], url, token=donor_token)
        if foreign_error:
            unavailable.append("%s foreign-token request: %s" % (app, foreign_error))
        else:
            checked += 1
            if foreign != 401:
                problems.append("%s accepted another app %s token on %s (HTTP %s)" % (app, donor, node, foreign))
    if problems:
        return failures(9, "listeners.tokens", problems, "", opts)
    if unavailable:
        return outcome(9, "listeners.tokens", NOT_RUN, "; ".join(unavailable[:20]), opts)
    return outcome(9, "listeners.tokens", "PASS", "%d own/missing/wrong/foreign token checks" % checked, opts)


def runner_isolation(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    """Token-file scan plus TCP reach to each node API and border.

    Node names resolving to the hooks address is expected: the runner shares
    the rule 14 hooks network with the nodes, and Docker publishes the service
    name there. The check is whether that name, the declared listener address,
    or any address on a network the runner shares accepts a connect on the API
    or border port.
    """
    opts = _options(options)
    running = running_containers(access)
    if "scenario-runner" not in running:
        return outcome(9, "listeners.runner-isolation", NOT_RUN, "scenario-runner is not running", opts)
    document = running["scenario-runner"]
    container = str(document.get("Name") or "").lstrip("/")
    answer, error = exec_json(access, container, snippets.RUNNER, {})
    if error or not isinstance(answer, dict):
        return outcome(9, "listeners.runner-isolation", NOT_RUN, "scenario-runner: %s" % error, opts)
    problems = []
    unavailable = []
    for path in answer.get("token_files") or []:
        problems.append("scenario-runner holds token file %s" % path)
    services = manifest.get("services") or {}
    runner_networks = {item["network"] for item in (services.get("scenario-runner") or {}).get("endpoints") or []}
    checked = 0
    seen = set()
    for _volume, _runtime, node, _app in app_pairs(manifest):
        api = _listener(manifest, node, "api")
        border = _listener(manifest, node, "wwap")
        if api is None or border is None:
            unavailable.append("%s lacks api/wwap listener declarations" % node)
            continue
        api_port = listener_port(api[1], opts)
        border_port = listener_port(border[1], opts)
        targets = [
            ("api", endpoint_address(manifest, api[0], opts), api_port),
            ("border", endpoint_address(manifest, border[0], opts), border_port),
            ("api", node, api_port),
            ("border", node, border_port),
        ]
        for item in (services.get(node) or {}).get("endpoints") or []:
            if item.get("network") not in runner_networks:
                continue
            address = endpoint_address(manifest, item, opts)
            targets.append(("api", address, api_port))
            targets.append(("border", address, border_port))
        for kind, host, port in targets:
            key = (kind, host, port)
            if key in seen:
                continue
            seen.add(key)
            connect_answer, connect_error = _connect(access, document, host, port)
            if connect_error or not isinstance(connect_answer, dict):
                unavailable.append("scenario-runner -> %s %s %s:%d: %s" % (node, kind, host, port, connect_error))
                continue
            checked += 1
            if connect_answer.get("tcp"):
                problems.append("scenario-runner reaches %s %s at %s:%d" % (node, kind, host, port))
    if problems:
        return failures(9, "listeners.runner-isolation", problems, "", opts)
    if unavailable:
        return outcome(9, "listeners.runner-isolation", NOT_RUN, "; ".join(unavailable[:20]), opts)
    detail = "scenario-runner holds no token file; %d node API/border connects refused" % checked
    return outcome(9, "listeners.runner-isolation", "PASS", detail, opts)


def capabilities(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    document = opts.snapshots.get("api")
    if document is None:
        return outcome(9, "listeners.capabilities", NOT_RUN, "local Agent API snapshot not loaded", opts)
    declared = set(document.get("x-wwaa-capabilities") or [])
    problems = []
    if declared != ALLOWED_CAPABILITIES:
        problems.append("snapshot capabilities %r != %r" % (sorted(declared), sorted(ALLOWED_CAPABILITIES)))
    classified = operation_capabilities(document)
    for method, path, capability in classified:
        lower_path = path.lower()
        dangerous_path = any(part in lower_path for part in ("/sign", "/commit", "/ledger", "/keys"))
        dangerous_capability = any(
            word in capability.lower() for word in ("sign", "commit", "ledger.write", "key.read", "promotion.commit")
        )
        if capability not in ALLOWED_CAPABILITIES or dangerous_path or dangerous_capability:
            problems.append("%s %s has forbidden capability %r" % (method, path, capability or "missing"))
    groups = {}
    for method, path, capability in classified:
        groups.setdefault(capability, []).append("%s %s" % (method, path))
    detail = "; ".join("%s: %s" % (cap, ", ".join(paths)) for cap, paths in sorted(groups.items()))
    return failures(9, "listeners.capabilities", problems, detail, opts)
