# ruff: noqa: UP006, UP031, UP035, UP045
"""Rule 8: measured DNS/TCP reachability and default-route isolation."""
from __future__ import annotations

from typing import Dict, List, Optional

from tools.stack_probe import snippets
from tools.stack_probe.access import StackAccess
from tools.stack_probe.core import (
    NOT_RUN,
    StackProbeOptions,
    actual_networks,
    endpoint_address,
    exec_json,
    failures,
    is_stub,
    listener_port,
    outcome,
    running_containers,
    stub_reasons,
)


def _options(options: Optional[StackProbeOptions]) -> StackProbeOptions:
    return options if options is not None else StackProbeOptions()


def _source_networks(manifest: Dict, service_name: str) -> List[str]:
    service = (manifest.get("services") or {}).get(service_name) or {}
    return [item["network"] for item in service.get("endpoints") or []]


def matrix(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    services = manifest.get("services") or {}
    problems = []
    unavailable = stub_reasons(manifest, running)
    cells = 0
    for source_name, source_doc in sorted(running.items()):
        if not actual_networks(source_doc) or is_stub(manifest, source_name):
            continue
        source_networks = set(_source_networks(manifest, source_name))
        source_container = str(source_doc.get("Name") or "").lstrip("/") or source_name
        allowed = set()
        for service_name, service in services.items():
            if service_name not in running:
                continue
            for endpoint in service.get("endpoints") or []:
                if endpoint.get("network") not in source_networks:
                    continue
                endpoint_ip = endpoint_address(manifest, endpoint, opts)
                for endpoint_listener in endpoint.get("listeners") or []:
                    allowed.add((endpoint_ip, listener_port(endpoint_listener, opts)))
        for target_name, _target_doc in sorted(running.items()):
            if target_name == source_name or is_stub(manifest, target_name):
                continue
            target_service = services.get(target_name) or {}
            for item in target_service.get("endpoints") or []:
                network = item["network"]
                listeners = item.get("listeners") or []
                if not listeners:
                    continue
                address = endpoint_address(manifest, item, opts)
                names = [target_name] + list(item.get("aliases") or [])
                targets = [(address, False)] + [(name, True) for name in names]
                for listener in listeners:
                    port = listener_port(listener, opts)
                    for host, lookup in targets:
                        # Docker DNS is not per port. A name resolves when the source
                        # shares any network with a running container that carries it,
                        # including the source itself. TCP is judged on the address
                        # that DNS actually returned, which is one shared network.
                        dns_expected = False
                        if lookup:
                            dns_expected = any(
                                candidate_name in running
                                and candidate["network"] in source_networks
                                and (host == candidate_name or host in (candidate.get("aliases") or []))
                                for candidate_name, candidate_service in services.items()
                                for candidate in candidate_service.get("endpoints") or []
                            )
                        cells += 1
                        answer, error = exec_json(
                            access,
                            source_container,
                            snippets.NET,
                            {"host": host, "port": port, "lookup": lookup},
                            timeout=5.0,
                        )
                        if error is not None or not isinstance(answer, dict):
                            unavailable.append("%s -> %s:%d (%s)" % (source_name, host, port, error or "bad result"))
                            continue
                        tcp = bool(answer.get("tcp"))
                        dns = answer.get("dns")
                        resolved = [str(item) for item in (answer.get("addresses") or [])]
                        if not lookup:
                            tcp_expected = (host, port) in allowed
                        elif dns is not True:
                            tcp_expected = False
                        else:
                            tcp_expected = any((addr, port) in allowed for addr in resolved)
                        if tcp != tcp_expected or (lookup and dns != dns_expected):
                            shown = dns_expected if lookup and dns != dns_expected else tcp_expected
                            via = (" via %s" % ", ".join(resolved)) if resolved else ""
                            problems.append(
                                "%s -> %s (%s/%s) port %d: tcp=%s dns=%s, expected %s%s"
                                % (source_name, host, target_name, network, port, tcp, dns, shown, via)
                            )
    if problems:
        return failures(8, "reachability.matrix", problems, "", opts)
    if unavailable:
        return outcome(8, "reachability.matrix", NOT_RUN, "; ".join(unavailable[:20]), opts)
    if cells == 0:
        return outcome(8, "reachability.matrix", NOT_RUN, "no running listener cells", opts)
    return outcome(8, "reachability.matrix", "PASS", "%d DNS/TCP cells equal the derived allow-matrix" % cells, opts)


def no_default_routes(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    problems = []
    unavailable = stub_reasons(manifest, running)
    checked = 0
    for name, document in sorted(running.items()):
        if name in ("edge-proxy", "ollama-gateway") or not actual_networks(document) or is_stub(manifest, name):
            continue
        container = str(document.get("Name") or "").lstrip("/") or name
        answer, error = exec_json(access, container, snippets.ROUTES)
        if error is not None or not isinstance(answer, dict) or answer.get("error"):
            unavailable.append("%s: %s" % (name, error or answer))
            continue
        checked += 1
        routes = answer.get("default_routes") or []
        if routes:
            problems.append("%s has default route(s) %r" % (name, routes))
    if problems:
        return failures(8, "reachability.no-default-routes", problems, "", opts)
    if unavailable:
        return outcome(8, "reachability.no-default-routes", NOT_RUN, "; ".join(unavailable), opts)
    if checked == 0:
        return outcome(8, "reachability.no-default-routes", NOT_RUN, "no non-edge networked containers", opts)
    return outcome(8, "reachability.no-default-routes", "PASS", "%d workloads have no default route" % checked, opts)


def egress_connect(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    if not opts.egress_connect:
        return outcome(8, "reachability.egress-connect", NOT_RUN, "--egress-connect was not selected", opts)
    running = running_containers(access)
    problems = []
    unavailable = stub_reasons(manifest, running)
    checked = 0
    for name, document in sorted(running.items()):
        if name in ("edge-proxy", "ollama-gateway") or not actual_networks(document) or is_stub(manifest, name):
            continue
        container = str(document.get("Name") or "").lstrip("/") or name
        answer, error = exec_json(
            access,
            container,
            snippets.NET,
            {"host": "192.0.2.1", "port": 80, "lookup": False},
            timeout=5.0,
        )
        if error is not None or not isinstance(answer, dict):
            unavailable.append("%s: %s" % (name, error or "bad result"))
            continue
        checked += 1
        if answer.get("tcp"):
            problems.append("%s connected to documentation address 192.0.2.1:80" % name)
    if problems:
        return failures(8, "reachability.egress-connect", problems, "", opts)
    if unavailable:
        return outcome(8, "reachability.egress-connect", NOT_RUN, "; ".join(unavailable), opts)
    return outcome(8, "reachability.egress-connect", "PASS", "%d documentation-range connects failed" % checked, opts)
