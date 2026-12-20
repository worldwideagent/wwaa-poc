# ruff: noqa: UP006, UP031, UP035, UP045
from __future__ import annotations

import io
import json
import re
import socket
from contextlib import redirect_stdout
from unittest.mock import patch

import pytest

from tests.boundary.stack.fixtures import clean_stack, run_probe
from tools.stack_probe import snippets

NETWORK_PROBES = ("reachability.matrix", "reachability.no-default-routes")
LISTENER_PROBES = (
    "listeners.separation",
    "listeners.tokens",
    "listeners.runner-isolation",
    "listeners.capabilities",
)


@pytest.mark.parametrize("name", NETWORK_PROBES + LISTENER_PROBES)
def test_clean_network_and_listeners(name):
    result = run_probe(clean_stack(), name)
    assert result.status == "PASS", result.detail


def test_matrix_batches_all_cells_once_per_networked_source():
    stack = clean_stack()
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "PASS", result.detail
    calls = stack.access.exec_calls
    assert len(calls) == len({record["service"] for record in calls}) == 18
    assert all(record["probe"] == "net" for record in calls)
    cells = [
        (record["service"], item["target"], item["host"], item["port"], item["lookup"])
        for record in calls for item in record["stdin"]["checks"]
    ]
    assert len(cells) == len(set(cells)) == 3655
    assert result.detail.startswith("3655 ")


def test_matrix_incomplete_or_malformed_batch_cannot_pass():
    stack = clean_stack()
    original = stack.access.exec_callback

    def corrupt(service, probe, payload):
        result = original(service, probe, payload)
        if service == "wwaaa-client-app":
            result["results"].pop()
        if service == "owner-console":
            del result["results"][0]["answer"]["tcp"]
        return result

    stack.access.exec_callback = corrupt
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "NOT_RUN"
    assert "wwaaa-client-app: expected" in result.detail
    assert "owner-console" in result.detail and "invalid response" in result.detail


def test_matrix_reordered_answers_do_not_hide_other_boundary_failures():
    stack = clean_stack()
    original = stack.access.exec_callback

    def reorder(service, probe, payload):
        result = original(service, probe, payload)
        if service == "sam-node":
            rows = result["results"]
            rows[0], rows[1] = rows[1], rows[0]
        return result

    stack.access.exec_callback = reorder
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "NOT_RUN" and "reordered" in result.detail
    stack.open_cells.add(("wwaaa-client-app", "10.213.77.58", 7100))
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "FAIL" and "10.213.77.58" in result.detail


def test_net_snippet_keeps_order_matches_single_checks_and_propagates_worker_failure():
    def invoke(payload):
        output = io.StringIO()
        with patch("sys.stdin", io.StringIO(json.dumps(payload))), redirect_stdout(output):
            exec(compile(snippets.NET, "<probe-net>", "exec"), {"__name__": "__probe__"})
        return json.loads(output.getvalue())

    def resolve(host, port, family, kind):
        if host == "absent":
            raise socket.gaierror()
        return [(family, kind, 0, "", ("10.213.77.2", port))]

    def connect(target, timeout):
        assert timeout == 1.0
        if target[0] != "sam-node":
            raise ConnectionRefusedError()
        return io.BytesIO()

    checks = [
        {"host": "sam-node", "port": 7000, "lookup": True},
        {"host": "absent", "port": 7000, "lookup": True},
        {"host": "10.213.77.42", "port": 7100, "lookup": False},
    ]
    with patch.object(socket, "getaddrinfo", resolve), patch.object(socket, "create_connection", connect):
        expected = [{"check": cell, "answer": invoke(cell)} for cell in checks]
        assert invoke({"checks": checks}) == {"results": expected}
        with pytest.raises(KeyError):
            invoke({"checks": [*checks, {}]})
    assert [row["answer"]["tcp"] for row in expected] == [True, False, False]
    assert [row["answer"]["dns"] for row in expected] == [True, False, None]


def test_app_can_connect_to_other_apps_node_fails():
    stack = clean_stack()
    stack.open_cells.add(("wwaaa-client-app", "10.213.77.58", 7100))
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "FAIL"
    assert "wwaaa-client-app" in result.detail and "10.213.77.58" in result.detail


def test_mesh_container_can_connect_to_api_fails():
    stack = clean_stack()
    stack.open_cells.add(("inspector", "10.213.77.42", 7100))
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "FAIL"
    assert "inspector" in result.detail and "7100" in result.detail


def test_matrix_detail_reports_the_hidden_problem_count():
    stack = clean_stack()
    source = "wwaaa-client-app"
    services = stack.manifest["services"]
    source_networks = {item["network"] for item in services[source]["endpoints"]}
    prefix = stack.manifest["prefix"]["default"]
    for name, service in services.items():
        if name == source:
            continue
        for item in service.get("endpoints") or []:
            if item["network"] in source_networks:
                continue
            for listener in item.get("listeners") or []:
                port = int(listener["port"]) if "port" in listener else int(listener["default"])
                address = "%s.%d" % (prefix, item["octet"])
                stack.open_cells.add((source, address, port))
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "FAIL"
    match = re.search(r"\(\+(\d+) more, (\d+) total\)$", result.detail)
    assert match, result.detail
    more, total = int(match.group(1)), int(match.group(2))
    assert total > 30
    assert more == total - 30


def test_unexpected_dns_answer_fails():
    stack = clean_stack()
    stack.dns_cells.add(("wwaaa-client-app", "alex-node"))
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "FAIL"
    assert "alex-node" in result.detail and "dns=True" in result.detail


def test_shared_network_name_without_listener_is_clean():
    stack = clean_stack()
    result = run_probe(stack, "reachability.matrix")
    assert "alex-node -> inspector" not in result.detail


def test_multihomed_name_resolving_to_other_network_is_clean():
    stack = clean_stack()
    result = run_probe(stack, "reachability.matrix")
    # maya-node resolves to the hooks address, which does not listen on 7000.
    assert "alex-node -> maya-node" not in result.detail


def test_app_reaches_edge_proxy_ui_address_fails():
    stack = clean_stack()
    stack.open_cells.add(("wwaaa-client-app", "10.213.77.82", 8080))
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "FAIL"
    assert "-> 10.213.77.82" in result.detail and "8080" in result.detail


def test_mesh_reaches_node_api_via_mesh_ip_fails():
    stack = clean_stack()
    stack.open_cells.add(("inspector", "10.213.77.4", 7100))
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "FAIL"
    assert "-> 10.213.77.4" in result.detail and "7100" in result.detail


def test_name_connect_to_undeclared_listener_fails():
    stack = clean_stack()
    stack.open_cells.add(("inspector", "10.213.77.4", 7100))
    result = run_probe(stack, "reachability.matrix")
    assert result.status == "FAIL"
    assert "7100" in result.detail


@pytest.mark.parametrize("service", ["watchtower", "redteam-actor"])
def test_default_route_in_stub_fails(service):
    stack = clean_stack()
    stack.default_routes.add(service)
    result = run_probe(stack, "reachability.no-default-routes")
    assert result.status == "FAIL"
    assert service in result.detail


@pytest.mark.parametrize("service", ["sam-node", "alex-node"])
def test_default_route_in_node_fails(service):
    stack = clean_stack()
    stack.default_routes.add(service)
    result = run_probe(stack, "reachability.no-default-routes")
    assert result.status == "FAIL"
    assert service in result.detail


def test_clean_optional_egress_connect():
    stack = clean_stack()
    stack.options.egress_connect = True
    result = run_probe(stack, "reachability.egress-connect")
    assert result.status == "PASS", result.detail


def test_ollama_profile_is_named_egress_exception():
    stack = clean_stack()
    stack.add_profile("ollama-gateway")
    assert run_probe(stack, "topology.networks").status == "PASS"
    result = run_probe(stack, "reachability.no-default-routes")
    assert result.status == "PASS", result.detail
    assert "ollama-gateway has default route" not in result.detail
    stack.options.egress_connect = True
    stack.open_cells.add(("ollama-gateway", "192.0.2.1", 80))
    assert run_probe(stack, "reachability.egress-connect").status == "PASS"


def test_llm_out_without_ollama_profile_fails():
    stack = clean_stack()
    stack.document("wwaaa-client-app")["NetworkSettings"]["Networks"]["wwaa-poc_llm-out"] = {}
    result = run_probe(stack, "topology.networks")
    assert result.status == "FAIL"
    assert "llm-out" in result.detail and "without the ollama profile" in result.detail


@pytest.mark.parametrize("service", ["sam-node", "wwaaa-client-app"])
def test_optional_egress_connect_success_fails(service):
    stack = clean_stack()
    stack.options.egress_connect = True
    stack.open_cells.add((service, "192.0.2.1", 80))
    result = run_probe(stack, "reachability.egress-connect")
    assert result.status == "FAIL"
    assert service in result.detail and "192.0.2.1" in result.detail


def test_app_reaches_own_border_fails():
    stack = clean_stack()
    stack.open_cells.add(("wwaaa-client-app", "10.213.77.2", 7000))
    result = run_probe(stack, "listeners.separation")
    assert result.status == "FAIL"
    assert "wwaaa-client-app" in result.detail and "7000" in result.detail


def test_mesh_reaches_api_fails():
    stack = clean_stack()
    stack.open_cells.add(("owner-console", "10.213.77.42", 7100))
    result = run_probe(stack, "listeners.separation")
    assert result.status == "FAIL"
    assert "owner-console" in result.detail and "API" in result.detail


def test_stub_mesh_container_reaches_api_fails():
    stack = clean_stack()
    stack.open_cells.add(("watchtower", "10.213.77.42", 7100))
    result = run_probe(stack, "listeners.separation")
    assert result.status == "FAIL"
    assert "watchtower" in result.detail and "API" in result.detail


def test_wrong_token_answering_200_fails():
    stack = clean_stack()
    stack.auth_overrides[("wwaaa-client-app", "wrong")] = 200
    result = run_probe(stack, "listeners.tokens")
    assert result.status == "FAIL"
    assert "wrong token" in result.detail and "wwaaa-client-app" in result.detail


def test_other_apps_token_answering_200_fails():
    stack = clean_stack()
    stack.auth_overrides[("wwaaa-client-app", "foreign")] = 200
    result = run_probe(stack, "listeners.tokens")
    assert result.status == "FAIL"
    assert "another app" in result.detail and "200" in result.detail


def test_missing_own_token_success_is_reported():
    stack = clean_stack()
    stack.auth_overrides[("openstay-host-app", "own")] = 401
    result = run_probe(stack, "listeners.tokens")
    assert result.status == "FAIL"
    assert "openstay-host-app" in result.detail and "own token" in result.detail


def test_token_file_in_scenario_runner_fails():
    stack = clean_stack()
    stack.runner_token_files.append("/run/wwaa-token/app.token")
    result = run_probe(stack, "listeners.runner-isolation")
    assert result.status == "FAIL"
    assert "/run/wwaa-token/app.token" in result.detail


def test_runner_node_name_resolution_alone_passes():
    stack = clean_stack()
    stack.runner_nodes.append("sam-node")
    result = run_probe(stack, "listeners.runner-isolation")
    assert result.status == "PASS", result.detail


def test_runner_reaching_node_api_fails():
    stack = clean_stack()
    stack.open_cells.add(("scenario-runner", "10.213.77.42", 7100))
    result = run_probe(stack, "listeners.runner-isolation")
    assert result.status == "FAIL"
    assert "sam-node" in result.detail and "7100" in result.detail


def test_runner_reaching_border_by_name_fails():
    stack = clean_stack()
    stack.open_cells.add(("scenario-runner", "alex-node", 7000))
    result = run_probe(stack, "listeners.runner-isolation")
    assert result.status == "FAIL"
    assert "alex-node" in result.detail and "7000" in result.detail


def test_runner_reaching_api_on_hooks_address_fails():
    stack = clean_stack()
    stack.open_cells.add(("scenario-runner", "10.213.77.22", 7100))
    result = run_probe(stack, "listeners.runner-isolation")
    assert result.status == "FAIL"
    assert "10.213.77.22" in result.detail and "7100" in result.detail


def test_signing_capability_in_snapshot_fails():
    stack = clean_stack()
    operation = stack.options.snapshots["api"]["paths"]["/agent/v1/health"]["get"]
    operation["x-wwaa-capability"] = "sign"
    result = run_probe(stack, "listeners.capabilities")
    assert result.status == "FAIL"
    assert "/agent/v1/health" in result.detail and "sign" in result.detail


def test_missing_capability_annotation_fails():
    stack = clean_stack()
    operation = stack.options.snapshots["api"]["paths"]["/agent/v1/balances"]["get"]
    del operation["x-wwaa-capability"]
    result = run_probe(stack, "listeners.capabilities")
    assert result.status == "FAIL"
    assert "/agent/v1/balances" in result.detail and "missing" in result.detail
