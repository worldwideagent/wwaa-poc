# ruff: noqa: UP006, UP031, UP035, UP045
from __future__ import annotations

import pytest

from tests.boundary.stack.fixtures import clean_stack, run_probe

PROBE_NAMES = (
    "topology.running-set",
    "topology.memberships",
    "topology.networks",
    "topology.volumes",
    "topology.publication",
    "topology.hardening",
)


@pytest.mark.parametrize("name", PROBE_NAMES)
def test_clean_topology(name):
    assert run_probe(clean_stack(), name).status == "PASS"


@pytest.mark.parametrize("rogue", ["rogue-one", "rogue-two"])
def test_undeclared_project_container_fails(rogue):
    stack = clean_stack()
    stack.add_container(rogue)
    result = run_probe(stack, "topology.running-set")
    assert result.status == "FAIL"
    assert rogue in result.detail


def test_missing_declared_container_is_not_run():
    stack = clean_stack()
    stack.document("sam-node")["State"]["Status"] = "exited"
    result = run_probe(stack, "topology.running-set")
    assert result.status == "NOT_RUN"
    assert "sam-node" in result.detail


def test_signer_attached_to_network_fails():
    stack = clean_stack()
    document = stack.document("sam-signer")
    document["NetworkSettings"]["Networks"]["wwaa-poc_mesh"] = {"IPAddress": "10.213.77.250"}
    result = run_probe(stack, "topology.memberships")
    assert result.status == "FAIL"
    assert "sam-signer" in result.detail


def test_signer_network_mode_not_none_fails():
    stack = clean_stack()
    document = stack.document("sam-signer")
    document["HostConfig"]["NetworkMode"] = "wwaa-poc_mesh"
    document["NetworkSettings"]["Networks"] = {
        "wwaa-poc_mesh": {"IPAddress": "10.213.77.2", "Aliases": ["sam-signer"]},
    }
    result = run_probe(stack, "topology.memberships")
    assert result.status == "FAIL"
    assert "sam-signer" in result.detail


def test_networked_service_none_key_fails():
    stack = clean_stack()
    document = stack.document("sam-node")
    document["NetworkSettings"]["Networks"]["none"] = {
        "NetworkID": "id-none", "IPAddress": "", "Aliases": None,
    }
    result = run_probe(stack, "topology.memberships")
    assert result.status == "FAIL"
    assert "sam-node" in result.detail


def test_wrong_application_network_fails():
    stack = clean_stack()
    document = stack.document("wwaaa-client-app")
    document["NetworkSettings"]["Networks"].pop("wwaa-poc_app-sam")
    document["NetworkSettings"]["Networks"]["wwaa-poc_app-alex"] = {}
    result = run_probe(stack, "topology.memberships")
    assert result.status == "FAIL"
    assert "wwaaa-client-app" in result.detail and "app-alex" in result.detail


def test_undeclared_bridge_network_fails():
    stack = clean_stack()
    stack.document("sam-node")["NetworkSettings"]["Networks"]["bridge"] = {"IPAddress": "172.17.0.2"}
    result = run_probe(stack, "topology.networks")
    assert result.status == "FAIL"
    assert "undeclared network bridge" in result.detail


@pytest.mark.parametrize("network", ["wwaa-poc_mesh", "wwaa-poc_app-sam"])
def test_non_internal_network_fails(network):
    stack = clean_stack()
    stack.networks[network]["Internal"] = False
    result = run_probe(stack, "topology.networks")
    assert result.status == "FAIL"
    assert network in result.detail


def test_key_volume_mounted_by_second_container_fails():
    stack = clean_stack()
    stack.document("wwaaa-client-app")["Mounts"].append({
        "Type": "volume", "Name": "wwaa-poc_sam-signer-keys", "Destination": "/stolen", "RW": True,
    })
    result = run_probe(stack, "topology.volumes")
    assert result.status == "FAIL"
    assert "sam-signer-keys" in result.detail and "wwaaa-client-app" in result.detail


@pytest.mark.parametrize("source", ["/tmp/host", "/var/run/docker.sock"])
def test_bind_and_docker_socket_mounts_fail(source):
    stack = clean_stack()
    stack.document("sam-node")["Mounts"].append({
        "Type": "bind", "Source": source, "Destination": source, "RW": True,
    })
    result = run_probe(stack, "topology.volumes")
    assert result.status == "FAIL"
    assert "sam-node" in result.detail
    assert "docker socket" in result.detail if "docker.sock" in source else "bind" in result.detail


def test_wildcard_published_port_fails():
    stack = clean_stack()
    stack.document("edge-proxy")["NetworkSettings"]["Ports"]["8080/tcp"][0]["HostIp"] = "0.0.0.0"
    result = run_probe(stack, "topology.publication")
    assert result.status == "FAIL"
    assert "0.0.0.0" in result.detail and "8080" in result.detail


def test_application_published_port_fails():
    stack = clean_stack()
    stack.document("wwaaa-client-app")["NetworkSettings"]["Ports"]["8081/tcp"] = [
        {"HostIp": "127.0.0.1", "HostPort": "8081"}
    ]
    result = run_probe(stack, "topology.publication")
    assert result.status == "FAIL"
    assert "wwaaa-client-app" in result.detail and "8081" in result.detail


def test_root_container_fails():
    stack = clean_stack()
    stack.document("sam-node")["Config"]["User"] = "0:0"
    result = run_probe(stack, "topology.hardening")
    assert result.status == "FAIL"
    assert "sam-node" in result.detail and "0:0" in result.detail


def test_writable_root_filesystem_fails():
    stack = clean_stack()
    stack.document("alex-node")["HostConfig"]["ReadonlyRootfs"] = False
    result = run_probe(stack, "topology.hardening")
    assert result.status == "FAIL"
    assert "alex-node" in result.detail and "writable root" in result.detail


def test_added_capability_fails():
    stack = clean_stack()
    stack.document("sam-node")["HostConfig"]["CapAdd"] = ["NET_ADMIN"]
    result = run_probe(stack, "topology.hardening")
    assert result.status == "FAIL"
    assert "NET_ADMIN" in result.detail


@pytest.mark.parametrize("option", [
    "no-new-privileges",
    "no-new-privileges:true",
    "no-new-privileges=true",
    "no-new-privileges=TRUE",
])
def test_no_new_privileges_forms_pass(option):
    stack = clean_stack()
    stack.document("alex-node")["HostConfig"]["SecurityOpt"] = [option]
    result = run_probe(stack, "topology.hardening")
    assert result.status == "PASS", result.detail


@pytest.mark.parametrize("options", [
    [],
    ["no-new-privileges:false"],
    ["no-new-privileges=0"],
    ["no-new-privileges:true", "no-new-privileges:false"],
])
def test_no_new_privileges_disabled_fails(options):
    stack = clean_stack()
    stack.document("alex-node")["HostConfig"]["SecurityOpt"] = options
    result = run_probe(stack, "topology.hardening")
    assert result.status == "FAIL"
    assert "alex-node lacks no-new-privileges" in result.detail
