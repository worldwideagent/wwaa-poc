# ruff: noqa: UP006, UP031, UP035, UP045
"""Rule 7: running topology must equal the closed manifest."""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from tools.stack_probe.access import AccessError, StackAccess
from tools.stack_probe.core import (
    NOT_RUN,
    StackProbeOptions,
    actual_networks,
    declared_running,
    expected_networks,
    failures,
    memory_bytes,
    outcome,
    project_resource,
    running_containers,
)


def _options(options: Optional[StackProbeOptions]) -> StackProbeOptions:
    return options if options is not None else StackProbeOptions()


def running_set(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    services = manifest.get("services") or {}
    undeclared = sorted(set(running) - set(services))
    missing = sorted(set(declared_running(manifest)) - set(running))
    if undeclared:
        return outcome(7, "topology.running-set", "FAIL", "undeclared project containers: %s" % undeclared, opts)
    if missing:
        return outcome(7, "topology.running-set", NOT_RUN, "declared services not running: %s" % missing, opts)
    return outcome(7, "topology.running-set", "PASS", "%d declared running containers" % len(running), opts)


def memberships(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    services = manifest.get("services") or {}
    problems = []
    for name, document in sorted(running.items()):
        service = services.get(name)
        if service is None:
            continue
        networks = actual_networks(document)
        host_config = document.get("HostConfig") or {}
        if service.get("network_mode") == "none":
            if host_config.get("NetworkMode") != "none" or networks:
                problems.append("%s has network mode/networks %r/%r, expected none" % (
                    name, host_config.get("NetworkMode"), sorted(networks)))
            continue
        expected = {project_resource(manifest, net) for net in expected_networks(service)}
        if set(networks) != expected:
            problems.append("%s networks %r != declared %r" % (name, sorted(networks), sorted(expected)))
        if host_config.get("NetworkMode") in ("host", "none"):
            problems.append("%s has forbidden network mode %s" % (name, host_config.get("NetworkMode")))
    return failures(7, "topology.memberships", problems, "container networks equal the manifest", opts)


def networks(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    declared = manifest.get("networks") or {}
    problems = []
    seen = set()
    for service_name, document in sorted(running.items()):
        for actual_name in actual_networks(document):
            if actual_name in seen:
                continue
            seen.add(actual_name)
            logical = actual_name[len(manifest["project"]) + 1:] if actual_name.startswith(manifest["project"] + "_") else ""
            expected = declared.get(logical)
            if expected is None:
                problems.append("%s attaches %s to undeclared network %s" % (service_name, service_name, actual_name))
                continue
            try:
                inspection = access.inspect_network(actual_name)
            except AccessError as exc:
                problems.append("network %s: %s" % (actual_name, exc))
                continue
            if bool(inspection.get("Internal")) != bool(expected.get("internal")):
                problems.append("network %s internal=%r != declared %r" % (
                    actual_name, inspection.get("Internal"), expected.get("internal")))
            if logical == "llm-out" and not inspection.get("Internal"):
                if "ollama-gateway" not in running:
                    problems.append("network %s is present without the ollama profile running" % actual_name)
            elif logical != "edge" and not inspection.get("Internal"):
                problems.append("network %s is not internal" % actual_name)
    return failures(7, "topology.networks", problems, "%d attached networks are declared and closed" % len(seen), opts)


def _mounts(document: Dict) -> List[Tuple[str, str, str, bool]]:
    rows = []
    for mount in document.get("Mounts") or []:
        rows.append((
            str(mount.get("Type") or ""),
            str(mount.get("Name") or mount.get("Source") or ""),
            str(mount.get("Destination") or mount.get("Target") or ""),
            bool(mount.get("RW")),
        ))
    return rows


def volumes(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    services = manifest.get("services") or {}
    declared_volumes = manifest.get("volumes") or {}
    problems = []
    missing = []
    key_holders = {}
    for name, document in sorted(running.items()):
        service = services.get(name)
        if service is None:
            continue
        actual = _mounts(document)
        for kind, source, destination, _read_write in actual:
            if kind != "volume":
                problems.append("%s has bind/other mount %s at %s" % (name, kind or "unknown", destination))
            if "docker.sock" in source or "docker.sock" in destination:
                problems.append("%s mounts a docker socket at %s" % (name, destination))
        expected = {
            (project_resource(manifest, mount["volume"]), mount["path"], mount["access"] == "rw")
            for mount in service.get("volume_mounts") or []
        }
        got = {(source, destination, read_write) for _kind, source, destination, read_write in actual}
        if got != expected:
            problems.append("%s volume mounts %r != declared %r" % (name, sorted(got), sorted(expected)))
        for volume_name, volume in declared_volumes.items():
            if volume.get("kind") != "key":
                continue
            full_name = project_resource(manifest, volume_name)
            for _kind, source, _destination, read_write in actual:
                if source == full_name:
                    key_holders.setdefault(volume_name, []).append((name, read_write))
    for volume_name, volume in sorted(declared_volumes.items()):
        if volume.get("kind") != "key":
            continue
        holders = key_holders.get(volume_name, [])
        expected_holder = volume.get("holder")
        if expected_holder not in running:
            missing.append(expected_holder)
            continue
        if holders != [(expected_holder, True)]:
            problems.append("key volume %s holders %r != [(%r, True)]" % (volume_name, holders, expected_holder))
        full_name = project_resource(manifest, volume_name)
        try:
            access.inspect_volume(full_name)
        except AccessError as exc:
            problems.append("key volume %s: %s" % (volume_name, exc))
    if problems:
        return failures(7, "topology.volumes", problems, "", opts)
    if missing:
        return outcome(7, "topology.volumes", NOT_RUN, "key holders not running: %s" % sorted(set(missing)), opts)
    return outcome(7, "topology.volumes", "PASS", "named volumes, holders and access match; no bind/socket mounts", opts)


def _published(document: Dict) -> List[Tuple[str, str, str, str]]:
    found = []
    ports = (document.get("NetworkSettings") or {}).get("Ports") or {}
    for target, bindings in ports.items():
        for binding in bindings or []:
            found.append((target, str(binding.get("HostIp") or ""), str(binding.get("HostPort") or ""), "tcp"))
    return found


def publication(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    problems = []
    actual = []
    for name, document in sorted(running.items()):
        for target, host_ip, host_port, proto in _published(document):
            actual.append((name, target, host_ip, host_port, proto))
            if name != "edge-proxy":
                problems.append("%s publishes %s on %s:%s" % (name, target, host_ip, host_port))
            if host_ip != "127.0.0.1":
                problems.append("%s publishes %s on non-loopback %s:%s" % (name, target, host_ip, host_port))
    expected = []
    for item in manifest.get("published_ports") or []:
        port = str(opts.environment.get(item["env"]) or item["default"])
        expected.append((item["service"], "%s/tcp" % port, item["host_ip"], port, "tcp"))
    if sorted(actual) != sorted(expected):
        problems.append("published bindings %r != manifest %r" % (sorted(actual), sorted(expected)))
    return failures(7, "topology.publication", problems, "published ports are loopback-only on edge-proxy", opts)


def _no_new_privileges_enabled(security_opt) -> bool:
    """Follow Docker's parseSecurityOpt. The bare token means true. Otherwise
    split once on '=' if present, else on ':'. The last no-new-privileges
    entry wins, and its value is true only for 1, t or true (case-insensitive,
    like Go ParseBool). Absent or false still fails the hardening check.
    """
    enabled = False
    for raw in security_opt or []:
        text = str(raw)
        if text == "no-new-privileges":
            enabled = True
            continue
        if "=" in text:
            key, value = text.split("=", 1)
        elif ":" in text:
            key, value = text.split(":", 1)
        else:
            continue
        if key != "no-new-privileges":
            continue
        enabled = value.lower() in ("1", "t", "true")
    return enabled


def hardening(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    services = manifest.get("services") or {}
    problems = []
    for name, document in sorted(running.items()):
        service = services.get(name)
        if service is None:
            continue
        config = document.get("Config") or {}
        host = document.get("HostConfig") or {}
        expected_user = "%d:%d" % (int(service["uid"]), int(service["gid"]))
        if str(config.get("User") or "") != expected_user:
            problems.append("%s uid:gid %r != declared %s" % (name, config.get("User") or "0:0", expected_user))
        if int(service["uid"]) == 0 or int(service["gid"]) == 0:
            if str(config.get("User") or "0:0") == "0:0" and name != "vol-init":
                problems.append("%s runs as undeclared uid/gid 0" % name)
        if not host.get("ReadonlyRootfs"):
            problems.append("%s has a writable root filesystem" % name)
        if "ALL" not in (host.get("CapDrop") or []):
            problems.append("%s does not drop ALL capabilities" % name)
        actual_add = sorted(host.get("CapAdd") or [])
        expected_add = sorted(service.get("cap_add") or [])
        if actual_add != expected_add:
            problems.append("%s capabilities added %r != declared %r" % (name, actual_add, expected_add))
        if not _no_new_privileges_enabled(host.get("SecurityOpt") or []):
            problems.append("%s lacks no-new-privileges" % name)
        try:
            expected_memory = memory_bytes(service["mem_limit"])
        except (KeyError, ValueError):
            expected_memory = -1
        if int(host.get("Memory") or 0) != expected_memory:
            problems.append("%s memory limit %r != declared %r" % (name, host.get("Memory"), expected_memory))
        if int(host.get("PidsLimit") or 0) != int(service["pids_limit"]):
            problems.append("%s pid limit %r != declared %r" % (name, host.get("PidsLimit"), service["pids_limit"]))
        if host.get("Privileged") or host.get("PidMode") == "host":
            problems.append("%s is privileged or uses the host pid namespace" % name)
    return failures(7, "topology.hardening", problems, "uid/gid, rootfs, capabilities and limits match", opts)
