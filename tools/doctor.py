#!/usr/bin/env python3
"""Preflight for the stub topology. Does not start containers.

Checks that Docker answers, the pinned base image is already cached, the
published ports are free on 127.0.0.1, the stack /24 does not overlap a
foreign Docker network, and the Docker VM has at least 2 GiB.

Host tool: Python 3.9 standard library and the docker CLI.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
import sys

MIN_MEMORY = 2 * 1024 * 1024 * 1024


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def parse_env(path: str) -> dict[str, str]:
    found: dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            found[key.strip()] = value.strip()
    return found


def load_manifest(root: str) -> dict:
    with open(os.path.join(root, "deploy", "services.manifest.json"), "r", encoding="utf-8") as handle:
        return json.load(handle)


def active(root: str, name: str, default: str) -> str:
    """Value Compose would use: the shell wins, then .env, then the default."""
    if os.environ.get(name):
        return os.environ[name]
    path = os.path.join(root, ".env")
    if os.path.isfile(path):
        found = parse_env(path)
        if found.get(name):
            return found[name]
    return default


def port_free(port: int) -> str:
    """Return '' when 127.0.0.1:port can be bound, else the reason."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", port))
    except OSError as exc:
        return str(exc)
    finally:
        probe.close()
    return ""


def docker_out(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def main() -> int:
    root = repo_root()
    problems: list[str] = []
    manifest = load_manifest(root)
    versions = parse_env(os.path.join(root, "deploy", "versions.env"))
    py_image = versions.get("PY_IMAGE", "")
    prefix = active(root, manifest["prefix"]["env"], manifest["prefix"]["default"])
    try:
        ours = ipaddress.ip_network(prefix + ".0/24")
    except ValueError:
        problems.append("subnet prefix %r is not an IPv4 prefix" % prefix)
        ours = None

    info = docker_out(["docker", "info", "--format", "{{.NCPU}} {{.MemTotal}}"])
    if info.returncode != 0:
        tail = (info.stdout or "").strip().splitlines()
        problems.append("docker is not answering: %s" % (tail[-1] if tail else "no output"))
        cpus, memory = "?", 0
    else:
        parts = info.stdout.split()
        cpus = parts[0] if parts else "?"
        try:
            memory = int(parts[1])
        except (IndexError, ValueError):
            memory = 0
            problems.append("docker info did not report memory")
        print("docker cpus %s, memory %.2f GiB" % (cpus, memory / (1024 ** 3)))
        if memory < MIN_MEMORY:
            problems.append("docker memory is under 2 GiB")

    if not py_image:
        problems.append("PY_IMAGE is missing from deploy/versions.env")
    else:
        image = docker_out(["docker", "image", "inspect", py_image])
        if image.returncode != 0:
            problems.append("base image is not cached: %s" % py_image)
        else:
            print("base image cached")

    for item in manifest["published_ports"]:
        port = int(active(root, item["env"], str(item["default"])))
        reason = port_free(port)
        if reason:
            problems.append("127.0.0.1:%d is not free (%s)" % (port, reason))
        else:
            print("port %d free" % port)

    if ours is not None and info.returncode == 0:
        listed = docker_out(["docker", "network", "ls", "-q"])
        if listed.returncode != 0:
            problems.append("docker network ls failed")
        else:
            ids = listed.stdout.split()
            foreign = []
            if ids:
                inspected = docker_out(["docker", "network", "inspect"] + ids)
                if inspected.returncode != 0:
                    problems.append("docker network inspect failed")
                else:
                    for net in json.loads(inspected.stdout):
                        name = net.get("Name") or ""
                        if name == "wwaa-poc" or name.startswith("wwaa-poc_"):
                            continue
                        for cfg in (net.get("IPAM") or {}).get("Config") or []:
                            subnet = cfg.get("Subnet") or ""
                            if ":" in subnet:
                                continue
                            try:
                                other = ipaddress.ip_network(subnet)
                            except ValueError:
                                continue
                            if other.overlaps(ours):
                                foreign.append("%s %s" % (name, subnet))
            if foreign:
                problems.append("subnet overlaps %s" % ", ".join(foreign))
            else:
                print("subnet %s overlaps no foreign docker network" % ours)

    if problems:
        print("doctor: not ready")
        for item in problems:
            print("  " + item)
        return 1
    print("doctor: ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
