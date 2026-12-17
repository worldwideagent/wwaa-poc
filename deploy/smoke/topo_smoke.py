#!/usr/bin/env python3
"""Bring the stub topology up, settle the deployment questions, tear it down.

Measures cold start and idle memory. Proves the socket, ownership, genesis,
publishing and internal-network behaviour named in PLAN.md "Settled at the
first gate (M0)". Does not fail on how long startup takes. Host *.localhost
lookups are recorded and are not a failure: the pages are http://127.0.0.1.

The project name is wwaa-poc. This deletes only that project's containers,
networks and volumes.

Host tool: Python 3.9 standard library and the docker CLI. Images are built
with --pull=false from the cached base and are kept. Nothing is pulled.
"""
from __future__ import annotations

import importlib.util
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

REPORT_PATH = "/tmp/wwaa-topo-report.json"
LOG_PATH = "/tmp/wwaa-topo-smoke.log"


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load_checker():
    path = os.path.join(repo_root(), "tools", "manifest_check.py")
    spec = importlib.util.spec_from_file_location("manifest_check", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compose(root: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    command = ["docker", "compose", "-p", "wwaa-poc", "-f", "docker-compose.yml"] + args
    return subprocess.run(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def run(command: list[str], cwd: str | None = None, env: dict | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def build_images(root: str, py_image: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["DOCKER_BUILDKIT"] = "0"
    last = subprocess.CompletedProcess(args=[], returncode=0, stdout="")
    specs = (
        ("deploy/stub/Dockerfile", "wwaa-poc/stub:local"),
        ("deploy/edge/Dockerfile", "wwaa-poc/edge:local"),
        ("deploy/vol-init/Dockerfile", "wwaa-poc/vol-init:local"),
    )
    chunks = []
    for dockerfile, tag in specs:
        last = run(
            [
                "docker", "build", "--pull=false",
                "--build-arg", "PY_IMAGE=" + py_image,
                "-f", dockerfile, "-t", tag, "deploy",
            ],
            cwd=root,
            env=env,
        )
        chunks.append(last.stdout or "")
        if last.returncode != 0:
            last = subprocess.CompletedProcess(args=last.args, returncode=last.returncode, stdout="".join(chunks))
            return last
    return subprocess.CompletedProcess(args=[], returncode=0, stdout="".join(chunks))


def states(root: str) -> list[tuple[str, str, int]]:
    listed = compose(root, ["ps", "-aq"])
    ids = [line for line in (listed.stdout or "").split() if line]
    if not ids or listed.returncode != 0:
        return []
    fmt = '{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}|{{.State.ExitCode}}'
    inspected = run(["docker", "inspect", "-f", fmt] + ids)
    rows = []
    for line in (inspected.stdout or "").splitlines():
        service, status, code = line.split("|")
        rows.append((service, status, int(code)))
    return rows


def wait_exit(root: str, service: str, timeout_s: float) -> int | None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        for name, status, code in states(root):
            if name == service and status == "exited":
                return code
        time.sleep(0.5)
    return None


def probe(root: str, service: str, *args: str) -> tuple[int, str]:
    result = compose(
        root,
        ["exec", "-T", service, "python", "-S", "/opt/wwaa-probe/probe.py", *args],
    )
    return result.returncode, (result.stdout or "").strip()


def parse_mem(text: str) -> int:
    """Parse the used half of a docker-stats memory field into bytes."""
    first = text.split("/")[0].strip()
    number = []
    unit = []
    for char in first:
        if char.isdigit() or char == ".":
            number.append(char)
        elif char != " ":
            unit.append(char)
    scale = {
        "B": 1,
        "KiB": 1024,
        "MiB": 1024 ** 2,
        "GiB": 1024 ** 3,
        "kB": 1000,
        "KB": 1000,
        "MB": 1000 ** 2,
        "GB": 1000 ** 3,
    }
    return int(float("".join(number)) * scale["".join(unit)])


def idle_memory() -> list[tuple[str, int]]:
    result = run(["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"])
    rows = []
    for line in (result.stdout or "").splitlines():
        if "\t" not in line:
            continue
        name, usage = line.split("\t", 1)
        if not name.startswith("wwaa-poc"):
            continue
        try:
            rows.append((name, parse_mem(usage)))
        except (ValueError, KeyError, IndexError):
            rows.append((name, -1))
    return rows


def note(report: dict, name: str, ok: bool, detail: str) -> None:
    report["checks"].append({"name": name, "ok": bool(ok), "detail": detail})
    print("%s %s %s" % ("ok" if ok else "FAIL", name, detail), flush=True)


def expect_line(report: dict, root: str, service: str, args: list[str], name: str, expected: str) -> None:
    code, text = probe(root, service, *args)
    ok = code == 0 and expected in text
    note(report, name, ok, "exit %s %s" % (code, text))


def host_body(port: int) -> str:
    with urllib.request.urlopen("http://127.0.0.1:%d/healthz" % port, timeout=3) as response:
        return response.read(400).decode("utf-8", "replace")


def host_dns(name: str) -> str:
    try:
        infos = socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        return "dns-fail %s" % exc
    addrs = sorted({item[4][0] for item in infos})
    return "dns-ok " + ",".join(addrs)


def dump_logs(root: str) -> None:
    result = compose(root, ["logs", "--no-color"])
    listed = compose(root, ["ps", "-aq"])
    ids = [line for line in (listed.stdout or "").split() if line]
    health = ""
    if ids and listed.returncode == 0:
        inspected = run(
            ["docker", "inspect", "-f", "{{.Name}} status={{.State.Status}} health={{json .State.Health}}"] + ids
        )
        health = inspected.stdout or ""
    with open(LOG_PATH, "w", encoding="utf-8") as handle:
        handle.write(result.stdout or "")
        handle.write("\n-- health --\n")
        handle.write(health)


def write_report(report: dict) -> None:
    with open(REPORT_PATH, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")


class _Stop(Exception):
    """Abort the smoke after a recorded failure. The stack is still torn down."""


def main() -> int:
    root = repo_root()
    report: dict = {"checks": [], "notes": {}}
    status = 1
    try:
        checker = load_checker()
        if checker.main() != 0:
            note(report, "manifest-check", False, "see stdout")
            raise _Stop()
        note(report, "manifest-check", True, "compose config matches")
        versions = checker.parse_env_file(os.path.join(root, "deploy", "versions.env"))
        manifest = checker.load_manifest(root)
        env = checker.interpolation_env(root)
        prefix = env.get("WWAA_SUBNET_PREFIX") or manifest["prefix"]["default"]

        def ip(octet: int) -> str:
            return "%s.%d" % (prefix, octet)

        built = build_images(root, versions["PY_IMAGE"])
        if built.returncode != 0:
            note(report, "image-build", False, (built.stdout or "")[-500:])
            raise _Stop()
        note(report, "image-build", True, "stub edge vol-init")
        compose(root, ["down", "-v", "--remove-orphans"])
        started = time.monotonic()
        up = compose(
            root,
            ["up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"],
        )
        report["notes"]["cold_start_s"] = round(time.monotonic() - started, 3)
        print("cold_start_s %s" % report["notes"]["cold_start_s"], flush=True)
        if up.returncode != 0:
            note(report, "up-wait", False, (up.stdout or "")[-800:])
            raise _Stop()
        note(report, "up-wait", True, "include file, one-shots have dependents")
        rows = states(root)
        running = sorted(name for name, status, _code in rows if status == "running")
        expected = sorted(
            name
            for name, service in manifest["services"].items()
            if not service.get("oneshot") and not service.get("profile")
        )
        note(report, "running-set", running == expected, "running %s" % running)
        for oneshot in ("vol-init", "bootstrap"):
            match = [row for row in rows if row[0] == oneshot]
            note(
                report,
                oneshot + "-exited",
                len(match) == 1 and match[0][1] == "exited" and match[0][2] == 0,
                repr(match),
            )
        present = {row[0] for row in rows}
        note(report, "profiles-off", "edge-lan" not in present and "ollama-gateway" not in present, repr(sorted(present)))
        memory = idle_memory()
        report["notes"]["idle_bytes"] = [
            {"name": name, "bytes": size} for name, size in sorted(memory)
        ]
        total = sum(size for _name, size in memory if size >= 0)
        report["notes"]["idle_total_bytes"] = total
        print("idle_total_mib %.1f" % (total / (1024 ** 2)), flush=True)

        for name in running:
            code, text = probe(root, name, "egress")
            if name == "edge-proxy":
                report["notes"]["edge_proxy_egress"] = text
                print("record edge-proxy egress %s" % text, flush=True)
                continue
            note(report, "egress-" + name, code == 0 and text.startswith("connect-fail"), text)

        for service in ("sam-node", "sam-signer"):
            for host in ("example.com", "host.docker.internal"):
                code, text = probe(root, service, "dns", host)
                note(report, "dns-%s-%s" % (service, host), code == 0 and text.startswith("dns-fail"), text)
        _code, gateway = probe(root, "sam-node", "tcp", ip(1), "53")
        report["notes"]["gateway_tcp"] = gateway
        print("record gateway %s" % gateway, flush=True)

        expect_line(report, root, "sam-node", ["peer", "/run/wwaa/delegate.sock"], "peer-node", "allow 10002")
        expect_line(report, root, "sam-signer", ["peer", "/run/wwaa/delegate.sock"], "peer-signer", "deny 10001")
        expect_line(report, root, "owner-console", ["peer", "/run/wwaa/cold.sock"], "peer-console", "allow 10004")
        expect_line(report, root, "cold-device", ["peer", "/run/wwaa/cold.sock"], "peer-cold", "deny 10006")
        expect_line(
            report, root, "nomad-node", ["peer", "/run/wwaa-verify2/verify2.sock"], "peer-nomad", "allow 10002"
        )
        expect_line(
            report, root, "nomad-verify2", ["peer", "/run/wwaa-verify2/verify2.sock"], "peer-verify2", "deny 10007"
        )
        expect_line(report, root, "sam-node", ["write", "/run/wwaa/ro-probe"], "socket-ro", "write-fail 30")
        code, text = probe(root, "sam-signer", "stat", "/var/lib/wwaa/keys")
        note(report, "key-dir", code == 0 and text.startswith("10001 ") and text.endswith("0o700"), text)
        code, text = probe(root, "sam-signer", "stat", "/var/lib/wwaa/keys/stand-in-secret.txt")
        note(report, "key-file", code == 0 and text.endswith("0o600"), text)
        code, text = probe(root, "ledger-sequencer", "read", "/etc/wwaa/genesis/genesis.json")
        holders = (
            "sam-signer", "nomad-signer", "alex-signer", "maya-signer",
            "validator-1", "validator-2", "validator-3", "cold-device", "redteam-actor",
        )
        genesis_ok = code == 0 and "stand-in-secret" not in text and all(name in text for name in holders)
        note(report, "genesis", genesis_ok, "exit %s bytes %d" % (code, len(text)))

        expect_line(report, root, "inspector", ["tcp", ip(2), "7100"], "mesh-refuses-api", "tcp-fail")
        expect_line(report, root, "inspector", ["tcp", ip(2), "7000"], "mesh-reaches-border", "tcp-ok")
        expect_line(report, root, "inspector", ["tcp", ip(2), "7900"], "mesh-refuses-hooks", "tcp-fail")
        expect_line(report, root, "wwaaa-client-app", ["tcp", ip(42), "7000"], "app-refuses-border", "tcp-fail")
        expect_line(report, root, "wwaaa-client-app", ["tcp", ip(42), "7100"], "app-reaches-api", "tcp-ok")
        guest_port = env.get("WWAA_PORT_GUEST") or "8081"
        inspector_port = env.get("WWAA_PORT_INSPECTOR") or "8080"
        expect_line(
            report, root, "inspector", ["tcp", ip(74), inspector_port], "proxy-silent-on-ui", "tcp-fail"
        )
        code, text = probe(root, "scenario-runner", "http", "http://%s:%s/healthz" % (ip(122), inspector_port))
        note(report, "proxy-inspector", code == 0 and '"service": "inspector"' in text, text[:300])
        code, text = probe(root, "scenario-runner", "http", "http://%s:%s/healthz" % (ip(122), guest_port))
        note(report, "proxy-guest", code == 0 and '"service": "wwaaa-client-app"' in text, text[:300])
        expect_line(report, root, "sam-node", ["tcp", ip(35), "7300"], "node-refuses-validator", "tcp-fail")
        expect_line(report, root, "ledger-sequencer", ["tcp", ip(35), "7300"], "sequencer-reaches-validator", "tcp-ok")
        code, text = probe(root, "scenario-runner", "dns", "guest.localhost")
        note(report, "alias-guest", code == 0 and text == "dns-ok " + ip(122), text)
        code, text = probe(
            root, "scenario-runner", "http", "http://guest.localhost:%s/healthz" % guest_port
        )
        note(report, "alias-guest-http", code == 0 and '"service": "wwaaa-client-app"' in text, text[:300])

        pages = []
        for item in manifest["published_ports"]:
            port = int(env.get(item["env"]) or item["default"])
            try:
                body = host_body(port)
            except OSError as exc:
                note(report, "host-port-%d" % port, False, str(exc))
                continue
            ok = '"service": "%s"' % item["backend"] in body
            note(report, "host-port-%d" % port, ok, body[:200])
            pages.append({"port": port, "alias": item["alias"], "dns": host_dns(item["alias"])})
        report["notes"]["host_dns"] = pages
        for item in pages:
            print("record host %s %s" % (item["alias"], item["dns"]), flush=True)

        warm = time.monotonic()
        again = compose(
            root,
            ["up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"],
        )
        report["notes"]["warm_start_s"] = round(time.monotonic() - warm, 3)
        note(report, "up-wait-again", again.returncode == 0, "warm_start_s %s" % report["notes"]["warm_start_s"])
        for service in ("vol-init", "bootstrap"):
            recreated = compose(
                root,
                ["up", "-d", "--no-deps", "--force-recreate", "--pull", "never", "--no-build", service],
            )
            code = wait_exit(root, service, 60)
            note(report, service + "-rerun", recreated.returncode == 0 and code == 0, "exit %s" % code)
        code, text = probe(root, "sam-signer", "stat", "/var/lib/wwaa/keys")
        note(report, "key-dir-again", code == 0 and text.endswith("0o700"), text)
        code, text = probe(root, "ledger-sequencer", "read", "/etc/wwaa/genesis/genesis.json")
        note(report, "genesis-again", code == 0 and "stand-in-secret" not in text and "sam-signer" in text, "bytes %d" % len(text))
        status = 0 if all(item["ok"] for item in report["checks"]) else 1
    except _Stop:
        status = 1
    finally:
        write_report(report)
        if status != 0:
            dump_logs(root)
        down = compose(root, ["down", "-v", "--remove-orphans"])
        print("down exit %s" % down.returncode, flush=True)
        if down.returncode != 0:
            print(down.stdout[-400:] if down.stdout else "", flush=True)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
