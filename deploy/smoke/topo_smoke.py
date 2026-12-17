#!/usr/bin/env python3
"""Bring the topology up, verify real signers/cold-device + token hand-off, tear down.

Measures cold start (fresh volumes), warm restart (existing volumes) and idle memory.
Proves the socket, ownership, real key generation, public-only export, peer-uid
enforcement, network isolation, token hand-off, publishing and internal-network
behaviour named in PLAN.md and TOPOLOGY-FINDINGS.md.

The project name is wwaa-poc. This deletes only that project's containers,
networks and volumes.

Host tool: Python 3.9 standard library and the docker CLI. Images are built
offline with --pull=false and DOCKER_BUILDKIT=0 and are kept. Nothing is pulled.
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
from typing import Any, Dict, List, Tuple

REPORT_PATH = "/tmp/wwaa-topo-report.json"
LOG_PATH = "/tmp/wwaa-topo-smoke.log"

# Exact public and secret key lengths (bytes) from protocol/wwaa_core/crypto_pq.
PUBLIC_KEY_LEN = {
    "slh-dsa-shake-128f": 32,
    "slh-dsa-shake-128s": 32,
    "frodokem-640-shake-salted": 9616,
}
SECRET_KEY_LENS = {64, 19888}

SIGNER_RUNTIMES = (
    ("sam", "sam-signer", "sam-node", "sam"),
    ("nomad", "nomad-signer", "nomad-node", "sam"),
    ("alex", "alex-signer", "alex-node", "alex"),
    ("maya", "maya-signer", "maya-node", "maya"),
)

TOKEN_PAIRS = (
    ("sam", "sam-node", "wwaaa-client-app", 10031),
    ("alex", "alex-node", "openstay-host-app", 10032),
    ("nomad", "nomad-node", "nomad-client-app", 10033),
    ("maya", "maya-node", "turnover-oracle-app", 10034),
)

COLD_OWNERS = ("sam", "alex", "maya", "acoustic-lab", "hvac-coop")


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load_module(name: str, rel_path: str):
    path = os.path.join(repo_root(), rel_path)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compose(root: str, args: List[str], stdin_text: str | None = None) -> subprocess.CompletedProcess:
    command = ["docker", "compose", "-p", "wwaa-poc", "-f", "docker-compose.yml"] + args
    return subprocess.run(
        command,
        cwd=root,
        input=stdin_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def run(command: List[str], cwd: str | None = None, env: Dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def states(root: str) -> List[Tuple[str, str, int]]:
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


def _probe_source(root: str) -> str:
    with open(os.path.join(root, "deploy", "stub", "probe.py"), "r", encoding="utf-8") as handle:
        return handle.read()


def probe(root: str, probe_src: str, service: str, *args: str) -> Tuple[int, str]:
    """Run probe.py inside any Python container via stdin (works on images without probe.py)."""
    result = compose(
        root,
        ["exec", "-T", service, "python", "-S", "-", *args],
        stdin_text=probe_src,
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


def idle_memory() -> List[Tuple[str, int]]:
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


def container_mounts(root: str, service: str) -> List[Dict[str, Any]]:
    cid = compose(root, ["ps", "-q", service])
    container_id = (cid.stdout or "").strip()
    if not container_id or cid.returncode != 0:
        return []
    inspected = run(["docker", "inspect", "-f", "{{json .Mounts}}", container_id])
    if inspected.returncode != 0:
        return []
    return json.loads(inspected.stdout)


def note(report: dict, name: str, ok: bool, detail: str) -> None:
    report["checks"].append({"name": name, "ok": bool(ok), "detail": detail})
    print("%s %s %s" % ("ok" if ok else "FAIL", name, detail), flush=True)


def expect_line(
    report: dict, root: str, probe_src: str, service: str, args: List[str], name: str, expected: str
) -> None:
    code, text = probe(root, probe_src, service, *args)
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


def validate_public_export(entries: List[Dict[str, Any]], raw_text: str, expected_filename: str, expected_keys: Tuple[str, ...]) -> Tuple[bool, str]:
    """Assert a public volume holds only the expected public JSON with exact public-key lengths."""
    names = [item["name"] for item in entries]
    if names != [expected_filename]:
        return False, "unexpected files %r" % (names,)
    for item in entries:
        lower = item["name"].lower()
        if any(bad in lower for bad in ("secret", ".key", "state", "audit")):
            return False, "suspicious filename %r" % (item["name"],)
        if item["size"] in SECRET_KEY_LENS:
            return False, "suspicious file size %d" % item["size"]
    if "secret_key" in raw_text or "stand-in-secret" in raw_text:
        return False, "secret marker in public export"
    try:
        doc = json.loads(raw_text)
    except ValueError as exc:
        return False, "invalid json: %s" % exc
    if set(doc.keys()) != set(expected_keys):
        return False, "keys %s != expected %s" % (sorted(doc), sorted(expected_keys))
    for role, record in doc.items():
        if "secret_key" in record or "secret_key" in record.get("key", {}):
            return False, "secret_key field in %s" % role
        key_obj = record.get("key") or {}
        suite = key_obj.get("suite_id")
        pk_hex = key_obj.get("public_key", "")
        expected_len = PUBLIC_KEY_LEN.get(suite)
        if expected_len is None:
            return False, "unknown suite %r on %s" % (suite, role)
        raw_pk = bytes.fromhex(pk_hex)
        if len(raw_pk) != expected_len or len(raw_pk) in SECRET_KEY_LENS:
            return False, "%s key len %d != %d" % (role, len(raw_pk), expected_len)
        if not str(record.get("key_id", "")).startswith("s512:"):
            return False, "%s bad key_id %r" % (role, record.get("key_id"))
    return True, "ok %d public keys (%d bytes)" % (len(doc), len(raw_text))


class _Stop(Exception):
    """Abort the smoke after a recorded failure. The stack is still torn down."""


def main() -> int:
    root = repo_root()
    probe_src = _probe_source(root)
    report: dict = {"checks": [], "notes": {}}
    status = 1
    try:
        checker = _load_module("manifest_check", "tools/manifest_check.py")
        if checker.main() != 0:
            note(report, "manifest-check", False, "see stdout")
            raise _Stop()
        note(report, "manifest-check", True, "compose config matches")
        manifest = checker.load_manifest(root)
        env = checker.interpolation_env(root)
        prefix = env.get("WWAA_SUBNET_PREFIX") or manifest["prefix"]["default"]

        def ip(octet: int) -> str:
            return "%s.%d" % (prefix, octet)

        builder = _load_module("image_build", "deploy/images/build.py")
        rc, sizes, build_log = builder.build_all(root, include_stub=True, quiet=True)
        if rc != 0:
            note(report, "image-build", False, build_log[-500:])
            raise _Stop()
        report["notes"]["image_sizes"] = [{"tag": t, "bytes": s} for t, s in sizes]
        note(report, "image-build", True, "%d images built" % len(sizes))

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
        note(report, "up-wait", True, "include file, real signers + cold-device healthy")

        rows = states(root)
        running = sorted(name for name, st, _code in rows if st == "running")
        expected = sorted(
            name
            for name, service in manifest["services"].items()
            if not service.get("oneshot") and not service.get("profile")
        )
        note(report, "running-set", running == expected, "running %d" % len(running))
        for oneshot in ("vol-init", "bootstrap"):
            match = [row for row in rows if row[0] == oneshot]
            note(
                report,
                oneshot + "-exited",
                len(match) == 1 and match[0][1] == "exited" and match[0][2] == 0,
                repr(match),
            )
        present = {row[0] for row in rows}
        note(report, "profiles-off", "edge-lan" not in present and "ollama-gateway" not in present, "lan/ollama absent")

        memory = idle_memory()
        report["notes"]["idle_bytes"] = [{"name": name, "bytes": size} for name, size in sorted(memory)]
        total = sum(size for _name, size in memory if size >= 0)
        report["notes"]["idle_total_bytes"] = total
        print("idle_total_mib %.1f" % (total / (1024 ** 2)), flush=True)

        # 1. Egress and DNS isolation across all 24 running workloads
        for name in running:
            code, text = probe(root, probe_src, name, "egress")
            if name == "edge-proxy":
                report["notes"]["edge_proxy_egress"] = text
                print("record edge-proxy egress %s" % text, flush=True)
                continue
            note(report, "egress-" + name, code == 0 and text.startswith("connect-fail"), text)

        for service in ("sam-node", "sam-signer", "cold-device"):
            for host in ("example.com", "host.docker.internal"):
                code, text = probe(root, probe_src, service, "dns", host)
                note(report, "dns-%s-%s" % (service, host), code == 0 and text.startswith("dns-fail"), text)
        _code, gateway = probe(root, probe_src, "sam-node", "tcp", ip(1), "53")
        report["notes"]["gateway_tcp"] = gateway
        print("record gateway %s" % gateway, flush=True)

        # 2. Signers and cold-device have no network interface besides loopback
        for svc in ("sam-signer", "nomad-signer", "alex-signer", "maya-signer", "cold-device"):
            code, text = probe(root, probe_src, svc, "netifs")
            info = json.loads(text) if code == 0 and text.startswith("{") else {}
            ok_net = (
                code == 0
                and info.get("up") == ["lo"]
                and info.get("eth") == []
                and info.get("routes") == 0
            )
            note(
                report,
                "netifs-" + svc,
                ok_net,
                "up=%s eth=%s routes=%s" % (info.get("up"), info.get("eth"), info.get("routes")),
            )
        # Positive control: a networked node has ethernet interfaces and routes
        code, text = probe(root, probe_src, "sam-node", "netifs")
        node_net = json.loads(text) if code == 0 and text.startswith("{") else {}
        note(
            report,
            "netifs-sam-node-control",
            code == 0 and len(node_net.get("eth") or []) >= 1 and (node_net.get("routes") or 0) >= 1,
            "up=%s routes=%s" % (node_net.get("up"), node_net.get("routes")),
        )

        # 3. Real signers: keys on first start, public-only export, real daemon ping + UID refusal
        first_pubs: Dict[str, str] = {}
        for rt, signer_svc, node_svc, acct in SIGNER_RUNTIMES:
            code, text = probe(root, probe_src, signer_svc, "stat", "/var/lib/wwaa/keys")
            note(report, "key-dir-" + rt, code == 0 and text == "10001 10001 0o700", text)
            code, ls_keys = probe(root, probe_src, signer_svc, "ls", "/var/lib/wwaa/keys")
            key_entries = json.loads(ls_keys) if code == 0 and ls_keys.startswith("[") else []
            key_map = {item["name"]: item["mode"] for item in key_entries}
            needed = ("delegate.key", "adjudicator.key", "kem.key", "state.json", "audit.jsonl")
            keys_ok = all(key_map.get(k) == "0o600" for k in needed)
            note(report, "key-files-" + rt, code == 0 and keys_ok, repr(key_map))
            code, ready_text = probe(root, probe_src, signer_svc, "read", "/tmp/signer.ready")
            note(report, "ready-" + rt, code == 0 and ready_text.strip() == "ready", ready_text.strip())

            code, ls_pub = probe(root, probe_src, signer_svc, "ls", "/var/lib/wwaa/pub")
            pub_entries = json.loads(ls_pub) if code == 0 and ls_pub.startswith("[") else []
            code2, pub_raw = probe(root, probe_src, signer_svc, "read", "/var/lib/wwaa/pub/public_keys.json")
            ok_pub, pub_detail = (
                validate_public_export(pub_entries, pub_raw, "public_keys.json", ("delegate", "adjudicator", "kem"))
                if code == 0 and code2 == 0
                else (False, "probe exit %s/%s" % (code, code2))
            )
            note(report, "pub-only-" + rt, ok_pub, pub_detail)
            first_pubs[signer_svc] = pub_raw
            pub_doc = json.loads(pub_raw) if ok_pub else {}

            for role in ("delegate", "adjudicator", "kem"):
                sock_path = "/run/wwaa/%s.sock" % role
                pcode, ptext = probe(root, probe_src, node_svc, "signer-ping", sock_path, acct)
                reply = json.loads(ptext) if pcode == 0 and ptext.startswith("{") else {}
                expected_kid = (pub_doc.get(role) or {}).get("key_id")
                expected_pk = ((pub_doc.get(role) or {}).get("key") or {}).get("public_key")
                ping_ok = (
                    pcode == 0
                    and reply.get("result") == "SIGNED"
                    and reply.get("code") is None
                    and reply.get("key_id") == expected_kid
                    and reply.get("public_key") == expected_pk
                )
                note(report, "peer-allow-%s-%s" % (rt, role), ping_ok, "result=%s key_id=%s" % (reply.get("result"), str(reply.get("key_id"))[:20]))

            rcode, rtext = probe(root, probe_src, signer_svc, "signer-ping", "/run/wwaa/delegate.sock", acct)
            refused = json.loads(rtext) if rcode == 0 and rtext.startswith("{") else {}
            note(
                report,
                "peer-deny-" + rt,
                rcode == 0 and refused.get("result") == "REFUSED" and refused.get("code") == "GRANT_RESTRICTED",
                "result=%s code=%s" % (refused.get("result"), refused.get("code")),
            )

        # 4. Real cold-device: keys, public-only export, console allow, self deny
        code, text = probe(root, probe_src, "cold-device", "stat", "/var/lib/wwaa/keys")
        note(report, "key-dir-cold", code == 0 and text == "10006 10006 0o700", text)
        code, ls_cold = probe(root, probe_src, "cold-device", "ls", "/var/lib/wwaa/keys")
        cold_entries = json.loads(ls_cold) if code == 0 and ls_cold.startswith("[") else []
        cold_map = {item["name"]: item["mode"] for item in cold_entries}
        cold_needed = tuple("cold_%s.key" % o for o in COLD_OWNERS) + ("cold_state.json", "cold_audit.jsonl")
        note(report, "key-files-cold", code == 0 and all(cold_map.get(k) == "0o600" for k in cold_needed), repr(cold_map))
        code, cold_ready = probe(root, probe_src, "cold-device", "read", "/tmp/cold.ready")
        note(report, "ready-cold", code == 0 and cold_ready.strip() == "ready", cold_ready.strip())

        code, ls_cold_pub = probe(root, probe_src, "cold-device", "ls", "/var/lib/wwaa/pub")
        cold_pub_entries = json.loads(ls_cold_pub) if code == 0 and ls_cold_pub.startswith("[") else []
        code2, cold_pub_raw = probe(root, probe_src, "cold-device", "read", "/var/lib/wwaa/pub/cold_public_keys.json")
        ok_cold_pub, cold_pub_detail = (
            validate_public_export(cold_pub_entries, cold_pub_raw, "cold_public_keys.json", COLD_OWNERS)
            if code == 0 and code2 == 0
            else (False, "probe exit %s/%s" % (code, code2))
        )
        note(report, "pub-only-cold", ok_cold_pub, cold_pub_detail)
        first_pubs["cold-device"] = cold_pub_raw
        cold_doc = json.loads(cold_pub_raw) if ok_cold_pub else {}

        pcode, ptext = probe(root, probe_src, "owner-console", "signer-ping", "/run/wwaa/cold.sock", "sam")
        cold_reply = json.loads(ptext) if pcode == 0 and ptext.startswith("{") else {}
        note(
            report,
            "peer-allow-cold",
            pcode == 0
            and cold_reply.get("result") == "SIGNED"
            and cold_reply.get("key_id") == (cold_doc.get("sam") or {}).get("key_id"),
            "result=%s key_id=%s" % (cold_reply.get("result"), str(cold_reply.get("key_id"))[:20]),
        )
        rcode, rtext = probe(root, probe_src, "cold-device", "signer-ping", "/run/wwaa/cold.sock", "sam")
        cold_refused = json.loads(rtext) if rcode == 0 and rtext.startswith("{") else {}
        note(
            report,
            "peer-deny-cold",
            rcode == 0 and cold_refused.get("result") == "REFUSED" and cold_refused.get("code") == "GRANT_RESTRICTED",
            "result=%s code=%s" % (cold_refused.get("result"), cold_refused.get("code")),
        )

        # Stub verify2 socket & read-only socket mount checks
        expect_line(
            report, root, probe_src, "nomad-node", ["peer", "/run/wwaa-verify2/verify2.sock"], "peer-nomad", "allow 10002"
        )
        expect_line(
            report, root, probe_src, "nomad-verify2", ["peer", "/run/wwaa-verify2/verify2.sock"], "peer-verify2", "deny 10007"
        )
        expect_line(report, root, probe_src, "sam-node", ["write", "/run/wwaa/ro-probe"], "socket-ro", "write-fail 30")

        # 5. Genesis assembled by stub bootstrap from real + stub public files
        code, genesis_first = probe(root, probe_src, "ledger-sequencer", "read", "/etc/wwaa/genesis/genesis.json")
        holders = (
            "sam-signer", "nomad-signer", "alex-signer", "maya-signer",
            "validator-1", "validator-2", "validator-3", "cold-device", "redteam-actor",
        )
        genesis_ok = (
            code == 0
            and "stand-in-secret" not in genesis_first
            and '"secret_key"' not in genesis_first
            and all(name in genesis_first for name in holders)
        )
        note(report, "genesis", genesis_ok, "exit %s bytes %d" % (code, len(genesis_first)))

        # 6. Application token hand-off plumbing (all four pairs)
        for rt, node_svc, app_svc, gid in TOKEN_PAIRS:
            code, st_dir = probe(root, probe_src, node_svc, "stat", "/run/wwaa-token")
            note(report, "token-dir-" + rt, code == 0 and st_dir == "10002 %d 0o2750" % gid, st_dir)
            code, st_file = probe(root, probe_src, node_svc, "stat", "/run/wwaa-token/app.token")
            note(report, "token-file-" + rt, code == 0 and st_file == "10002 %d 0o640" % gid, st_file)
            code, tok_text = probe(root, probe_src, app_svc, "read", "/run/wwaa-token/app.token")
            note(report, "token-read-" + rt, code == 0 and tok_text == "stub-token-" + rt, repr(tok_text))
            expect_line(report, root, probe_src, app_svc, ["write", "/run/wwaa-token/ro-probe"], "token-ro-" + rt, "write-fail 30")
            mounts = container_mounts(root, app_svc)
            token_vols = sorted(
                m.get("Name", "") for m in mounts if str(m.get("Name", "")).endswith("-token")
            )
            note(
                report,
                "token-isolation-" + rt,
                token_vols == ["wwaa-poc_%s-token" % rt],
                "mounts=%s" % token_vols,
            )

        # 7. Per-address listeners and published ports
        expect_line(report, root, probe_src, "inspector", ["tcp", ip(2), "7100"], "mesh-refuses-api", "tcp-fail")
        expect_line(report, root, probe_src, "inspector", ["tcp", ip(2), "7000"], "mesh-reaches-border", "tcp-ok")
        expect_line(report, root, probe_src, "inspector", ["tcp", ip(2), "7900"], "mesh-refuses-hooks", "tcp-fail")
        expect_line(report, root, probe_src, "wwaaa-client-app", ["tcp", ip(42), "7000"], "app-refuses-border", "tcp-fail")
        expect_line(report, root, probe_src, "wwaaa-client-app", ["tcp", ip(42), "7100"], "app-reaches-api", "tcp-ok")
        guest_port = env.get("WWAA_PORT_GUEST") or "8081"
        inspector_port = env.get("WWAA_PORT_INSPECTOR") or "8080"
        expect_line(report, root, probe_src, "inspector", ["tcp", ip(74), inspector_port], "proxy-silent-on-ui", "tcp-fail")
        code, text = probe(root, probe_src, "scenario-runner", "http", "http://%s:%s/healthz" % (ip(122), inspector_port))
        note(report, "proxy-inspector", code == 0 and '"service": "inspector"' in text, text[:300])
        code, text = probe(root, probe_src, "scenario-runner", "http", "http://%s:%s/healthz" % (ip(122), guest_port))
        note(report, "proxy-guest", code == 0 and '"service": "wwaaa-client-app"' in text, text[:300])
        expect_line(report, root, probe_src, "sam-node", ["tcp", ip(35), "7300"], "node-refuses-validator", "tcp-fail")
        expect_line(report, root, probe_src, "ledger-sequencer", ["tcp", ip(35), "7300"], "sequencer-reaches-validator", "tcp-ok")
        code, text = probe(root, probe_src, "scenario-runner", "dns", "guest.localhost")
        note(report, "alias-guest", code == 0 and text == "dns-ok " + ip(122), text)
        code, text = probe(root, probe_src, "scenario-runner", "http", "http://guest.localhost:%s/healthz" % guest_port)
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

        # 8. Second up with existing volumes (down WITHOUT -v, then up --wait): reuses keys!
        down_keep = compose(root, ["down", "--remove-orphans"])
        note(report, "down-keep-volumes", down_keep.returncode == 0, "exit %d" % down_keep.returncode)
        if down_keep.returncode != 0:
            raise _Stop()
        warm = time.monotonic()
        again = compose(
            root,
            ["up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"],
        )
        report["notes"]["warm_start_s"] = round(time.monotonic() - warm, 3)
        print("warm_start_s %s" % report["notes"]["warm_start_s"], flush=True)
        note(report, "up-wait-existing-volumes", again.returncode == 0, "warm_start_s %s" % report["notes"]["warm_start_s"])
        if again.returncode != 0:
            raise _Stop()

        rows2 = states(root)
        for oneshot in ("vol-init", "bootstrap"):
            match = [row for row in rows2 if row[0] == oneshot]
            note(
                report,
                oneshot + "-rerun",
                len(match) == 1 and match[0][1] == "exited" and match[0][2] == 0,
                repr(match),
            )
        for rt, signer_svc, _node_svc, _acct in SIGNER_RUNTIMES:
            code, pub_again = probe(root, probe_src, signer_svc, "read", "/var/lib/wwaa/pub/public_keys.json")
            note(
                report,
                "keys-reused-" + rt,
                code == 0 and pub_again == first_pubs[signer_svc],
                "bytes=%d unchanged=%s" % (len(pub_again), pub_again == first_pubs[signer_svc]),
            )
        code, cold_again = probe(root, probe_src, "cold-device", "read", "/var/lib/wwaa/pub/cold_public_keys.json")
        note(
            report,
            "keys-reused-cold",
            code == 0 and cold_again == first_pubs["cold-device"],
            "bytes=%d unchanged=%s" % (len(cold_again), cold_again == first_pubs["cold-device"]),
        )
        code, text = probe(root, probe_src, "sam-signer", "stat", "/var/lib/wwaa/keys")
        note(report, "key-dir-again", code == 0 and text == "10001 10001 0o700", text)
        code, genesis_again = probe(root, probe_src, "ledger-sequencer", "read", "/etc/wwaa/genesis/genesis.json")
        note(
            report,
            "genesis-again",
            code == 0 and genesis_again == genesis_first,
            "bytes=%d unchanged=%s" % (len(genesis_again), genesis_again == genesis_first),
        )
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
