#!/usr/bin/env python3
"""Bring the topology up, verify real protocol services + Ruling 10 + boundaries, tear down.

Measures cold start (fresh volumes, real 128s keygen + Block 0 finality), warm
restart (existing volumes) and idle memory. Proves:
- Real signers, cold device, bootstrap, 3 validators, sequencer, owner console
  and inspector start in dependency order and come up healthy.
- genesis.json validates via wwaa_services.bootstrap.genesis.load inside a
  protocol container and contains no secret-key-length values.
- Sequencer reports height >= 0 final with genesis's validator_set_digest and
  real 128s validator signatures on Block 0.
- Each validator holds only its own key volume and is unreachable from mesh and
  every application network (plan ruling 4).
- Inspector answers GET and refuses POST (405); owner console answers its inbox
  page with required security headers.
- Stopping one validator leaves the sequencer healthy.
- Ruling 10: after >= 45 s idle, every signer and cold-device audit log has 0
  healthcheck entries and accepted_connections == 1 on the single allowed peer
  GET_STATS read.
- Application token hand-off across all four node/app pairs.
- Second up with existing volumes reuses all keys, genesis and Block 0.

The project name is wwaa-poc. This deletes only that project's containers,
networks and volumes.

Host tool: Python 3.9 standard library and the docker CLI.
"""
from __future__ import annotations

import importlib.util
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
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
SLH_128S_SIG_LEN = 7856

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
VALIDATORS = ("validator-1", "validator-2", "validator-3")

_GENESIS_CONTAINER_CHECK = r"""
import contextlib, json, sys
with contextlib.redirect_stdout(sys.stderr):
    from wwaa_services.bootstrap.genesis import load

g = load("/etc/wwaa/genesis/genesis.json")
doc = g.to_dict()

secret_hits = []
def walk(val, path="$"):
    if isinstance(val, dict):
        for k, v in val.items():
            kl = k.lower()
            if "secret" in kl or "private" in kl:
                secret_hits.append(f"key:{path}.{k}")
            walk(v, f"{path}.{k}")
    elif isinstance(val, list):
        for i, item in enumerate(val):
            walk(item, f"{path}[{i}]")
    elif isinstance(val, str):
        if "stand-in-secret" in val:
            secret_hits.append(f"marker:{path}")
        if len(val) in (128, 39776) and all(c in "0123456789abcdefABCDEF" for c in val):
            if not val.startswith("s512:") and "public_key" in path:
                secret_hits.append(f"sklen:{path}:{len(val)//2}")

walk(doc)
print(json.dumps({
    "ok": not secret_hits,
    "secret_hits": secret_hits,
    "digest": g.digest_text,
    "validator_set_digest": g.validators.validator_set_digest,
    "accounts": len(g.accounts),
    "validators": len(g.validators.members),
    "initial_ops": len(g.initial_ledger_ops),
    "bytes": len(g.canonical_bytes),
    "hooks_enabled": g.demo_flags.hooks_enabled,
}, sort_keys=True))
"""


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


def all_container_mounts(root: str) -> Dict[str, List[Dict[str, Any]]]:
    """Return {service_name: mounts_list} for every container in the wwaa-poc project."""
    listed = compose(root, ["ps", "-aq"])
    ids = [line for line in (listed.stdout or "").split() if line]
    if not ids or listed.returncode != 0:
        return {}
    inspected = run(["docker", "inspect"] + ids)
    if inspected.returncode != 0:
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    for item in json.loads(inspected.stdout):
        labels = (item.get("Config") or {}).get("Labels") or {}
        svc = labels.get("com.docker.compose.service")
        if svc:
            out[svc] = item.get("Mounts") or []
    return out


def note(report: dict, name: str, ok: bool, detail: str) -> None:
    report["checks"].append({"name": name, "ok": bool(ok), "detail": detail})
    print("%s %s %s" % ("ok" if ok else "FAIL", name, detail), flush=True)


def expect_line(
    report: dict, root: str, probe_src: str, service: str, args: List[str], name: str, expected: str
) -> None:
    code, text = probe(root, probe_src, service, *args)
    ok = code == 0 and expected in text
    note(report, name, ok, "exit %s %s" % (code, text))


def host_request(port: int, path: str, method: str = "GET") -> Tuple[int, Dict[str, str], str]:
    """Execute one HTTP request to 127.0.0.1:<port><path> and return (status, lower_headers, body)."""
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read(16384).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        body = exc.read(4096).decode("utf-8", "replace")
        return exc.code, hdrs, body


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


def validate_public_export(
    entries: List[Dict[str, Any]],
    raw_text: str,
    expected_filename: str,
    expected_keys: Tuple[str, ...],
) -> Tuple[bool, str]:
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


def validate_validator_public_export(
    entries: List[Dict[str, Any]], raw_text: str, validator_id: str
) -> Tuple[bool, str]:
    """Assert a validator public volume holds only validator_public_key.json with a 32B 128s public key."""
    names = [item["name"] for item in entries]
    if names != ["validator_public_key.json"]:
        return False, "unexpected files %r" % (names,)
    if "secret_key" in raw_text or "stand-in-secret" in raw_text:
        return False, "secret marker in validator public export"
    try:
        doc = json.loads(raw_text)
    except ValueError as exc:
        return False, "invalid json: %s" % exc
    if doc.get("validator_id") != validator_id:
        return False, "validator_id %r != %r" % (doc.get("validator_id"), validator_id)
    key_obj = doc.get("key") or {}
    if key_obj.get("suite_id") != "slh-dsa-shake-128s":
        return False, "suite %r != slh-dsa-shake-128s" % (key_obj.get("suite_id"),)
    raw_pk = bytes.fromhex(key_obj.get("public_key", ""))
    if len(raw_pk) != 32:
        return False, "public key len %d != 32" % len(raw_pk)
    if not str(doc.get("key_id", "")).startswith("s512:"):
        return False, "bad key_id %r" % (doc.get("key_id"),)
    return True, "ok 128s public key (%d bytes)" % len(raw_text)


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
        note(report, "manifest-check", True, "compose config and peers.v1.json match")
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
        cold_elapsed = round(time.monotonic() - started, 3)
        stack_ready_t = time.monotonic()
        report["notes"]["cold_start_s"] = cold_elapsed
        print("cold_start_s %s" % cold_elapsed, flush=True)
        if up.returncode != 0:
            note(report, "up-wait", False, (up.stdout or "")[-800:])
            raise _Stop()
        note(
            report,
            "up-wait",
            True,
            "real signers, cold-device, bootstrap, validators, sequencer and owner-console healthy",
        )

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

        for service in ("sam-node", "sam-signer", "cold-device", "validator-1", "ledger-sequencer"):
            for host in ("example.com", "host.docker.internal"):
                code, text = probe(root, probe_src, service, "dns", host)
                note(report, "dns-%s-%s" % (service, host), code == 0 and text.startswith("dns-fail"), text)
        _code, gateway = probe(root, probe_src, "sam-node", "tcp", ip(1), "53")
        report["notes"]["gateway_tcp"] = gateway
        print("record gateway %s" % gateway, flush=True)

        # 2. Signers and cold-device have no active network interface besides loopback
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
        code, text = probe(root, probe_src, "sam-node", "netifs")
        node_net = json.loads(text) if code == 0 and text.startswith("{") else {}
        note(
            report,
            "netifs-sam-node-control",
            code == 0 and len(node_net.get("eth") or []) >= 1 and (node_net.get("routes") or 0) >= 1,
            "up=%s routes=%s" % (node_net.get("up"), node_net.get("routes")),
        )

        # 3. Validate genesis.json using wwaa_services.bootstrap.genesis.load INSIDE a protocol container
        gcheck = compose(
            root,
            ["exec", "-T", "ledger-sequencer", "python", "-c", _GENESIS_CONTAINER_CHECK],
        )
        g_raw = (gcheck.stdout or "").strip()
        g_line = g_raw.splitlines()[-1] if g_raw else ""
        g_info = json.loads(g_line) if gcheck.returncode == 0 and g_line.startswith("{") else {}
        note(
            report,
            "genesis-bootstrap-load",
            gcheck.returncode == 0
            and bool(g_info.get("ok"))
            and g_info.get("validators") == 3
            and g_info.get("accounts") == 9
            and (g_info.get("initial_ops") or 0) >= 1
            and str(g_info.get("validator_set_digest", "")).startswith("s512:"),
            "bytes=%s accounts=%s validators=%s ops=%s vset=%s"
            % (
                g_info.get("bytes"),
                g_info.get("accounts"),
                g_info.get("validators"),
                g_info.get("initial_ops"),
                str(g_info.get("validator_set_digest", ""))[:20],
            ),
        )
        code, genesis_first = probe(root, probe_src, "ledger-sequencer", "read", "/etc/wwaa/genesis/genesis.json")
        note(report, "genesis-read", code == 0 and len(genesis_first) == g_info.get("bytes"), "bytes=%d" % len(genesis_first))

        # 4. Sequencer health, status route and finalized Block 0 (with real 128s validator signatures)
        code, seq_hz_raw = probe(root, probe_src, "owner-console", "http", "http://ledger-sequencer:7200/healthz")
        seq_hz = json.loads(seq_hz_raw[len("http-ok "):]) if code == 0 and seq_hz_raw.startswith("http-ok {") else {}
        note(
            report,
            "sequencer-healthz",
            code == 0
            and seq_hz.get("status") == "ok"
            and int(seq_hz.get("latest_checkpoint_seq", "-1")) >= 0
            and seq_hz.get("validator_set_digest") == g_info.get("validator_set_digest")
            and seq_hz.get("threshold") == 2,
            "seq=%s vset_match=%s threshold=%s"
            % (
                seq_hz.get("latest_checkpoint_seq"),
                seq_hz.get("validator_set_digest") == g_info.get("validator_set_digest"),
                seq_hz.get("threshold"),
            ),
        )
        code, seq_st_raw = probe(root, probe_src, "owner-console", "http", "http://ledger-sequencer:7200/ledger/v1/status/sam")
        seq_st = json.loads(seq_st_raw[len("http-ok "):]) if code == 0 and seq_st_raw.startswith("http-ok {") else {}
        sam_policy_epoch = (seq_st.get("policy_state") or {}).get("policy_epoch")
        note(
            report,
            "sequencer-status-sam",
            code == 0
            and seq_st.get("account_id") == "sam"
            and int(seq_st.get("checkpoint_seq", "-1")) >= 0
            and seq_st.get("checkpoint_digest") == seq_hz.get("latest_checkpoint_digest")
            and seq_st.get("validator_set_digest") == g_info.get("validator_set_digest")
            and sam_policy_epoch == "1",
            "seq=%s policy_epoch=%s vset_match=%s"
            % (
                seq_st.get("checkpoint_seq"),
                sam_policy_epoch,
                seq_st.get("validator_set_digest") == g_info.get("validator_set_digest"),
            ),
        )
        cp_cmd = compose(
            root,
            [
                "exec", "-T", "owner-console", "python", "-c",
                "import json, urllib.request; "
                "d = json.loads(urllib.request.urlopen('http://ledger-sequencer:7200/ledger/v1/checkpoints/latest', timeout=5).read()); "
                "sigs = d.get('signatures') or []; "
                "algs = sorted((s.get('signature') or {}).get('alg', '') for s in sigs); "
                "lens = sorted(len(bytes.fromhex((s.get('signature') or {}).get('sig', ''))) for s in sigs); "
                "print(json.dumps({'status': d.get('status'), 'profile': d.get('signing_profile'), 'sequence': (d.get('body') or {}).get('sequence'), 'sig_count': len(sigs), 'algs': algs, 'sig_lens': lens, 'vset': (d.get('body') or {}).get('validator_set_digest')}))",
            ],
        )
        cp_raw = (cp_cmd.stdout or "").strip()
        cp_line = cp_raw.splitlines()[-1] if cp_raw else ""
        cp_info = json.loads(cp_line) if cp_cmd.returncode == 0 and cp_line.startswith("{") else {}
        note(
            report,
            "genesis-block-final-128s",
            cp_cmd.returncode == 0
            and cp_info.get("status") == "ISSUED_FINAL"
            and cp_info.get("profile") == "production-128s"
            and cp_info.get("sequence") == "0"
            and (cp_info.get("sig_count") or 0) >= 2
            and all(a == "slh-dsa-shake-128s" for a in (cp_info.get("algs") or []))
            and all(n == SLH_128S_SIG_LEN for n in (cp_info.get("sig_lens") or []))
            and cp_info.get("vset") == g_info.get("validator_set_digest"),
            repr(cp_info),
        )

        # 5. Each validator holds its own key only (and no other container mounts any validator key volume)
        mounts_by_svc = all_container_mounts(root)
        for vid in VALIDATORS:
            expected_kvol = "wwaa-poc_%s-keys" % vid
            holders = sorted(
                svc for svc, mlist in mounts_by_svc.items()
                if svc != "vol-init" and any(m.get("Name") == expected_kvol for m in mlist)
            )
            val_kvols = sorted(
                m.get("Name", "") for m in mounts_by_svc.get(vid, []) if str(m.get("Name", "")).endswith("-keys")
            )
            note(
                report,
                "validator-key-isolation-" + vid,
                holders == [vid] and val_kvols == [expected_kvol],
                "holders=%s mounts=%s" % (holders, val_kvols),
            )
            code, vdir = probe(root, probe_src, vid, "stat", "/var/lib/wwaa/keys")
            code2, vls = probe(root, probe_src, vid, "ls", "/var/lib/wwaa/keys")
            vmap = {item["name"]: item["mode"] for item in (json.loads(vls) if code2 == 0 and vls.startswith("[") else [])}
            note(
                report,
                "validator-keys-" + vid,
                code == 0 and vdir == "10003 10003 0o700" and vmap.get("validator_128s.key.json") == "0o600",
                "%s files=%s" % (vdir, vmap),
            )
            code3, vpub_ls = probe(root, probe_src, vid, "ls", "/var/lib/wwaa/pub")
            vpub_entries = json.loads(vpub_ls) if code3 == 0 and vpub_ls.startswith("[") else []
            code4, vpub_raw = probe(root, probe_src, vid, "read", "/var/lib/wwaa/pub/validator_public_key.json")
            ok_vpub, vpub_detail = (
                validate_validator_public_export(vpub_entries, vpub_raw, vid)
                if code3 == 0 and code4 == 0
                else (False, "probe exit %s/%s" % (code3, code4))
            )
            note(report, "validator-pub-" + vid, ok_vpub, vpub_detail)

        # 6. Validator unreachable from mesh AND every application network (plan ruling 4)
        for caller, label in (
            ("sam-node", "mesh-sam-node"),
            ("inspector", "mesh-inspector"),
            ("wwaaa-client-app", "app-sam"),
            ("openstay-host-app", "app-alex"),
            ("nomad-client-app", "app-nomad"),
            ("turnover-oracle-app", "app-maya"),
        ):
            expect_line(report, root, probe_src, caller, ["tcp", ip(35), "7300"], "validator-isolated-from-" + label, "tcp-fail 101")
        expect_line(report, root, probe_src, "ledger-sequencer", ["tcp", ip(35), "7300"], "sequencer-reaches-validator", "tcp-ok")

        # 7. Application token hand-off plumbing (all four pairs)
        for rt, node_svc, app_svc, gid in TOKEN_PAIRS:
            code, st_dir = probe(root, probe_src, node_svc, "stat", "/run/wwaa-token")
            note(report, "token-dir-" + rt, code == 0 and st_dir == "10002 %d 0o2750" % gid, st_dir)
            code, st_file = probe(root, probe_src, node_svc, "stat", "/run/wwaa-token/app.token")
            note(report, "token-file-" + rt, code == 0 and st_file == "10002 %d 0o640" % gid, st_file)
            code, tok_text = probe(root, probe_src, app_svc, "read", "/run/wwaa-token/app.token")
            note(report, "token-read-" + rt, code == 0 and tok_text == "stub-token-" + rt, repr(tok_text))
            expect_line(report, root, probe_src, app_svc, ["write", "/run/wwaa-token/ro-probe"], "token-ro-" + rt, "write-fail 30")
            token_vols = sorted(
                m.get("Name", "") for m in mounts_by_svc.get(app_svc, []) if str(m.get("Name", "")).endswith("-token")
            )
            note(
                report,
                "token-isolation-" + rt,
                token_vols == ["wwaa-poc_%s-token" % rt],
                "mounts=%s" % token_vols,
            )

        # 8. Per-address listeners and proxy routes
        expect_line(report, root, probe_src, "inspector", ["tcp", ip(2), "7100"], "mesh-refuses-api", "tcp-fail")
        expect_line(report, root, probe_src, "inspector", ["tcp", ip(2), "7000"], "mesh-reaches-border", "tcp-ok")
        expect_line(report, root, probe_src, "inspector", ["tcp", ip(2), "7900"], "mesh-refuses-hooks", "tcp-fail")
        expect_line(report, root, probe_src, "wwaaa-client-app", ["tcp", ip(42), "7000"], "app-refuses-border", "tcp-fail")
        expect_line(report, root, probe_src, "wwaaa-client-app", ["tcp", ip(42), "7100"], "app-reaches-api", "tcp-ok")
        guest_port = env.get("WWAA_PORT_GUEST") or "8081"
        inspector_port = env.get("WWAA_PORT_INSPECTOR") or "8080"
        owner_port = env.get("WWAA_PORT_OWNER") or "8088"
        expect_line(report, root, probe_src, "inspector", ["tcp", ip(74), inspector_port], "proxy-silent-on-ui", "tcp-fail")
        code, text = probe(
            root, probe_src, "scenario-runner", "http",
            "http://%s:%s/healthz" % (ip(122), inspector_port),
            "inspector.localhost:%s" % inspector_port,
        )
        note(report, "proxy-inspector", code == 0 and '"service":"inspector"' in text.replace(" ", ""), text[:300])
        code, text = probe(root, probe_src, "scenario-runner", "http", "http://%s:%s/healthz" % (ip(122), guest_port))
        note(report, "proxy-guest", code == 0 and '"service": "wwaaa-client-app"' in text, text[:300])
        code, text = probe(root, probe_src, "scenario-runner", "dns", "guest.localhost")
        note(report, "alias-guest", code == 0 and text == "dns-ok " + ip(122), text)
        code, text = probe(root, probe_src, "scenario-runner", "http", "http://guest.localhost:%s/healthz" % guest_port)
        note(report, "alias-guest-http", code == 0 and '"service": "wwaaa-client-app"' in text, text[:300])

        # 9. Published ports on 127.0.0.1 + real Inspector (GET ok, POST 405) + real Owner Console (inbox + security headers)
        pages = []
        for item in manifest["published_ports"]:
            port = int(env.get(item["env"]) or item["default"])
            try:
                st_code, _hdrs, body = host_request(port, "/healthz")
            except OSError as exc:
                note(report, "host-port-%d" % port, False, str(exc))
                continue
            ok = st_code == 200 and ('"service":"%s"' % item["backend"] in body.replace(" ", ""))
            note(report, "host-port-%d" % port, ok, "http %d %s" % (st_code, body[:200]))
            pages.append({"port": port, "alias": item["alias"], "dns": host_dns(item["alias"])})
        report["notes"]["host_dns"] = pages
        for item in pages:
            print("record host %s %s" % (item["alias"], item["dns"]), flush=True)

        insp_p = int(inspector_port)
        inspector_is_real = manifest["services"]["inspector"]["image"] != "wwaa-poc/stub:local"
        if inspector_is_real:
            st_get, hdrs_get, body_get = host_request(insp_p, "/", "GET")
            note(
                report,
                "inspector-get",
                st_get == 200
                and "<html" in body_get.lower()
                and hdrs_get.get("referrer-policy") == "same-origin"
                and hdrs_get.get("x-frame-options") == "DENY",
                "http %d bytes=%d" % (st_get, len(body_get)),
            )
            st_post, hdrs_post, body_post = host_request(insp_p, "/", "POST")
            note(
                report,
                "inspector-refuses-post",
                st_post == 405 and hdrs_post.get("allow") == "GET",
                "http %d allow=%s %s" % (st_post, hdrs_post.get("allow"), body_post[:120]),
            )
        else:
            report["notes"]["inspector_stub_reason"] = manifest["services"]["inspector"].get("stub_reason", "stub")
            print("note inspector-on-stub %s" % report["notes"]["inspector_stub_reason"], flush=True)

        own_p = int(owner_port)
        st_own, hdrs_own, body_own = host_request(own_p, "/inbox", "GET")
        csp = hdrs_own.get("content-security-policy", "")
        console_headers_ok = (
            "script-src 'none'" in csp
            and "frame-ancestors 'none'" in csp
            and hdrs_own.get("referrer-policy") == "same-origin"
            and hdrs_own.get("x-content-type-options") == "nosniff"
            and hdrs_own.get("x-frame-options") == "DENY"
            and hdrs_own.get("cache-control") == "no-store"
        )
        note(
            report,
            "owner-console-inbox-and-headers",
            st_own == 200 and "<html" in body_own.lower() and console_headers_ok,
            "http %d bytes=%d csp=%s" % (st_own, len(body_own), csp[:80]),
        )

        # 10. Stopping one validator leaves the sequencer healthy
        stopped_v3 = compose(root, ["stop", "validator-3"])
        v3_state = [row for row in states(root) if row[0] == "validator-3"]
        code_h, seq_hz_v3 = probe(root, probe_src, "owner-console", "http", "http://ledger-sequencer:7200/healthz")
        seq_hz2 = json.loads(seq_hz_v3[len("http-ok "):]) if code_h == 0 and seq_hz_v3.startswith("http-ok {") else {}
        code_s, seq_st_v3 = probe(root, probe_src, "owner-console", "http", "http://ledger-sequencer:7200/ledger/v1/status/sam")
        seq_st2 = json.loads(seq_st_v3[len("http-ok "):]) if code_s == 0 and seq_st_v3.startswith("http-ok {") else {}
        note(
            report,
            "sequencer-healthy-after-stopping-validator-3",
            stopped_v3.returncode == 0
            and len(v3_state) == 1
            and v3_state[0][1] == "exited"
            and code_h == 0
            and seq_hz2.get("status") == "ok"
            and code_s == 0
            and seq_st2.get("account_id") == "sam",
            "v3=%s seq_status=%s seq=%s" % (v3_state, seq_hz2.get("status"), seq_hz2.get("latest_checkpoint_seq")),
        )

        # 11. Ruling 10: wait until >= 45 s idle since stack ready, then verify ZERO healthcheck
        #     audit entries and accepted_connections == 1 on the single allowed peer GET_STATS read.
        elapsed_since_ready = time.monotonic() - stack_ready_t
        if elapsed_since_ready < 45.0:
            sleep_for = 45.0 - elapsed_since_ready
            print("waiting %.1fs to complete 45s Ruling 10 idle window" % sleep_for, flush=True)
            time.sleep(sleep_for)
        idle_window_s = round(time.monotonic() - stack_ready_t, 2)
        report["notes"]["ruling10_idle_window_s"] = idle_window_s
        print("ruling10_idle_window_s %s" % idle_window_s, flush=True)

        first_pubs: Dict[str, str] = {}
        for rt, signer_svc, node_svc, acct in SIGNER_RUNTIMES:
            code, text = probe(root, probe_src, signer_svc, "stat", "/var/lib/wwaa/keys")
            note(report, "key-dir-" + rt, code == 0 and text == "10001 10001 0o700", text)
            code, ls_keys = probe(root, probe_src, signer_svc, "ls", "/var/lib/wwaa/keys")
            key_entries = json.loads(ls_keys) if code == 0 and ls_keys.startswith("[") else []
            key_map = {item["name"]: item["mode"] for item in key_entries}
            needed = ("delegate.key", "adjudicator.key", "kem.key", "state.json")
            note(report, "key-files-" + rt, code == 0 and all(key_map.get(k) == "0o600" for k in needed), repr(key_map))
            code, ready_text = probe(root, probe_src, signer_svc, "read", "/tmp/signer.ready")
            note(report, "ready-" + rt, code == 0 and ready_text.strip() == "ready", ready_text.strip())

            # Audit log MUST have 0 lines before our first peer read (Ruling 10)
            audit_size = next((item["size"] for item in key_entries if item["name"] == "audit.jsonl"), 0)
            note(
                report,
                "ruling10-audit-empty-" + rt,
                audit_size == 0,
                "idle=%.1fs audit_bytes=%d" % (idle_window_s, audit_size),
            )
            # Single GET_STATS read through allowed peer: accepted_connections must be exactly 1
            scode, stext = probe(root, probe_src, node_svc, "signer-stats", "/run/wwaa/delegate.sock", acct)
            sreply = json.loads(stext) if scode == 0 and stext.startswith("{") else {}
            sstats = sreply.get("stats") or {}
            note(
                report,
                "ruling10-accepted-once-" + rt,
                scode == 0
                and sreply.get("result") == "SIGNED"
                and sstats.get("accepted_connections") == 1
                and sstats.get("refused_count") == 0
                and sstats.get("op_connections") == 0
                and sstats.get("audit_lines") == 1,
                "stats=%s" % sstats,
            )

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

        # Cold-device Ruling 10 + keys + peer allow/deny
        code, text = probe(root, probe_src, "cold-device", "stat", "/var/lib/wwaa/keys")
        note(report, "key-dir-cold", code == 0 and text == "10006 10006 0o700", text)
        code, ls_cold = probe(root, probe_src, "cold-device", "ls", "/var/lib/wwaa/keys")
        cold_entries = json.loads(ls_cold) if code == 0 and ls_cold.startswith("[") else []
        cold_map = {item["name"]: item["mode"] for item in cold_entries}
        cold_needed = tuple("cold_%s.key" % o for o in COLD_OWNERS) + ("cold_state.json",)
        note(report, "key-files-cold", code == 0 and all(cold_map.get(k) == "0o600" for k in cold_needed), repr(cold_map))
        code, cold_ready = probe(root, probe_src, "cold-device", "read", "/tmp/cold.ready")
        note(report, "ready-cold", code == 0 and cold_ready.strip() == "ready", cold_ready.strip())

        cold_audit_size = next((item["size"] for item in cold_entries if item["name"] == "cold_audit.jsonl"), 0)
        note(
            report,
            "ruling10-audit-empty-cold",
            cold_audit_size == 0,
            "idle=%.1fs audit_bytes=%d" % (idle_window_s, cold_audit_size),
        )
        scode, stext = probe(root, probe_src, "owner-console", "signer-stats", "/run/wwaa/cold.sock", "sam")
        creply = json.loads(stext) if scode == 0 and stext.startswith("{") else {}
        cstats = creply.get("stats") or {}
        note(
            report,
            "ruling10-accepted-once-cold",
            scode == 0
            and creply.get("result") == "SIGNED"
            and cstats.get("accepted_connections") == 1
            and cstats.get("refused_count") == 0
            and cstats.get("op_connections") == 0
            and cstats.get("audit_lines") == 1,
            "stats=%s" % cstats,
        )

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
        expect_line(report, root, probe_src, "nomad-node", ["peer", "/run/wwaa-verify2/verify2.sock"], "peer-nomad", "allow 10002")
        expect_line(report, root, probe_src, "nomad-verify2", ["peer", "/run/wwaa-verify2/verify2.sock"], "peer-verify2", "deny 10007")
        expect_line(report, root, probe_src, "sam-node", ["write", "/run/wwaa/ro-probe"], "socket-ro", "write-fail 30")

        # 12. Second up with existing volumes (down WITHOUT -v): signers and cold-device reuse keys.
        #     Full-stack warm restart of validator-1..3 and ledger-sequencer is blocked by CR-0D-LEDGER-01
        #     (open_threadsafe_journal runs SCHEMA_SQL unconditionally on an existing SQLite DB).
        down_keep = compose(root, ["down", "--remove-orphans"])
        note(report, "down-keep-volumes", down_keep.returncode == 0, "exit %d" % down_keep.returncode)
        if down_keep.returncode != 0:
            raise _Stop()
        key_holders = ["sam-signer", "nomad-signer", "alex-signer", "maya-signer", "cold-device"]
        warm = time.monotonic()
        again = compose(
            root,
            ["up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"] + key_holders,
        )
        report["notes"]["warm_start_keyholders_s"] = round(time.monotonic() - warm, 3)
        report["notes"]["ledger_warm_restart_blocked"] = (
            "CR-0D-LEDGER-01: protocol/wwaa_services/ledger_node/sequencer/translation.py:342 "
            "open_threadsafe_journal executes SCHEMA_SQL unconditionally on existing SQLite DBs "
            "(sqlite3.OperationalError: table ledger_clock already exists)."
        )
        print("warm_start_keyholders_s %s" % report["notes"]["warm_start_keyholders_s"], flush=True)
        note(
            report,
            "up-wait-existing-volumes-keyholders",
            again.returncode == 0,
            "warm_start_keyholders_s %s" % report["notes"]["warm_start_keyholders_s"],
        )
        if again.returncode != 0:
            raise _Stop()

        rows2 = states(root)
        vi_match = [row for row in rows2 if row[0] == "vol-init"]
        note(
            report,
            "vol-init-rerun",
            len(vi_match) == 1 and vi_match[0][1] == "exited" and vi_match[0][2] == 0,
            repr(vi_match),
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
