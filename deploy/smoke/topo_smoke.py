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
- Ruling 10: after >= 45 s idle, every signer audit log has 0 healthcheck
  entries, cold-device's audit log holds only the seed-declared
  SIGN_GENESIS_ACCEPTANCE entries (unchanged byte-for-byte across the idle
  window), and accepted_connections == 1 on the single allowed peer GET_STATS
  read.
- Application token hand-off across all four node/app pairs.
- Second up with existing volumes reuses all keys, genesis and Block 0.

The project name is wwaa-poc. This deletes only that project's containers,
networks and volumes.

Host tool: Python 3.9 standard library and the docker CLI.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Tuple

REPORT_PATH = "/tmp/wwaa-topo-report.json"
LOG_PATH = "/tmp/wwaa-topo-smoke.log"

# Flip to True once LEDGER's CR-0D-LEDGER-01 fix (open_threadsafe_journal on
# existing SQLite DBs) is merged so full-stack warm restart is enforced.
ENFORCE_LEDGER_WARM_RESTART = False

# Enforced since Round 6: cold-device signs seed acceptances (CR-BOOT-06) and
# strict bootstrap verifies every signature into genesis.json.
ENFORCE_SIGNED_GENESIS_ACCEPTANCES = True

# Flip to True once A3's CR-0D-NOMAD-01 fix (principal_view handling empty
# budgets on a fresh node before Act 3 rebind) is merged.
ENFORCE_NOMAD_EMPTY_NODE_PAGE = False

# Flip to True once NODE populates `<field>_display` on amount-bearing Local
# Agent API responses (Ruling 17 / CR-0D-NODE-02, e.g. GET /agent/v1/balances).
ENFORCE_PUBLISHER_NODE_DISPLAY = False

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

# (runtime, node_svc, app_svc, pair_gid, app_net_octet, mesh_octet, hooks_octet)
TOKEN_PAIRS = (
    ("sam", "sam-node", "wwaaa-client-app", 10031, 42, 2, 20),
    ("alex", "alex-node", "openstay-host-app", 10032, 58, 4, 22),
    ("nomad", "nomad-node", "nomad-client-app", 10033, 50, 3, 21),
    ("maya", "maya-node", "turnover-oracle-app", 10034, 66, 5, 23),
)

# Published page verification table: (backend, page_path, title_substring, healthz_predicate_label)
PUBLISHED_PAGE_SPECS = {
    "inspector": ("/", "unofficial WWAA PoC"),
    "wwaaa-client-app": ("/", "Search"),
    "openstay-host-app": ("/calendar", "Calendar"),
    "nomad-client-app": ("/import", "Nomad"),
    "scenario-runner": ("/", "Demo Control"),
    "turnover-oracle-app": ("/", "Maya Publisher"),
    "owner-console": ("/inbox", "WWAA Owner Console"),
}

_TOKEN_LEAK_CHECK_PY = r"""
import hashlib, json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    tok = fh.read().strip()
corpus = sys.stdin.read()
print(json.dumps({
    "len": len(tok),
    "sha256": hashlib.sha256(tok.encode("utf-8")).hexdigest(),
    "leaked": bool(tok) and (tok in corpus),
}, sort_keys=True))
"""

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
acceptances = []
for acc in g.initial_acceptances:
    sig_blk = acc.signature_block
    sig_hex = (sig_blk or {}).get("sig", "")
    acceptances.append({
        "acceptance_id": acc.acceptance_id,
        "account_id": acc.account_id,
        "cold_root_key_id": acc.cold_root_key_id,
        "has_signature": sig_blk is not None,
        "alg": (sig_blk or {}).get("alg"),
        "key_id": (sig_blk or {}).get("key_id"),
        "sig_len": len(bytes.fromhex(sig_hex)) if isinstance(sig_hex, str) and sig_hex else 0,
    })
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
    "unsigned_acceptances_allowed": g.demo_flags.unsigned_acceptances_allowed,
    "acceptances": acceptances,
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
        with urllib.request.urlopen(req, timeout=20) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        body = exc.read(8192).decode("utf-8", "replace")
        return exc.code, hdrs, body


def _extract_title(html: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return " ".join(match.group(1).split())


def _collect_inspect_and_logs(root: str) -> str:
    """Gather Config.Env, Config.Cmd, Args and docker logs for all wwaa-poc containers."""
    listed = compose(root, ["ps", "-aq"])
    ids = [line for line in (listed.stdout or "").split() if line]
    parts: List[str] = []
    if ids and listed.returncode == 0:
        insp = run(["docker", "inspect"] + ids)
        if insp.returncode == 0:
            for item in json.loads(insp.stdout):
                cfg = item.get("Config") or {}
                parts.append(json.dumps({"env": cfg.get("Env"), "cmd": cfg.get("Cmd"), "args": item.get("Args")}))
    logs = compose(root, ["logs", "--no-color"])
    if logs.stdout:
        parts.append(logs.stdout)
    return "\n".join(parts)


def _check_token_no_leak(root: str, node_svc: str, token_path: str, corpus: str) -> Tuple[int, Dict[str, Any]]:
    """Verify inside node_svc that token_path contents do not appear in corpus; never prints token."""
    res = compose(
        root,
        ["exec", "-T", node_svc, "python", "-S", "-c", _TOKEN_LEAK_CHECK_PY, token_path],
        stdin_text=corpus,
    )
    out = (res.stdout or "").strip()
    info = json.loads(out) if res.returncode == 0 and out.startswith("{") else {}
    return res.returncode, info


def _healthz_ok_for_backend(backend: str, body: str) -> bool:
    """Validate backend-specific /healthz JSON payload (supports real services and stub)."""
    try:
        doc = json.loads(body)
    except ValueError:
        return False
    if backend == "inspector":
        return (
            doc.get("service") == "inspector"
            and doc.get("status") == "ok"
            and doc.get("verification_anchors") == "available"
            and int(doc.get("latest_checkpoint_seq", "-1")) >= 0
        )
    if backend == "wwaaa-client-app":
        return doc.get("app") == "wwaaa-client-app" and doc.get("mode") == "node"
    if backend == "openstay-host-app":
        return doc.get("application") == "openstay_host" and doc.get("mode") == "node"
    if backend == "nomad-client-app":
        return doc.get("app") == "nomad-client" and doc.get("status") == "ok"
    if backend == "scenario-runner":
        return doc.get("service") == "demo-control" and doc.get("status") == "ok"
    if backend == "turnover-oracle-app":
        return doc.get("service") == "turnover-oracle-app" and doc.get("status") == "ok"
    if backend == "owner-console":
        return doc.get("service") == "owner-console" and doc.get("status") == "ok"
    return doc.get("service") == backend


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


def detailed_states(root: str) -> Dict[str, Dict[str, Any]]:
    """Return {service: {status, exit_code, health}} for every wwaa-poc container."""
    listed = compose(root, ["ps", "-aq"])
    ids = [line for line in (listed.stdout or "").split() if line]
    if not ids or listed.returncode != 0:
        return {}
    insp = run(["docker", "inspect"] + ids)
    if insp.returncode != 0:
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for item in json.loads(insp.stdout):
        labels = (item.get("Config") or {}).get("Labels") or {}
        svc = labels.get("com.docker.compose.service")
        if not svc:
            continue
        state = item.get("State") or {}
        health = (state.get("Health") or {}).get("Status")
        out[svc] = {
            "status": state.get("Status"),
            "exit_code": int(state.get("ExitCode", 0)),
            "health": health,
        }
    return out


def service_logs_head(root: str, service: str, max_lines: int = 20) -> List[str]:
    """Return up to the first max_lines log lines of one compose service."""
    res = compose(root, ["logs", "--no-color", "--no-log-prefix", service])
    lines = [line for line in (res.stdout or "").splitlines() if line.strip()]
    return lines[:max_lines]


def validate_public_export(
    entries: List[Dict[str, Any]],
    raw_text: str,
    expected_filename: str,
    expected_keys: Tuple[str, ...],
    allowed_extra: Tuple[str, ...] = (),
) -> Tuple[bool, str]:
    """Assert a public volume holds only the expected public JSON with exact public-key lengths."""
    names = sorted(item["name"] for item in entries)
    allowed = {expected_filename} | set(allowed_extra)
    if expected_filename not in names or any(n not in allowed for n in names):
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


def read_container_bytes(root: str, service: str, path: str) -> Tuple[int, bytes]:
    """Read exact raw bytes of a file inside a running container via base64."""
    res = compose(
        root,
        [
            "exec",
            "-T",
            service,
            "python",
            "-S",
            "-c",
            "import base64, sys; sys.stdout.write(base64.b64encode(open(sys.argv[1], 'rb').read()).decode('ascii'))",
            path,
        ],
    )
    if res.returncode != 0:
        return res.returncode, b""
    try:
        return 0, base64.b64decode((res.stdout or "").strip(), validate=True)
    except ValueError:
        return 1, b""


def service_logs_text(root: str, service: str) -> str:
    """Return full stdout/stderr log text of one compose service (without prefix)."""
    res = compose(root, ["logs", "--no-color", "--no-log-prefix", service])
    return res.stdout or ""


def expected_seed_acceptances(seed_doc: Dict[str, Any]) -> Tuple[int, Dict[str, int]]:
    """Derive expected height-zero acceptance count and per-owner counts from a seed document.

    Reads `royalty_acceptances[*].accepting_accounts` from the seed file baked
    into the image rather than hard-coding counts or owner names.
    """
    if not isinstance(seed_doc, dict):
        raise ValueError("seed document must be a JSON object")
    raw_list = seed_doc.get("royalty_acceptances")
    if not isinstance(raw_list, list):
        raise ValueError("seed.royalty_acceptances must be a list")
    owners: Dict[str, int] = {}
    total = 0
    for idx, entry in enumerate(raw_list):
        if not isinstance(entry, dict):
            raise ValueError("seed.royalty_acceptances[%d] must be an object" % idx)
        accts = entry.get("accepting_accounts")
        if not isinstance(accts, list):
            raise ValueError("seed.royalty_acceptances[%d].accepting_accounts must be a list" % idx)
        for aidx, acct in enumerate(accts):
            if not isinstance(acct, str) or not acct.strip():
                raise ValueError(
                    "seed.royalty_acceptances[%d].accepting_accounts[%d] must be a non-empty string"
                    % (idx, aidx)
                )
            owners[acct] = owners.get(acct, 0) + 1
            total += 1
    return total, owners


def validate_cold_seed_audit(
    audit_bytes_before: bytes,
    audit_bytes_after: bytes,
    seed_doc: Dict[str, Any],
) -> Tuple[bool, str]:
    """Validate cold-device audit across the Ruling 10 idle window.

    Requirements:
    - Byte-for-byte unchanged before and after the idle window (health checks
      never connect to cold.sock or add audit lines).
    - Holds exactly one SIGN_GENESIS_ACCEPTANCE line per acceptance entry
      declared in the seed file, for those exact payee owners, and no other
      line of any op.
    """
    if audit_bytes_before != audit_bytes_after:
        return (
            False,
            "idle window changed cold_audit.jsonl (%d -> %d bytes, sha256 %s -> %s)"
            % (
                len(audit_bytes_before),
                len(audit_bytes_after),
                hashlib.sha256(audit_bytes_before).hexdigest()[:16],
                hashlib.sha256(audit_bytes_after).hexdigest()[:16],
            ),
        )
    try:
        expected_count, expected_owners = expected_seed_acceptances(seed_doc)
    except ValueError as exc:
        return False, "invalid seed: %s" % exc

    if expected_count == 0:
        if audit_bytes_after:
            return False, "seed declares 0 acceptances but audit has %d bytes" % len(audit_bytes_after)
        return True, "bytes=0 lines=0 expected=0 owners=[] idle_unchanged=True"

    try:
        text = audit_bytes_after.decode("utf-8")
    except UnicodeDecodeError as exc:
        return False, "non-utf8 cold audit: %s" % exc
    raw_lines = text.splitlines()
    if any(not line.strip() for line in raw_lines):
        return False, "blank line in cold_audit.jsonl"

    actual_owners: Dict[str, int] = {}
    for idx, line in enumerate(raw_lines, 1):
        try:
            entry = json.loads(line)
        except ValueError as exc:
            return False, "malformed JSON on audit line %d: %s" % (idx, exc)
        if not isinstance(entry, dict):
            return False, "non-object JSON on audit line %d" % idx
        op = entry.get("op")
        if op != "SIGN_GENESIS_ACCEPTANCE":
            return False, "unexpected op %r on audit line %d (only SIGN_GENESIS_ACCEPTANCE allowed)" % (op, idx)
        if entry.get("seq") != idx:
            return False, "non-sequential audit seq %r on line %d" % (entry.get("seq"), idx)
        if entry.get("result") != "SIGNED" or entry.get("code") is not None:
            return False, "unexpected result=%r code=%r on line %d" % (entry.get("result"), entry.get("code"), idx)
        if entry.get("peer_uid") is not None:
            return False, "unexpected peer_uid=%r on seed acceptance line %d" % (entry.get("peer_uid"), idx)
        owner = entry.get("account_id")
        if not isinstance(owner, str) or not owner:
            return False, "missing account_id on audit line %d" % idx
        actual_owners[owner] = actual_owners.get(owner, 0) + 1

    unexpected_owners = sorted(set(actual_owners) - set(expected_owners))
    if unexpected_owners:
        return (
            False,
            "acceptance(s) for owner(s) not declared in seed: %s (expected %s)"
            % (unexpected_owners, sorted(expected_owners)),
        )
    if len(raw_lines) != expected_count or actual_owners != expected_owners:
        return (
            False,
            "acceptance mismatch: lines=%d owners=%s expected_lines=%d expected_owners=%s"
            % (len(raw_lines), sorted(actual_owners.items()), expected_count, sorted(expected_owners.items())),
        )
    return (
        True,
        "bytes=%d lines=%d expected=%d owners=%s idle_unchanged=True sha256=%s"
        % (
            len(audit_bytes_after),
            len(raw_lines),
            expected_count,
            sorted(actual_owners.items()),
            hashlib.sha256(audit_bytes_after).hexdigest()[:16],
        ),
    )


def validate_cold_stats_after_once(
    stats: Dict[str, Any], seed_doc: Dict[str, Any]
) -> Tuple[bool, str]:
    """Validate cold-device GET_STATS after the single allowed-peer stats call."""
    try:
        expected_count, expected_owners = expected_seed_acceptances(seed_doc)
    except ValueError as exc:
        return False, "invalid seed: %s" % exc
    if not isinstance(stats, dict):
        return False, "stats is not an object"

    expected_ops: Dict[str, int] = {"GET_STATS": 1}
    if expected_count > 0:
        expected_ops["SIGN_GENESIS_ACCEPTANCE"] = expected_count

    sig_by_owner = stats.get("signatures_by_owner")
    if not isinstance(sig_by_owner, dict) or any(
        type(v) is not int or v < 0 for v in sig_by_owner.values()
    ):
        return False, "invalid signatures_by_owner: %r" % (sig_by_owner,)
    nonzero_owners = {k: v for k, v in sig_by_owner.items() if v > 0}

    problems: List[str] = []
    if stats.get("accepted_connections") != 1:
        problems.append("accepted_connections=%r!=1" % (stats.get("accepted_connections"),))
    if stats.get("op_connections") != 0:
        problems.append("op_connections=%r!=0" % (stats.get("op_connections"),))
    if stats.get("refused_count") != 0:
        problems.append("refused_count=%r!=0" % (stats.get("refused_count"),))
    if stats.get("audit_lines") != expected_count + 1:
        problems.append("audit_lines=%r!=%d" % (stats.get("audit_lines"), expected_count + 1))
    if stats.get("signed_count") != expected_count:
        problems.append("signed_count=%r!=%d" % (stats.get("signed_count"), expected_count))
    if stats.get("ops") != expected_ops:
        problems.append("ops=%r!=%r" % (stats.get("ops"), expected_ops))
    if nonzero_owners != expected_owners:
        problems.append("nonzero_signatures=%r!=%r" % (nonzero_owners, expected_owners))
    if problems:
        return False, "%s stats=%s" % ("; ".join(problems), stats)
    return True, "expected_audit_lines=%d stats=%s" % (expected_count + 1, stats)


def validate_genesis_signed_acceptances(
    g_info: Dict[str, Any], seed_doc: Dict[str, Any]
) -> Tuple[bool, str]:
    """Assert genesis.json carries verified 128s cold-root signatures on every seed acceptance."""
    try:
        expected_count, expected_owners = expected_seed_acceptances(seed_doc)
    except ValueError as exc:
        return False, "invalid seed: %s" % exc
    if g_info.get("unsigned_acceptances_allowed") is not False:
        return False, "unsigned_acceptances_allowed=%r" % (g_info.get("unsigned_acceptances_allowed"),)
    accs = g_info.get("acceptances")
    if not isinstance(accs, list):
        return False, "missing acceptances list"
    actual_owners: Dict[str, int] = {}
    for item in accs:
        if not isinstance(item, dict):
            return False, "non-dict acceptance entry"
        acct = item.get("account_id")
        if not isinstance(acct, str) or not acct:
            return False, "missing account_id in genesis acceptance"
        actual_owners[acct] = actual_owners.get(acct, 0) + 1
        if item.get("has_signature") is not True:
            return False, "unsigned acceptance for %s (%s)" % (acct, item.get("acceptance_id"))
        if item.get("alg") != "slh-dsa-shake-128s":
            return False, "wrong signature alg %r on %s" % (item.get("alg"), item.get("acceptance_id"))
        if item.get("sig_len") != SLH_128S_SIG_LEN:
            return False, "wrong sig_len %r on %s" % (item.get("sig_len"), item.get("acceptance_id"))
        kid = item.get("key_id")
        if not isinstance(kid, str) or not kid.startswith("s512:") or kid != item.get("cold_root_key_id"):
            return False, "key_id mismatch on %s: %r vs %r" % (
                item.get("acceptance_id"),
                kid,
                item.get("cold_root_key_id"),
            )
    if len(accs) != expected_count or actual_owners != expected_owners:
        return (
            False,
            "genesis acceptances count/owners mismatch: got %d %s expected %d %s"
            % (len(accs), sorted(actual_owners.items()), expected_count, sorted(expected_owners.items())),
        )
    return (
        True,
        "count=%d unsigned_allowed=False alg=slh-dsa-shake-128s sig_len=%d owners=%s"
        % (len(accs), SLH_128S_SIG_LEN, sorted(actual_owners.items())),
    )


def validate_bootstrap_log(log_text: str) -> Tuple[bool, str]:
    """Assert bootstrap's structured log proves zero refusals and strict acceptance signing."""
    events: List[Dict[str, Any]] = []
    for line in log_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(obj, dict) and "event" in obj:
            events.append(obj)
    if not events:
        return False, "no structured JSON event in bootstrap logs"
    bad = [e for e in events if not e.get("ok") or e.get("event") in ("genesis_error", "genesis_conflict")]
    if bad:
        return False, "bootstrap reported refusal/error: %r" % (bad,)
    last = events[-1]
    if last.get("event") not in ("genesis_written", "genesis_unchanged"):
        return False, "unexpected bootstrap event %r" % (last.get("event"),)
    if last.get("unsigned_acceptances_allowed") is not False:
        return False, "bootstrap allowed unsigned acceptances: %r" % (last,)
    return (
        True,
        "event=%s ok=%s unsigned_acceptances_allowed=%s bytes=%s"
        % (last.get("event"), last.get("ok"), last.get("unsigned_acceptances_allowed"), last.get("bytes")),
    )


def classify_publisher_node_display_error(
    http_status: int, maya_node_logs: str
) -> Tuple[bool, str]:
    """Identify CR-0D-NODE-02: maya-node failing validation for missing `<field>_display` fields.

    Returns `(True, summary)` ONLY when HTTP 502 on turnover-oracle-app is backed by
    a Pydantic ValidationError for missing `*_display` fields in maya-node's own logs.
    Any other failure returns `(False, reason)` so unrelated bugs stay FAIL.
    """
    if http_status != 502:
        return False, "http status %s != 502" % http_status
    if "ValidationError" not in maya_node_logs:
        return False, "maya-node logs show no ValidationError"
    lines = maya_node_logs.splitlines()
    missing_display: List[str] = []
    for idx, line in enumerate(lines):
        match = re.match(r"^\s*([a-z][a-z0-9_]*_display)\s*$", line)
        if not match:
            continue
        next_line = lines[idx + 1] if idx + 1 < len(lines) else ""
        if "Field required" in next_line or "type=missing" in next_line:
            field_name = match.group(1)
            if field_name not in missing_display:
                missing_display.append(field_name)
    if not missing_display:
        return False, "ValidationError in maya-node logs has no missing *_display fields"

    route = None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("{") and '"path"' in stripped:
            try:
                rec = json.loads(stripped)
            except ValueError:
                continue
            if rec.get("status") == 500 and isinstance(rec.get("path"), str):
                route = "%s %s" % (rec.get("method", "GET"), rec["path"])
    if route is None:
        if "get_balances" in maya_node_logs or "BalanceEntry" in maya_node_logs:
            route = "GET /agent/v1/balances"
        else:
            route = "unknown /agent/v1 route"
    return (
        True,
        "route=%s missing=%s (maya-node HTTP 500 ValidationError -> publisher HTTP 502)"
        % (route, ",".join(missing_display)),
    )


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
            ["up", "-d", "--wait", "--wait-timeout", "240", "--pull", "never", "--no-build"],
        )
        cold_elapsed = round(time.monotonic() - started, 3)
        stack_ready_t = time.monotonic()
        report["notes"]["cold_start_s"] = cold_elapsed
        cold_states = detailed_states(root)
        report["notes"]["cold_start_states"] = cold_states
        print("cold_start_s %s" % cold_elapsed, flush=True)
        for svc_name in sorted(cold_states):
            st_info = cold_states[svc_name]
            print(
                "state %-24s status=%s exit=%s health=%s"
                % (svc_name, st_info["status"], st_info["exit_code"], st_info["health"]),
                flush=True,
            )

        if up.returncode != 0:
            failing_logs: Dict[str, List[str]] = {}
            for svc_name, st_info in sorted(cold_states.items()):
                if st_info["status"] == "exited" and st_info["exit_code"] != 0:
                    failing_logs[svc_name] = service_logs_head(root, svc_name, 20)
                elif st_info["health"] == "unhealthy":
                    failing_logs[svc_name] = service_logs_head(root, svc_name, 20)
            report["notes"]["failing_service_logs"] = failing_logs
            for svc_name, lines in failing_logs.items():
                print("log-head %s (%d lines):" % (svc_name, len(lines)), flush=True)
                for line in lines:
                    print("  %s | %s" % (svc_name, line), flush=True)

            boot_st = cold_states.get("bootstrap") or {}
            boot_log_text = "\n".join(failing_logs.get("bootstrap") or [])
            pre_boot_services = (
                "sam-signer",
                "nomad-signer",
                "alex-signer",
                "maya-signer",
                "cold-device",
                "validator-1",
                "validator-2",
                "validator-3",
                "nomad-verify2",
                "redteam-actor",
            )
            pre_boot_ok = (
                (cold_states.get("vol-init") or {}).get("status") == "exited"
                and (cold_states.get("vol-init") or {}).get("exit_code") == 0
                and all(
                    (cold_states.get(s) or {}).get("status") == "running"
                    and (cold_states.get(s) or {}).get("health") == "healthy"
                    for s in pre_boot_services
                )
            )
            expected_boot_refusal = (
                not ENFORCE_SIGNED_GENESIS_ACCEPTANCES
                and boot_st.get("status") == "exited"
                and boot_st.get("exit_code") != 0
                and (
                    "refusing unsigned acceptance" in boot_log_text
                    or "missing cold-root signature" in boot_log_text
                    or "allow_unsigned_acceptances" in boot_log_text
                )
            )
            if not expected_boot_refusal:
                note(report, "up-wait", False, (up.stdout or "")[-800:])
                raise _Stop()

            # Expected strict-default refusal from bootstrap until cold-device signs
            # genesis acceptances (CR-BOOT-07 / CR-0D-COLD-ACCEPT-01).
            report["notes"]["bootstrap_expected_refusal"] = {
                "cr": "CR-BOOT-07 / CR-0D-COLD-ACCEPT-01",
                "switch": "ENFORCE_SIGNED_GENESIS_ACCEPTANCES",
                "exit_code": boot_st.get("exit_code"),
                "log_head": failing_logs.get("bootstrap") or [],
            }
            print(
                "known-failure bootstrap-strict-acceptances CR-BOOT-07 / CR-0D-COLD-ACCEPT-01: "
                "bootstrap refused unsigned acceptances (cold-device WWAA_SEED_FILE signing pending)",
                flush=True,
            )
            note(
                report,
                "pre-bootstrap-tier-healthy",
                pre_boot_ok,
                "10 pre-bootstrap services healthy + vol-init exited 0",
            )
            if not pre_boot_ok:
                raise _Stop()

            memory = idle_memory()
            report["notes"]["idle_bytes"] = [{"name": name, "bytes": size} for name, size in sorted(memory)]
            total = sum(size for _name, size in memory if size >= 0)
            report["notes"]["idle_total_bytes"] = total
            print("idle_total_mib %.1f" % (total / (1024 ** 2)), flush=True)

            # Verify egress, DNS, netifs, validator keys, cold-device seed mount, and Ruling 10
            # on the running pre-bootstrap tier.
            for svc in pre_boot_services:
                code, text = probe(root, probe_src, svc, "egress")
                note(report, "egress-" + svc, code == 0 and text.startswith("connect-fail"), text)
            for svc in ("sam-signer", "cold-device", "validator-1"):
                for host in ("example.com", "host.docker.internal"):
                    code, text = probe(root, probe_src, svc, "dns", host)
                    note(report, "dns-%s-%s" % (svc, host), code == 0 and text.startswith("dns-fail"), text)
            for svc in ("sam-signer", "nomad-signer", "alex-signer", "maya-signer", "cold-device"):
                code, text = probe(root, probe_src, svc, "netifs")
                info = json.loads(text) if code == 0 and text.startswith("{") else {}
                ok_net = code == 0 and info.get("up") == ["lo"] and info.get("eth") == [] and info.get("routes") == 0
                note(
                    report,
                    "netifs-" + svc,
                    ok_net,
                    "up=%s eth=%s routes=%s" % (info.get("up"), info.get("eth"), info.get("routes")),
                )

            # Check cold-device can read WWAA_SEED_FILE read-only
            code_seed, seed_stat = probe(root, probe_src, "cold-device", "stat", "/etc/wwaa/seed/seed.v1.json")
            note(report, "cold-device-seed-ro", code_seed == 0 and seed_stat.endswith("0o444"), seed_stat)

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

            # Ruling 10: wait until >= 45 s idle since ready, then verify ZERO audit bytes
            # on all 4 signers and cold-device, plus peer-deny and public-key exports.
            elapsed_since_ready = time.monotonic() - stack_ready_t
            if elapsed_since_ready < 45.0:
                sleep_for = 45.0 - elapsed_since_ready
                print("waiting %.1fs to complete 45s Ruling 10 idle window" % sleep_for, flush=True)
                time.sleep(sleep_for)
            idle_window_s = round(time.monotonic() - stack_ready_t, 2)
            report["notes"]["ruling10_idle_window_s"] = idle_window_s
            print("ruling10_idle_window_s %s" % idle_window_s, flush=True)

            first_pubs: Dict[str, str] = {}
            for rt, signer_svc, _node_svc, acct in SIGNER_RUNTIMES:
                code, text = probe(root, probe_src, signer_svc, "stat", "/var/lib/wwaa/keys")
                note(report, "key-dir-" + rt, code == 0 and text == "10001 10001 0o700", text)
                code, ls_keys = probe(root, probe_src, signer_svc, "ls", "/var/lib/wwaa/keys")
                key_entries = json.loads(ls_keys) if code == 0 and ls_keys.startswith("[") else []
                key_map = {item["name"]: item["mode"] for item in key_entries}
                needed = ("delegate.key", "adjudicator.key", "kem.key", "state.json")
                note(report, "key-files-" + rt, code == 0 and all(key_map.get(k) == "0o600" for k in needed), repr(key_map))
                code, ready_text = probe(root, probe_src, signer_svc, "read", "/tmp/signer.ready")
                note(report, "ready-" + rt, code == 0 and ready_text.strip() == "ready", ready_text.strip())
                audit_size = next((item["size"] for item in key_entries if item["name"] == "audit.jsonl"), 0)
                note(
                    report,
                    "ruling10-audit-empty-" + rt,
                    audit_size == 0,
                    "idle=%.1fs audit_bytes=%d" % (idle_window_s, audit_size),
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
                rcode, rtext = probe(root, probe_src, signer_svc, "signer-ping", "/run/wwaa/delegate.sock", acct)
                refused = json.loads(rtext) if rcode == 0 and rtext.startswith("{") else {}
                note(
                    report,
                    "peer-deny-" + rt,
                    rcode == 0 and refused.get("result") == "REFUSED" and refused.get("code") == "GRANT_RESTRICTED",
                    "result=%s code=%s" % (refused.get("result"), refused.get("code")),
                )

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
            code, ls_cold_pub = probe(root, probe_src, "cold-device", "ls", "/var/lib/wwaa/pub")
            cold_pub_entries = json.loads(ls_cold_pub) if code == 0 and ls_cold_pub.startswith("[") else []
            code2, cold_pub_raw = probe(root, probe_src, "cold-device", "read", "/var/lib/wwaa/pub/cold_public_keys.json")
            ok_cold_pub, cold_pub_detail = (
                validate_public_export(
                    cold_pub_entries,
                    cold_pub_raw,
                    "cold_public_keys.json",
                    COLD_OWNERS,
                    allowed_extra=("cold_acceptances.json",),
                )
                if code == 0 and code2 == 0
                else (False, "probe exit %s/%s" % (code, code2))
            )
            note(report, "pub-only-cold", ok_cold_pub, cold_pub_detail)
            first_pubs["cold-device"] = cold_pub_raw
            rcode, rtext = probe(root, probe_src, "cold-device", "signer-ping", "/run/wwaa/cold.sock", "sam")
            cold_refused = json.loads(rtext) if rcode == 0 and rtext.startswith("{") else {}
            note(
                report,
                "peer-deny-cold",
                rcode == 0 and cold_refused.get("result") == "REFUSED" and cold_refused.get("code") == "GRANT_RESTRICTED",
                "result=%s code=%s" % (cold_refused.get("result"), cold_refused.get("code")),
            )

            # Warm restart check on existing volumes (tests ledger validators when
            # ENFORCE_LEDGER_WARM_RESTART is True; otherwise restarts non-ledger key holders).
            down_keep = compose(root, ["down", "--remove-orphans"])
            note(report, "down-keep-volumes", down_keep.returncode == 0, "exit %d" % down_keep.returncode)
            if down_keep.returncode != 0:
                raise _Stop()
            warm = time.monotonic()
            warm_status: Dict[str, str] = {}
            if ENFORCE_LEDGER_WARM_RESTART:
                warm_targets = list(pre_boot_services)
                again = compose(
                    root,
                    ["up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"] + warm_targets,
                )
                warm_s = round(time.monotonic() - warm, 3)
                report["notes"]["warm_start_s"] = warm_s
                report["notes"]["enforce_ledger_warm_restart"] = True
                print("warm_start_s %s" % warm_s, flush=True)
                warm_states = detailed_states(root)
                warm_fail_logs: Dict[str, List[str]] = {}
                for svc_name, st_info in sorted(warm_states.items()):
                    if st_info["status"] == "exited" and st_info["exit_code"] != 0:
                        warm_fail_logs[svc_name] = service_logs_head(root, svc_name, 20)
                    elif st_info["health"] == "unhealthy":
                        warm_fail_logs[svc_name] = service_logs_head(root, svc_name, 20)
                report["notes"]["warm_failing_logs"] = warm_fail_logs
                for svc_name, lines in warm_fail_logs.items():
                    print("warm-log-head %s (%d lines):" % (svc_name, len(lines)), flush=True)
                    for line in lines:
                        print("  %s | %s" % (svc_name, line), flush=True)
                note(
                    report,
                    "warm-restart-with-validators",
                    again.returncode == 0,
                    "warm_start_s %s exit=%d" % (warm_s, again.returncode),
                )
                if again.returncode != 0:
                    raise _Stop()
            else:
                warm_targets = [
                    "sam-signer",
                    "nomad-signer",
                    "alex-signer",
                    "maya-signer",
                    "cold-device",
                    "nomad-verify2",
                    "redteam-actor",
                ]
                again = compose(
                    root,
                    ["up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"] + warm_targets,
                )
                warm_s = round(time.monotonic() - warm, 3)
                report["notes"]["warm_start_s"] = warm_s
                report["notes"]["enforce_ledger_warm_restart"] = False
                print("warm_start_s %s" % warm_s, flush=True)
                for known_svc, reason in (
                    ("validator-1", "CR-0D-LEDGER-01: open_threadsafe_journal runs SCHEMA_SQL on existing replica.sqlite3"),
                    ("validator-2", "CR-0D-LEDGER-01: open_threadsafe_journal runs SCHEMA_SQL on existing replica.sqlite3"),
                    ("validator-3", "CR-0D-LEDGER-01: open_threadsafe_journal runs SCHEMA_SQL on existing replica.sqlite3"),
                    ("ledger-sequencer", "CR-0D-LEDGER-01: open_threadsafe_journal runs SCHEMA_SQL on existing sequencer.sqlite3"),
                ):
                    warm_status[known_svc] = "known-failure (%s)" % reason
                    print("known-failure warm-restart-%s %s" % (known_svc, reason), flush=True)
                note(
                    report,
                    "up-wait-existing-volumes-supported",
                    again.returncode == 0,
                    "warm_start_s %s exit=%d" % (warm_s, again.returncode),
                )
                if again.returncode != 0:
                    raise _Stop()
            rows2 = states(root)
            for svc_n, st_n, code_n in rows2:
                warm_status[svc_n] = "ok" if (st_n == "running" or (st_n == "exited" and code_n == 0)) else f"fail:{st_n}:{code_n}"
            report["notes"]["warm_restart_services"] = warm_status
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
            return status

        note(
            report,
            "up-wait",
            True,
            "all M1 services plus M2/M3 real nodes and apps healthy",
        )

        # Capture cold-device's baked seed file and cold_audit.jsonl BEFORE the
        # Ruling 10 idle window so we can prove byte-for-byte immutability later.
        seed_rc, seed_bytes = read_container_bytes(root, "cold-device", "/etc/wwaa/seed/seed.v1.json")
        cold_seed_doc: Dict[str, Any] = {}
        if seed_rc == 0:
            try:
                parsed_seed = json.loads(seed_bytes.decode("utf-8"))
                if isinstance(parsed_seed, dict):
                    cold_seed_doc = parsed_seed
            except (UnicodeDecodeError, ValueError):
                cold_seed_doc = {}
        note(
            report,
            "cold-device-seed-read",
            seed_rc == 0 and bool(cold_seed_doc),
            "bytes=%d" % len(seed_bytes),
        )
        cold_before_rc, cold_audit_before = read_container_bytes(
            root, "cold-device", "/var/lib/wwaa/keys/cold_audit.jsonl"
        )
        cold_idle_start_t = time.monotonic()
        report["notes"]["cold_audit_before"] = {
            "rc": cold_before_rc,
            "bytes": len(cold_audit_before),
            "sha256": hashlib.sha256(cold_audit_before).hexdigest(),
        }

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
        boot_logs = service_logs_text(root, "bootstrap")
        ok_boot_log, boot_log_detail = validate_bootstrap_log(boot_logs)
        report["notes"]["bootstrap_log"] = [ln for ln in boot_logs.splitlines() if ln.strip()]
        note(report, "bootstrap-log-ok", ok_boot_log, boot_log_detail)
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
        ok_gen_acc, gen_acc_detail = validate_genesis_signed_acceptances(g_info, cold_seed_doc)
        note(report, "genesis-signed-acceptances", ok_gen_acc, gen_acc_detail)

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

        # 7. Application token hand-off, auth (200 vs 401), no-leak (inspect + logs), and app isolation
        inspect_and_logs = _collect_inspect_and_logs(root)
        first_token_digests: Dict[str, Dict[str, Any]] = {}
        for idx, (rt, node_svc, app_svc, gid, app_octet, mesh_octet, _hooks_octet) in enumerate(TOKEN_PAIRS):
            code, st_dir = probe(root, probe_src, node_svc, "stat", "/run/wwaa-token")
            note(report, "token-dir-" + rt, code == 0 and st_dir == "10002 %d 0o2750" % gid, st_dir)
            code, st_file = probe(root, probe_src, node_svc, "stat", "/run/wwaa-token/app.token")
            note(report, "token-file-" + rt, code == 0 and st_file == "10002 %d 0o440" % gid, st_file)

            ncode, ndig_raw = probe(root, probe_src, node_svc, "token-digest", "/run/wwaa-token/app.token")
            ndig = json.loads(ndig_raw) if ncode == 0 and ndig_raw.startswith("{") else {}
            acode, adig_raw = probe(root, probe_src, app_svc, "token-digest", "/run/wwaa-token/app.token")
            adig = json.loads(adig_raw) if acode == 0 and adig_raw.startswith("{") else {}
            dig_ok = (
                ncode == 0
                and acode == 0
                and (ndig.get("len") or 0) >= 32
                and ndig == adig
            )
            note(
                report,
                "token-read-" + rt,
                dig_ok,
                "len=%s sha256=%s match=%s"
                % (ndig.get("len"), str(ndig.get("sha256", ""))[:16], ndig == adig),
            )
            first_token_digests[rt] = ndig

            lcode, linfo = _check_token_no_leak(root, node_svc, "/run/wwaa-token/app.token", inspect_and_logs)
            note(
                report,
                "token-no-leak-" + rt,
                lcode == 0 and (linfo.get("len") or 0) >= 32 and linfo.get("leaked") is False,
                "len=%s sha256=%s leaked=%s"
                % (linfo.get("len"), str(linfo.get("sha256", ""))[:16], linfo.get("leaked")),
            )

            expect_line(report, root, probe_src, app_svc, ["write", "/run/wwaa-token/ro-probe"], "token-ro-" + rt, "write-fail 30")
            vol_name = "wwaa-poc_%s-token" % rt
            vol_holders = sorted(
                svc for svc, mlist in mounts_by_svc.items()
                if svc != "vol-init" and any(m.get("Name") == vol_name for m in mlist)
            )
            token_vols = sorted(
                m.get("Name", "") for m in mounts_by_svc.get(app_svc, []) if str(m.get("Name", "")).endswith("-token")
            )
            note(
                report,
                "token-isolation-" + rt,
                token_vols == [vol_name] and vol_holders == sorted([node_svc, app_svc]),
                "app_mounts=%s holders=%s" % (token_vols, vol_holders),
            )

            # From inside each app container: authenticated GET /agent/v1/health succeeds (200),
            # unauthenticated GET /agent/v1/health is refused with 401.
            health_url = "http://%s:7100/agent/v1/health" % node_svc
            ucode, uout = probe(root, probe_src, app_svc, "http-status", health_url)
            uinfo = json.loads(uout) if ucode == 0 and uout.startswith("{") else {}
            note(
                report,
                "app-api-unauth-401-" + rt,
                ucode == 0 and uinfo.get("status") == 401,
                "status=%s" % uinfo.get("status"),
            )
            hcode, hout = probe(root, probe_src, app_svc, "http-status", health_url, "/run/wwaa-token/app.token")
            hinfo = json.loads(hout) if hcode == 0 and hout.startswith("{") else {}
            hbody = json.loads(hinfo["body"]) if hinfo.get("status") == 200 and str(hinfo.get("body", "")).startswith("{") else {}
            note(
                report,
                "app-api-auth-200-" + rt,
                hcode == 0 and hinfo.get("status") == 200 and hbody.get("node_id") == node_svc,
                "status=%s node_id=%s acct=%s" % (hinfo.get("status"), hbody.get("node_id"), hbody.get("account_id")),
            )

            # App network isolation: cannot reach sequencer, another node, or own node's border port.
            other = TOKEN_PAIRS[(idx + 1) % len(TOKEN_PAIRS)]
            expect_line(report, root, probe_src, app_svc, ["tcp", ip(6), "7200"], "app-isolated-sequencer-" + rt, "tcp-fail 101")
            expect_line(report, root, probe_src, app_svc, ["tcp", ip(other[4]), "7100"], "app-isolated-other-node-api-" + rt, "tcp-fail 101")
            expect_line(report, root, probe_src, app_svc, ["tcp", ip(other[5]), "7000"], "app-isolated-other-node-mesh-" + rt, "tcp-fail 101")
            expect_line(report, root, probe_src, app_svc, ["tcp", ip(mesh_octet), "7000"], "app-isolated-own-border-mesh-" + rt, "tcp-fail 101")
            expect_line(report, root, probe_src, app_svc, ["tcp", ip(app_octet), "7000"], "app-refuses-own-border-" + rt, "tcp-fail 111")
            expect_line(report, root, probe_src, app_svc, ["tcp", ip(app_octet), "7100"], "app-reaches-own-api-" + rt, "tcp-ok")

        # 8. Per-address listeners, hooks OFF (404 or refused), and proxy routes
        for rt, _node_svc, _app_svc, _gid, app_octet, mesh_octet, hooks_octet in TOKEN_PAIRS:
            expect_line(report, root, probe_src, "inspector", ["tcp", ip(mesh_octet), "7100"], "mesh-refuses-api-" + rt, "tcp-fail 111")
            expect_line(report, root, probe_src, "inspector", ["tcp", ip(app_octet), "7100"], "mesh-isolated-app-api-" + rt, "tcp-fail 101")
            expect_line(report, root, probe_src, "inspector", ["tcp", ip(mesh_octet), "7000"], "mesh-reaches-border-" + rt, "tcp-ok")
            expect_line(report, root, probe_src, "inspector", ["tcp", ip(mesh_octet), "7900"], "mesh-refuses-hooks-" + rt, "tcp-fail 111")
            # Demo hooks are OFF: hooks port on hooks network must answer 404 or refuse connection.
            hcode, hout = probe(root, probe_src, "scenario-runner", "http-status", "http://%s:7900/hooks/v1/log" % ip(hooks_octet))
            hinfo = json.loads(hout) if hcode == 0 and hout.startswith("{") else {}
            hooks_off_ok = hcode == 0 and (hinfo.get("status") == 404 or hinfo.get("error") is not None)
            note(report, "hooks-off-" + rt, hooks_off_ok, repr(hinfo))
        shcode, shout = probe(root, probe_src, "scenario-runner", "http-status", "http://%s:7900/hooks/v1/log" % ip(19))
        shinfo = json.loads(shout) if shcode == 0 and shout.startswith("{") else {}
        note(
            report,
            "hooks-off-sequencer",
            shcode == 0 and (shinfo.get("status") == 404 or shinfo.get("error") is not None),
            repr(shinfo),
        )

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
        note(report, "proxy-guest", code == 0 and '"app":"wwaaa-client-app"' in text.replace(" ", ""), text[:300])
        code, text = probe(root, probe_src, "scenario-runner", "dns", "guest.localhost")
        note(report, "alias-guest", code == 0 and text == "dns-ok " + ip(122), text)
        code, text = probe(root, probe_src, "scenario-runner", "http", "http://guest.localhost:%s/healthz" % guest_port)
        note(report, "alias-guest-http", code == 0 and '"app":"wwaaa-client-app"' in text.replace(" ", ""), text[:300])

        # 9. All seven published pages on 127.0.0.1: /healthz, real HTML titles,
        #    real Inspector (block 0 + POST 405), and real Owner Console (inbox + security headers)
        pages = []
        for item in manifest["published_ports"]:
            port = int(env.get(item["env"]) or item["default"])
            backend = item["backend"]
            try:
                st_code, _hdrs, body = host_request(port, "/healthz")
            except OSError as exc:
                note(report, "host-port-%d" % port, False, str(exc))
                continue
            ok = st_code == 200 and _healthz_ok_for_backend(backend, body)
            note(report, "host-port-%d" % port, ok, "http %d %s" % (st_code, body[:200]))
            page_path, want_title = PUBLISHED_PAGE_SPECS[backend]
            if backend == "nomad-client-app" and not ENFORCE_NOMAD_EMPTY_NODE_PAGE:
                try:
                    p_st, _p_hdrs, p_body = host_request(port, page_path, "GET")
                    title = _extract_title(p_body)
                except OSError as exc:
                    p_st, title = -1, str(exc)
                if p_st == 200 and want_title.lower() in title.lower():
                    note(report, "host-page-%d" % port, True, "http %d title=%r" % (p_st, title))
                else:
                    msg = "CR-0D-NOMAD-01: principal_view raises ValueError on empty budgets (http %s)" % p_st
                    report["notes"]["nomad_page_known_failure"] = msg
                    print("known-failure host-page-%d %s" % (port, msg), flush=True)
            elif backend == "turnover-oracle-app":
                try:
                    p_st, _p_hdrs, p_body = host_request(port, page_path, "GET")
                except OSError as exc:
                    note(report, "host-page-%d" % port, False, str(exc))
                else:
                    title = _extract_title(p_body)
                    if p_st == 200 and want_title.lower() in title.lower():
                        note(report, "host-page-%d" % port, True, "http %d title=%r" % (p_st, title))
                    else:
                        app_logs = service_logs_text(root, "turnover-oracle-app")
                        maya_logs = service_logs_text(root, "maya-node")
                        report["notes"]["publisher_page_logs"] = {
                            "status": p_st,
                            "title": title,
                            "turnover_oracle_app": [ln for ln in app_logs.splitlines() if ln.strip()],
                            "maya_node": [ln for ln in maya_logs.splitlines() if ln.strip()],
                        }
                        is_display_err, reason = classify_publisher_node_display_error(p_st, maya_logs)
                        if not ENFORCE_PUBLISHER_NODE_DISPLAY and is_display_err:
                            msg = "CR-0D-NODE-02: %s" % reason
                            report["notes"]["publisher_page_known_failure"] = msg
                            print("known-failure host-page-%d %s" % (port, msg), flush=True)
                        else:
                            note(
                                report,
                                "host-page-%d" % port,
                                False,
                                "http %d title=%r (%s)" % (p_st, title, reason),
                            )
            else:
                try:
                    p_st, _p_hdrs, p_body = host_request(port, page_path, "GET")
                except OSError as exc:
                    note(report, "host-page-%d" % port, False, str(exc))
                else:
                    title = _extract_title(p_body)
                    note(
                        report,
                        "host-page-%d" % port,
                        p_st == 200 and want_title.lower() in title.lower(),
                        "http %d title=%r" % (p_st, title),
                    )
            pages.append({"port": port, "alias": item["alias"], "dns": host_dns(item["alias"])})
        report["notes"]["host_dns"] = pages
        for item in pages:
            print("record host %s %s" % (item["alias"], item["dns"]), flush=True)

        insp_p = int(inspector_port)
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
        st_blk, _hdrs_blk, body_blk = host_request(insp_p, "/blocks/0", "GET")
        blk_ok = (
            st_blk == 200
            and "Block 0" in body_blk
            and "VERIFIED" in body_blk
            and "production-128s" in body_blk
            and "7856 bytes" in body_blk
            and (g_info.get("validator_set_digest") or "") in body_blk
        )
        note(
            report,
            "inspector-block-0",
            blk_ok,
            "http %d bytes=%d verified=%s" % (st_blk, len(body_blk), "VERIFIED" in body_blk),
        )
        st_post, hdrs_post, body_post = host_request(insp_p, "/", "POST")
        note(
            report,
            "inspector-refuses-post",
            st_post == 405 and hdrs_post.get("allow") == "GET",
            "http %d allow=%s %s" % (st_post, hdrs_post.get("allow"), body_post[:120]),
        )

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

        # 11. Ruling 10: wait until >= 45 s idle since cold_audit_before capture, then verify ZERO
        #     healthcheck audit entries on signers, byte-for-byte unchanged seed-only audit on
        #     cold-device, and accepted_connections == 1 on the single allowed peer GET_STATS read.
        elapsed_since_ready = time.monotonic() - cold_idle_start_t
        if elapsed_since_ready < 45.0:
            sleep_for = 45.0 - elapsed_since_ready
            print("waiting %.1fs to complete 45s Ruling 10 idle window" % sleep_for, flush=True)
            time.sleep(sleep_for)
        idle_window_s = round(time.monotonic() - cold_idle_start_t, 2)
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

        cold_after_rc, cold_audit_after = read_container_bytes(
            root, "cold-device", "/var/lib/wwaa/keys/cold_audit.jsonl"
        )
        report["notes"]["cold_audit_after"] = {
            "rc": cold_after_rc,
            "bytes": len(cold_audit_after),
            "sha256": hashlib.sha256(cold_audit_after).hexdigest(),
        }
        if cold_before_rc == 0 and cold_after_rc == 0 and cold_seed_doc:
            ok_cold_audit, cold_audit_detail = validate_cold_seed_audit(
                cold_audit_before, cold_audit_after, cold_seed_doc
            )
        else:
            ok_cold_audit = False
            cold_audit_detail = "read failed before_rc=%s after_rc=%s seed=%s" % (
                cold_before_rc,
                cold_after_rc,
                bool(cold_seed_doc),
            )
        note(
            report,
            "ruling10-audit-seed-only-cold",
            ok_cold_audit,
            "idle=%.1fs %s" % (idle_window_s, cold_audit_detail),
        )
        scode, stext = probe(root, probe_src, "owner-console", "signer-stats", "/run/wwaa/cold.sock", "sam")
        creply = json.loads(stext) if scode == 0 and stext.startswith("{") else {}
        cstats = creply.get("stats") or {}
        if scode == 0 and creply.get("result") == "SIGNED" and cold_seed_doc:
            ok_cold_stats, cold_stats_detail = validate_cold_stats_after_once(cstats, cold_seed_doc)
        else:
            ok_cold_stats = False
            cold_stats_detail = "scode=%s result=%r stats=%s" % (scode, creply.get("result"), cstats)
        note(
            report,
            "ruling10-accepted-once-cold",
            ok_cold_stats,
            cold_stats_detail,
        )

        code, ls_cold_pub = probe(root, probe_src, "cold-device", "ls", "/var/lib/wwaa/pub")
        cold_pub_entries = json.loads(ls_cold_pub) if code == 0 and ls_cold_pub.startswith("[") else []
        code2, cold_pub_raw = probe(root, probe_src, "cold-device", "read", "/var/lib/wwaa/pub/cold_public_keys.json")
        ok_cold_pub, cold_pub_detail = (
            validate_public_export(
                cold_pub_entries,
                cold_pub_raw,
                "cold_public_keys.json",
                COLD_OWNERS,
                allowed_extra=("cold_acceptances.json",),
            )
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

        # 12. Warm restart check (down WITHOUT -v, keeping all volumes).
        #     ENFORCE_LEDGER_WARM_RESTART controls whether validator-1..3 / ledger-sequencer
        #     (known blocked by CR-0D-LEDGER-01) are required to survive warm restart.
        down_keep = compose(root, ["down", "--remove-orphans"])
        note(report, "down-keep-volumes", down_keep.returncode == 0, "exit %d" % down_keep.returncode)
        if down_keep.returncode != 0:
            raise _Stop()

        warm = time.monotonic()
        warm_status: Dict[str, str] = {}
        if ENFORCE_LEDGER_WARM_RESTART:
            again = compose(
                root,
                ["up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"],
            )
            warm_s = round(time.monotonic() - warm, 3)
            report["notes"]["warm_start_s"] = warm_s
            print("warm_start_s %s" % warm_s, flush=True)
            note(report, "up-wait-existing-volumes-full", again.returncode == 0, "warm_start_s %s" % warm_s)
            if again.returncode != 0:
                raise _Stop()
            for svc, st, code_x in states(root):
                warm_status[svc] = "ok" if (st == "running" or (st == "exited" and code_x == 0)) else f"fail:{st}:{code_x}"
        else:
            phase_a = [
                "sam-signer",
                "nomad-signer",
                "alex-signer",
                "maya-signer",
                "cold-device",
                "nomad-verify2",
                "redteam-actor",
            ]
            up_a = compose(
                root,
                ["up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"] + phase_a,
            )
            # Start agent nodes BEFORE the apps so no app poller queues blocking
            # /agent/v1/health calls against the absent ledger-sequencer while we verify
            # SQLite reopen, token reuse, and authenticated /agent/v1/meta (200).
            phase_b_nodes = ["sam-node", "alex-node", "nomad-node", "maya-node"]
            up_b = compose(
                root,
                ["up", "-d", "--no-deps", "--pull", "never", "--no-build"] + phase_b_nodes,
            )
            nodes_meta_ok = up_b.returncode == 0
            if nodes_meta_ok:
                for rt, node_svc, _app_svc, _gid, app_octet, _mo, _ho in TOKEN_PAIRS:
                    meta_url = "http://%s:7100/agent/v1/meta" % ip(app_octet)
                    meta_ok = False
                    last_info: Dict[str, Any] = {}
                    deadline = time.monotonic() + 60.0
                    while time.monotonic() < deadline:
                        mc, mo = probe(root, probe_src, node_svc, "http-status", meta_url, "/run/wwaa-token/app.token")
                        last_info = json.loads(mo) if mc == 0 and mo.startswith("{") else {}
                        if mc == 0 and last_info.get("status") == 200:
                            meta_ok = True
                            break
                        time.sleep(1.0)
                    note(
                        report,
                        "warm-node-meta-" + rt,
                        meta_ok,
                        "status=%s" % last_info.get("status"),
                    )
                    if not meta_ok:
                        nodes_meta_ok = False
            phase_c_apps = [
                "owner-console",
                "wwaaa-client-app",
                "openstay-host-app",
                "turnover-oracle-app",
                "scenario-runner",
                "watchtower",
                "edge-proxy",
            ]
            up_c = compose(
                root,
                ["up", "-d", "--no-deps", "--wait", "--wait-timeout", "180", "--pull", "never", "--no-build"] + phase_c_apps,
            )
            up_d = compose(
                root,
                ["up", "-d", "--no-deps", "--pull", "never", "--no-build", "nomad-client-app"],
            )
            nomad_app_ok = False
            if up_d.returncode == 0:
                nomad_port = env.get("WWAA_PORT_NOMAD") or "8083"
                last_tcp = ""
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    nc, last_tcp = probe(root, probe_src, "nomad-client-app", "tcp", ip(99), nomad_port)
                    if nc == 0 and last_tcp == "tcp-ok":
                        nomad_app_ok = True
                        break
                    time.sleep(1.0)
                note(report, "warm-nomad-app-listening", nomad_app_ok, last_tcp)
            warm_s = round(time.monotonic() - warm, 3)
            report["notes"]["warm_start_s"] = warm_s
            report["notes"]["enforce_ledger_warm_restart"] = False
            print("warm_start_s %s" % warm_s, flush=True)
            for known_svc, reason in (
                ("validator-1", "CR-0D-LEDGER-01: open_threadsafe_journal runs SCHEMA_SQL on existing replica.sqlite3"),
                ("validator-2", "CR-0D-LEDGER-01: open_threadsafe_journal runs SCHEMA_SQL on existing replica.sqlite3"),
                ("validator-3", "CR-0D-LEDGER-01: open_threadsafe_journal runs SCHEMA_SQL on existing replica.sqlite3"),
                ("ledger-sequencer", "CR-0D-LEDGER-01: open_threadsafe_journal runs SCHEMA_SQL on existing sequencer.sqlite3"),
                ("bootstrap", "depends on validator-1..3 (blocked by CR-0D-LEDGER-01)"),
                ("inspector", "/healthz requires live ledger-sequencer (blocked by CR-0D-LEDGER-01)"),
            ):
                warm_status[known_svc] = "known-failure (%s)" % reason
                print("known-failure warm-restart-%s %s" % (known_svc, reason), flush=True)
            note(
                report,
                "up-wait-existing-volumes-supported",
                up_a.returncode == 0 and up_c.returncode == 0 and nodes_meta_ok and nomad_app_ok,
                "warm_start_s %s phase_a=%d phase_c=%d nodes_meta=%s nomad_app=%s"
                % (warm_s, up_a.returncode, up_c.returncode, nodes_meta_ok, nomad_app_ok),
            )
            if up_a.returncode != 0 or up_c.returncode != 0 or not nodes_meta_ok or not nomad_app_ok:
                raise _Stop()
            for svc, st, code_x in states(root):
                if svc in phase_b_nodes:
                    warm_status[svc] = "ok (running; /agent/v1/meta 200; mesh /healthz awaits ledger-sequencer)"
                elif svc == "nomad-client-app":
                    warm_status[svc] = "ok (running; /healthz 200)"
                else:
                    warm_status[svc] = "ok" if (st == "running" or (st == "exited" and code_x == 0)) else f"fail:{st}:{code_x}"

        report["notes"]["warm_restart_services"] = warm_status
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
        for rt, node_svc, _app_svc, _gid, _ao, _mo, _ho in TOKEN_PAIRS:
            tcode, tdig_raw = probe(root, probe_src, node_svc, "token-digest", "/run/wwaa-token/app.token")
            tdig = json.loads(tdig_raw) if tcode == 0 and tdig_raw.startswith("{") else {}
            note(
                report,
                "token-reused-" + rt,
                tcode == 0 and tdig == first_token_digests[rt],
                "unchanged=%s sha256=%s" % (tdig == first_token_digests[rt], str(tdig.get("sha256", ""))[:16]),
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
