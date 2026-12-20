#!/usr/bin/env python3
"""Verify built runtime images against deploy/images/contents.lock.json.

Boundary rules 1 and 3 (PLAN.md, BOUNDARIES.md):
- Every built image is probed with --network none and a read-only rootfs.
- Compares (a) importable top-level project packages, (b) `pip freeze`, and
  (c) any liboqs file on disk against the committed lock.
- Enforces the per-image forbidden import set and liboqs presence/absence.
- Runs planted-violation canaries from tests/boundary/topology/fixtures/ and
  fails if a canary is not caught.

Host tool: Python 3.9 standard library and the docker CLI only.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

ALL_PROJECT_ROOTS: Tuple[str, ...] = (
    "wwaa_core",
    "wwaa_ledger",
    "wwaa_services",
    "wwaa_verify2",
    "wwaa_app_sdk",
    "openstay_host",
    "wwaaa_client",
    "nomad_client",
    "turnover_oracle",
    "scenarios",
)

APP_ROOTS: Tuple[str, ...] = (
    "wwaaa_client",
    "openstay_host",
    "nomad_client",
    "turnover_oracle",
)

WEB_STACK: Tuple[str, ...] = (
    "fastapi",
    "starlette",
    "uvicorn",
    "httpx",
    "jinja2",
    "pydantic",
)

PROTOCOL_CRYPTO: Tuple[str, ...] = (
    "oqs",
    "cryptography",
    "rfc8785",
)

PROTOCOL_ROOTS: Tuple[str, ...] = (
    "wwaa_core",
    "wwaa_ledger",
    "wwaa_services",
    "wwaa_verify2",
)


def _app_policy(tag_suffix: str, own_pkg: str, uid: int) -> Dict[str, Any]:
    others = tuple(pkg for pkg in APP_ROOTS if pkg != own_pkg)
    return {
        "tag": "wwaa-poc/%s:local" % tag_suffix,
        "allow_liboqs": False,
        "expected_uid": uid,
        "forbidden": sorted(set(PROTOCOL_CRYPTO + PROTOCOL_ROOTS + ("scenarios",) + others)),
    }


IMAGE_POLICIES: Dict[str, Dict[str, Any]] = {
    "verify2": {
        "tag": "wwaa-poc/verify2:local",
        "allow_liboqs": False,
        "expected_uid": 10007,
        "forbidden": sorted(set(PROTOCOL_CRYPTO + WEB_STACK + ALL_PROJECT_ROOTS) - {"wwaa_verify2"}),
    },
    "signer": {
        "tag": "wwaa-poc/signer:local",
        "allow_liboqs": True,
        "expected_uid": 10001,
        "forbidden": sorted(
            set(
                WEB_STACK
                + APP_ROOTS
                + (
                    "wwaa_app_sdk",
                    "scenarios",
                    "wwaa_verify2",
                    "wwaa_services.agent_node",
                    "wwaa_services.ledger_node",
                    "wwaa_services.owner_console",
                    "wwaa_services.inspector",
                    "wwaa_services.watchtower",
                )
            )
        ),
    },
    "protocol": {
        "tag": "wwaa-poc/protocol:local",
        "allow_liboqs": True,
        "expected_uid": 10002,
        "forbidden": sorted(set(APP_ROOTS + ("wwaa_app_sdk", "scenarios"))),
    },
    "app-wwaaa-client": _app_policy("app-wwaaa-client", "wwaaa_client", 20001),
    "app-openstay-host": _app_policy("app-openstay-host", "openstay_host", 20002),
    "app-nomad-client": _app_policy("app-nomad-client", "nomad_client", 20003),
    "app-turnover-oracle": _app_policy("app-turnover-oracle", "turnover_oracle", 20004),
    "harness": {
        "tag": "wwaa-poc/harness:local",
        "allow_liboqs": False,
        "expected_uid": 30002,
        "forbidden": sorted(
            set(PROTOCOL_CRYPTO + PROTOCOL_ROOTS + ("wwaa_app_sdk",) + APP_ROOTS)
        ),
    },
    "edge": {
        "tag": "wwaa-poc/edge:local",
        "allow_liboqs": False,
        "expected_uid": None,
        "forbidden": sorted(set(PROTOCOL_CRYPTO + WEB_STACK + ALL_PROJECT_ROOTS)),
    },
    "vol-init": {
        "tag": "wwaa-poc/vol-init:local",
        "allow_liboqs": False,
        "expected_uid": 0,
        "forbidden": sorted(set(PROTOCOL_CRYPTO + WEB_STACK + ALL_PROJECT_ROOTS)),
    },
}

PLANTED_VIOLATIONS: Tuple[Dict[str, str], ...] = (
    {
        "name": "mixed-app-in-protocol",
        "dockerfile": "tests/boundary/topology/fixtures/Dockerfile.bad-mixed",
        "tag": "wwaa-poc/canary-bad-mixed:local",
        "policy_key": "protocol",
        "expected_needle": "openstay_host",
    },
    {
        "name": "protocol-in-app",
        "dockerfile": "tests/boundary/topology/fixtures/Dockerfile.bad-app-proto",
        "tag": "wwaa-poc/canary-bad-app-proto:local",
        "policy_key": "app-wwaaa-client",
        "expected_needle": "wwaa_core",
    },
)

_PROBE_SCRIPT = r"""
import importlib.util
import json
import os
import pkgutil
import subprocess
import sys

all_roots = json.loads(sys.argv[1])
forbidden = json.loads(sys.argv[2])

def has_spec(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ModuleNotFoundError, ValueError):
        return False

project_packages = set()
pypath = [p for p in os.environ.get("PYTHONPATH", "").split(":") if p and os.path.isdir(p)]
for entry in pypath:
    for mod in pkgutil.iter_modules([entry]):
        project_packages.add(mod.name)
for root_name in all_roots:
    if has_spec(root_name):
        project_packages.add(root_name)

svc_subpackages = []
if has_spec("wwaa_services"):
    spec = importlib.util.find_spec("wwaa_services")
    if spec and spec.submodule_search_locations:
        svc_subpackages = sorted(
            mod.name for mod in pkgutil.iter_modules(list(spec.submodule_search_locations))
        )

forbidden_found = sorted(name for name in forbidden if has_spec(name))

pip_out = subprocess.check_output(
    [sys.executable, "-m", "pip", "freeze"],
    text=True,
    stderr=subprocess.DEVNULL,
)
pip_freeze = sorted(line.strip() for line in pip_out.splitlines() if line.strip())

skip_top = {"proc", "sys", "dev", "tmp", "run"}
liboqs_files = []
for root_dir, dirs, files in os.walk("/", followlinks=False):
    if root_dir == "/":
        dirs[:] = [d for d in dirs if d not in skip_top]
    for fname in files:
        if "liboqs" in fname.lower():
            liboqs_files.append(os.path.join(root_dir, fname))
liboqs_files.sort()

payload = {
    "uid": os.geteuid(),
    "gid": os.getegid(),
    "project_packages": sorted(project_packages),
    "wwaa_services_subpackages": svc_subpackages,
    "forbidden_found": forbidden_found,
    "pip_freeze": pip_freeze,
    "liboqs_files": liboqs_files,
}
print(json.dumps(payload, sort_keys=True))
"""


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lock_path(root: str) -> str:
    return os.path.join(root, "deploy", "images", "contents.lock.json")


def load_lock(root: str) -> Dict[str, Any]:
    with open(lock_path(root), "r", encoding="utf-8") as handle:
        return json.load(handle)


def inspect_image(tag: str, forbidden: Sequence[str]) -> Dict[str, Any]:
    """Run one built image offline with a read-only rootfs and collect its content snapshot."""
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:mode=1777",
        "-e",
        "HOME=/tmp",
        "-e",
        "PIP_NO_CACHE_DIR=1",
        "-e",
        "PIP_DISABLE_PIP_VERSION_CHECK=1",
        tag,
        "python",
        "-c",
        _PROBE_SCRIPT,
        json.dumps(list(ALL_PROJECT_ROOTS)),
        json.dumps(list(forbidden)),
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            "image probe failed for %s (exit %d): %s" % (tag, proc.returncode, (proc.stderr or proc.stdout).strip())
        )
    return json.loads(proc.stdout)


def lock_entry_from_snapshot(tag: str, snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Strip ephemeral runtime fields to form one deterministic lock entry."""
    return {
        "image": tag,
        "liboqs_files": list(snapshot["liboqs_files"]),
        "pip_freeze": list(snapshot["pip_freeze"]),
        "project_packages": list(snapshot["project_packages"]),
        "wwaa_services_subpackages": list(snapshot.get("wwaa_services_subpackages") or []),
    }


def compare_snapshot(
    key: str,
    snapshot: Dict[str, Any],
    lock_entry: Optional[Dict[str, Any]],
    policy: Dict[str, Any],
) -> List[str]:
    """Validate one probed snapshot against its policy and committed lock entry."""
    errors: List[str] = []
    forbidden_found = list(snapshot.get("forbidden_found") or [])
    if forbidden_found:
        errors.append("%s: forbidden modules importable: %s" % (key, ", ".join(forbidden_found)))

    liboqs_files = list(snapshot.get("liboqs_files") or [])
    if policy["allow_liboqs"] and not liboqs_files:
        errors.append("%s: expected liboqs shared library on disk, found none" % key)
    if not policy["allow_liboqs"] and liboqs_files:
        errors.append("%s: forbidden liboqs files present on disk: %s" % (key, ", ".join(liboqs_files)))

    expected_uid = policy.get("expected_uid")
    if expected_uid is not None and snapshot.get("uid") != expected_uid:
        errors.append("%s: uid %r != expected %r" % (key, snapshot.get("uid"), expected_uid))

    if lock_entry is None:
        errors.append("%s: missing entry in deploy/images/contents.lock.json" % key)
        return errors

    for field in ("project_packages", "wwaa_services_subpackages", "pip_freeze", "liboqs_files"):
        got = list(snapshot.get(field) or [])
        expected = list(lock_entry.get(field) or [])
        if got != expected:
            extra = sorted(set(got) - set(expected))
            missing = sorted(set(expected) - set(got))
            errors.append(
                "%s: %s drift (extra=%s missing=%s)" % (key, field, extra, missing)
            )
    return errors


def check_all_images(root: str, lock: Dict[str, Any]) -> Tuple[List[str], Dict[str, Dict[str, Any]]]:
    """Probe every declared image and return (errors, snapshots_by_key)."""
    errors: List[str] = []
    snapshots: Dict[str, Dict[str, Any]] = {}
    locked_images = lock.get("images") or {}
    extra_locked = sorted(set(locked_images) - set(IMAGE_POLICIES))
    if extra_locked:
        errors.append("contents.lock.json contains unknown image keys: %s" % ", ".join(extra_locked))

    for key, policy in IMAGE_POLICIES.items():
        tag = str(policy["tag"])
        try:
            snap = inspect_image(tag, policy["forbidden"])
        except RuntimeError as exc:
            errors.append(str(exc))
            continue
        snapshots[key] = snap
        img_errors = compare_snapshot(key, snap, locked_images.get(key), policy)
        if img_errors:
            errors.extend(img_errors)
        else:
            print(
                "ok %-22s uid=%s pkgs=%s pip=%d liboqs=%d"
                % (
                    key,
                    snap["uid"],
                    snap["project_packages"],
                    len(snap["pip_freeze"]),
                    len(snap["liboqs_files"]),
                ),
                flush=True,
            )
    return errors, snapshots


def run_planted_violations(root: str, lock: Dict[str, Any]) -> List[str]:
    """Build each negative canary image and assert that check_image catches it."""
    errors: List[str] = []
    env = dict(os.environ)
    env["DOCKER_BUILDKIT"] = "0"
    locked_images = lock.get("images") or {}

    for canary in PLANTED_VIOLATIONS:
        name = canary["name"]
        tag = canary["tag"]
        policy_key = canary["policy_key"]
        policy = IMAGE_POLICIES[policy_key]
        needle = canary["expected_needle"]
        built = False
        try:
            build = subprocess.run(
                [
                    "docker",
                    "build",
                    "--pull=false",
                    "-f",
                    canary["dockerfile"],
                    "-t",
                    tag,
                    ".",
                ],
                cwd=root,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            if build.returncode != 0:
                errors.append("canary %s failed to build: %s" % (name, (build.stdout or "")[-400:]))
                continue
            built = True
            snap = inspect_image(tag, policy["forbidden"])
            findings = compare_snapshot(policy_key, snap, locked_images.get(policy_key), policy)
            if not findings:
                errors.append("canary %s was NOT caught by image_check" % name)
            elif not any(needle in item for item in findings):
                errors.append(
                    "canary %s failed for unexpected reason (expected %r): %s" % (name, needle, findings)
                )
            else:
                print("ok canary %-22s caught: %s" % (name, findings[0]), flush=True)
        finally:
            if built:
                subprocess.run(
                    ["docker", "rmi", "-f", tag],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
    return errors


def write_lock(root: str) -> int:
    """Probe every image, enforce policy, and write deploy/images/contents.lock.json."""
    entries: Dict[str, Any] = {}
    errors: List[str] = []
    for key, policy in IMAGE_POLICIES.items():
        tag = str(policy["tag"])
        snap = inspect_image(tag, policy["forbidden"])
        # Validate forbidden set, liboqs presence/absence and uid before locking.
        policy_errors = compare_snapshot(key, snap, lock_entry_from_snapshot(tag, snap), policy)
        if policy_errors:
            errors.extend(policy_errors)
            continue
        entries[key] = lock_entry_from_snapshot(tag, snap)
    if errors:
        print("refusing to write lock; policy errors:", file=sys.stderr)
        for item in errors:
            print("  " + item, file=sys.stderr)
        return 1
    document = {
        "schema": "wwaa-poc/image-contents-lock/v1",
        "note": (
            "Committed lock of importable top-level project packages, pip freeze, and "
            "liboqs files per built image (boundary rules 1 and 3). Regenerate via "
            "python3 tools/image_check.py --write-lock after intentional image changes."
        ),
        "images": entries,
    }
    target = lock_path(root)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print("wrote %s (%d images)" % (target, len(entries)))
    return 0


def main(argv: Sequence[str]) -> int:
    root = repo_root()
    if "--write-lock" in argv:
        return write_lock(root)
    lock = load_lock(root)
    errors, _snapshots = check_all_images(root, lock)
    if "--no-canaries" not in argv:
        errors.extend(run_planted_violations(root, lock))
    if errors:
        print("image check FAILED:")
        for item in errors:
            print("  " + item)
        return 1
    print(
        "image check ok: %d images locked, %d planted violations caught"
        % (len(IMAGE_POLICIES), len(PLANTED_VIOLATIONS))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
