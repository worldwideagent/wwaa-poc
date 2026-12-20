#!/usr/bin/env python3
"""Build all local runtime images offline using the legacy Docker builder.

Uses DOCKER_BUILDKIT=0 and --pull=false (see docs/design/TOPOLOGY-FINDINGS.md).
Every final image is built FROM a local wwaa-poc/*-base image (or the cached
PY_IMAGE for deployment utilities) and copies only the source directories its
plane requires. Nothing is pulled or installed at build time.

Host tool: Python 3.9 standard library and the docker CLI only.
"""
from __future__ import annotations

import os
import subprocess
import sys
from typing import Dict, List, Optional, Tuple


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def parse_env(path: str) -> Dict[str, str]:
    found: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            found[key.strip()] = value.strip()
    return found


def image_specs(root: str, prefix: str, py_image: str, include_stub: bool = True) -> List[Dict[str, object]]:
    """Return ordered build specifications for every local image."""
    has_bootstrap = os.path.isdir(os.path.join(root, "protocol", "wwaa_services", "bootstrap"))
    has_narrative = os.path.isdir(os.path.join(root, "scenarios", "narrative"))
    specs: List[Dict[str, object]] = [
        {
            "tag": "%s/signer:local" % prefix,
            "dockerfile": "deploy/images/Dockerfile.signer",
            "context": ".",
            "target": "signer-with-bootstrap" if has_bootstrap else "signer-core",
            "build_args": {},
        },
        {
            "tag": "%s/protocol:local" % prefix,
            "dockerfile": "deploy/images/Dockerfile.protocol",
            "context": ".",
            "target": None,
            "build_args": {},
        },
        {
            "tag": "%s/verify2:local" % prefix,
            "dockerfile": "deploy/images/Dockerfile.verify2",
            "context": ".",
            "target": None,
            "build_args": {"PY_IMAGE": py_image},
        },
        {
            "tag": "%s/app-wwaaa-client:local" % prefix,
            "dockerfile": "deploy/images/Dockerfile.app",
            "context": ".",
            "target": None,
            "build_args": {"APP_PKG": "wwaaa_client", "APP_UID": "20001"},
        },
        {
            "tag": "%s/app-openstay-host:local" % prefix,
            "dockerfile": "deploy/images/Dockerfile.app",
            "context": ".",
            "target": None,
            "build_args": {"APP_PKG": "openstay_host", "APP_UID": "20002"},
        },
        {
            "tag": "%s/app-nomad-client:local" % prefix,
            "dockerfile": "deploy/images/Dockerfile.app",
            "context": ".",
            "target": None,
            "build_args": {"APP_PKG": "nomad_client", "APP_UID": "20003"},
        },
        {
            "tag": "%s/app-turnover-oracle:local" % prefix,
            "dockerfile": "deploy/images/Dockerfile.app",
            "context": ".",
            "target": None,
            "build_args": {"APP_PKG": "turnover_oracle", "APP_UID": "20004"},
        },
        {
            "tag": "%s/harness:local" % prefix,
            "dockerfile": "deploy/images/Dockerfile.harness",
            "context": ".",
            "target": "harness-with-narrative" if has_narrative else "harness-core",
            "build_args": {},
        },
        {
            "tag": "%s/edge:local" % prefix,
            "dockerfile": "deploy/edge/Dockerfile",
            "context": "deploy",
            "target": None,
            "build_args": {"PY_IMAGE": py_image},
        },
        {
            "tag": "%s/vol-init:local" % prefix,
            "dockerfile": "deploy/vol-init/Dockerfile",
            "context": "deploy",
            "target": None,
            "build_args": {"PY_IMAGE": py_image},
        },
    ]
    if include_stub:
        specs.append(
            {
                "tag": "%s/stub:local" % prefix,
                "dockerfile": "deploy/stub/Dockerfile",
                "context": "deploy",
                "target": None,
                "build_args": {"PY_IMAGE": py_image},
            }
        )
    return specs


def build_command(spec: Dict[str, object]) -> List[str]:
    """Construct the offline legacy-builder docker build command for one spec."""
    cmd = ["docker", "build", "--pull=false", "-f", str(spec["dockerfile"])]
    target = spec.get("target")
    if target:
        cmd += ["--target", str(target)]
    build_args = spec.get("build_args") or {}
    if isinstance(build_args, dict):
        for key in sorted(build_args):
            cmd += ["--build-arg", "%s=%s" % (key, build_args[key])]
    cmd += ["-t", str(spec["tag"]), str(spec["context"])]
    return cmd


def image_size_bytes(tag: str) -> Optional[int]:
    """Return image size in bytes from docker image inspect, or None on error."""
    proc = subprocess.run(
        ["docker", "image", "inspect", "-f", "{{.Size}}", tag],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        return None
    try:
        return int(proc.stdout.strip())
    except ValueError:
        return None


def build_all(root: str, include_stub: bool = True, quiet: bool = False) -> Tuple[int, List[Tuple[str, int]], str]:
    """Build every image and return (returncode, [(tag, size_bytes)], log_output)."""
    versions = parse_env(os.path.join(root, "deploy", "versions.env"))
    prefix = versions.get("IMAGE_PREFIX", "wwaa-poc")
    py_image = versions["PY_IMAGE"]
    env = dict(os.environ)
    env["DOCKER_BUILDKIT"] = "0"
    specs = image_specs(root, prefix, py_image, include_stub=include_stub)
    sizes: List[Tuple[str, int]] = []
    chunks: List[str] = []
    for spec in specs:
        tag = str(spec["tag"])
        cmd = build_command(spec)
        if not quiet:
            print("== building %s" % tag, flush=True)
        proc = subprocess.run(
            cmd,
            cwd=root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        chunks.append(proc.stdout or "")
        if proc.returncode != 0:
            if not quiet:
                sys.stdout.write(proc.stdout or "")
            return proc.returncode, sizes, "".join(chunks)
        size = image_size_bytes(tag)
        sizes.append((tag, size if size is not None else -1))
    return 0, sizes, "".join(chunks)


def main(argv: List[str]) -> int:
    include_stub = "--no-stub" not in argv
    root = repo_root()
    rc, sizes, _log = build_all(root, include_stub=include_stub, quiet=False)
    if rc != 0:
        return rc
    print("")
    print("Built images:")
    for tag, size in sizes:
        mib = size / (1024.0 ** 2) if size >= 0 else -1.0
        print("  %-38s %7.1f MiB (%d bytes)" % (tag, mib, size))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
