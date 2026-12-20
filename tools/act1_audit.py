"""Read a stationary Act 1 stack, then verify the snapshot offline.

Only Docker IDs selected by both Compose labels are ever used for exec.
Evidence travels over pipes, never command-line arguments or the host disk.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "tests/protocol/act1_audit"
IMAGE = "wwaa-poc/protocol-test:local"
SERVICES = (
    "ledger-sequencer", "validator-1", "validator-2", "validator-3", "cold-device",
    *(f"{name}-{kind}" for name in ("sam", "alex", "maya", "nomad") for kind in ("node", "signer")),
)


class AuditError(Exception):
    """Only fixed diagnostic text (never service output) may be displayed."""


def containers(project):
    if project != "wwaa-poc" and not re.fullmatch(r"wwaa-act1-[a-z][a-z0-9-]{0,23}-[a-f0-9]{12}", project):
        raise AuditError("WWAA_RUN_PROJECT must name a running WWAA project")
    result = subprocess.run(
        ["docker", "ps", "--no-trunc", "--filter", "label=com.docker.compose.project=" + project,
         "--format", '{{.ID}} {{.Label "com.docker.compose.service"}}'],
        capture_output=True, text=True, timeout=15, check=True,
    )
    ids = {}
    for line in result.stdout.splitlines():
        container_id, _, service = line.partition(" ")
        if service in SERVICES:
            if service in ids or not re.fullmatch("[a-f0-9]{64}", container_id):
                raise AuditError(f"ambiguous container for {service}")
            ids[service] = container_id
    for service in SERVICES:
        if service not in ids:
            raise AuditError(f"{service} is missing from the running project")
    return ids


def snapshot(project):
    ids = containers(project)
    reader = (AUDIT / "collect.py").read_bytes()

    def collect(service):
        result = subprocess.run(
            ["docker", "exec", "-i", ids[service], "python", "-I", "-B", "-", service],
            input=reader, capture_output=True, timeout=60,
        )
        if result.returncode:
            raise AuditError(f"could not read {service} evidence")
        return service, json.loads(result.stdout)

    with ThreadPoolExecutor(max_workers=2) as pool:
        evidence = dict(pool.map(collect, SERVICES))
        # The services have no shared SQLite transaction. Recheck every source
        # after the last read, including votes arriving after finality.
        for service, current in pool.map(collect, SERVICES):
            if current != evidence[service]:
                raise AuditError(f"{service} changed during collection, retry on a quiet stack")
    if containers(project) != ids:
        raise AuditError("stack changed during collection")
    return evidence


def verify(evidence):
    return subprocess.run(
        ["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none",
         "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
         "-v", str(ROOT / "protocol") + ":/work/protocol:ro",
         "-v", str(AUDIT) + ":/work/audit:ro", "-e", "PYTHONPATH=/work/protocol",
         "-w", "/work/audit", IMAGE, "python", "-B", "verify.py"],
        input=json.dumps(evidence).encode(), timeout=180,
    ).returncode


def main():
    started = time.monotonic()
    try:
        return verify(snapshot(os.environ.get("WWAA_RUN_PROJECT", "")))
    except AuditError as exc:
        print(f"Act 1 audit failed – {exc}", file=sys.stderr)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Act 1 audit failed – Docker or snapshot error ({type(exc).__name__})", file=sys.stderr)
    finally:
        print(f"Act 1 audit wall time {time.monotonic() - started:.2f} s including collection and verification")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
