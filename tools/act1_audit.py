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
STORY_SOURCES = ("ledger-sequencer", "validator-1", "validator-2", "validator-3", "sam-node", "nomad-node")
RETIRED = frozenset(("sam-node", "sam-signer", "wwaaa-client-app"))


class AuditError(Exception):
    """Only fixed diagnostic text (never service output) may be displayed."""


def containers(project, *, story=False):
    if project != "wwaa-poc" and not re.fullmatch(r"wwaa-act1-[a-z][a-z0-9-]{0,23}-[a-f0-9]{12}", project):
        raise AuditError("WWAA_RUN_PROJECT must name a running WWAA project")
    services = set(STORY_SOURCES) | RETIRED if story else SERVICES
    result = subprocess.run(
        ["docker", "ps", "--no-trunc", *(["--all"] if story else []),
         "--filter", "label=com.docker.compose.project=" + project,
         "--format", '{{.ID}} {{.Label "com.docker.compose.service"}}' + (' {{.State}}' if story else '')],
        capture_output=True, text=True, timeout=15, check=True,
    )
    ids = {}
    for line in result.stdout.splitlines():
        container_id, _, service = line.partition(" ")
        if story:
            service, _, state = service.partition(" ")
            if service in services and state != ("exited" if service in RETIRED else "running"):
                raise AuditError(f"unexpected container state for {service}")
        if service in services:
            if service in ids or not re.fullmatch("[a-f0-9]{64}", container_id):
                raise AuditError(f"ambiguous container for {service}")
            ids[service] = container_id
    for service in services:
        if service not in ids:
            raise AuditError(f"{service} is missing from the running project")
    return ids


def stopped_reader(project, container_id):
    """Expose only the old node's data, never its token or signer socket."""
    target = "/var/lib/wwaa/data"
    volume = project + "_sam-node-data"
    description = subprocess.run(
        ["docker", "inspect", "--format",
         '{{.State.Status}} {{.State.ExitCode}} {{range .Mounts}}{{if eq .Destination "/var/lib/wwaa/data"}}'
         '{{.Type}} {{.Name}}{{end}}{{end}}', container_id],
        capture_output=True, text=True, timeout=15, check=True,
    )
    if description.stdout.strip() != "exited 0 volume " + volume:
        raise AuditError("expected the cleanly retired node and its original data volume")
    return [
        "docker", "run", "--rm", "-i", "--pull", "never", "--network", "none", "--read-only",
        "--tmpfs", "/tmp:mode=1777", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", "10002:10002", "--mount", f"type=volume,src={volume},dst={target},readonly,volume-nocopy",
        IMAGE,
    ]


def snapshot(project, *, story=False):
    def selected():
        return containers(project, story=True) if story else containers(project)

    ids = selected()
    reader = (AUDIT / "collect.py").read_bytes()
    services = STORY_SOURCES if story else SERVICES

    def collect(service):
        command = (stopped_reader(project, ids[service]) if story and service == "sam-node"
                   else ["docker", "exec", "-i", ids[service]])
        result = subprocess.run(
            [*command, "python", "-I", "-B", "-", service, *(["--story"] if story else [])],
            input=reader, capture_output=True, timeout=60,
        )
        if result.returncode:
            raise AuditError(f"could not read {service} evidence")
        return service, json.loads(result.stdout)

    with ThreadPoolExecutor(max_workers=2) as pool:
        evidence = dict(pool.map(collect, services))
        # The services have no shared SQLite transaction. Recheck every source
        # after the last read, including votes arriving after finality.
        for service, current in pool.map(collect, services):
            if current != evidence[service]:
                raise AuditError(f"{service} changed during collection, retry on a quiet stack")
    if selected() != ids:
        raise AuditError("stack changed during collection")
    return evidence


def verify(evidence, *, story=False):
    extra = []
    work = "/work/audit"
    if story:
        work = "/work/tests/protocol/act1_audit"
        extra = [
            "-v", str(AUDIT.parent / "story_audit") + ":/work/tests/protocol/story_audit:ro",
            "-v", str(ROOT / "tests/fixtures/contract/golden_numbers.json")
            + ":/work/tests/fixtures/contract/golden_numbers.json:ro",
        ]
    return subprocess.run(
        ["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none",
         "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
         "-v", str(ROOT / "protocol") + ":/work/protocol:ro",
         "-v", str(AUDIT) + ":" + work + ":ro", *extra, "-e", "PYTHONPATH=/work/protocol",
         "-w", "/work" if story else work, IMAGE, "python", "-B",
         *(["-m", "tests.protocol.story_audit.verify"] if story else ["verify.py"])],
        input=json.dumps(evidence).encode(), timeout=360 if story else 180,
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
