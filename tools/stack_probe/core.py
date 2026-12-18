# ruff: noqa: UP006, UP031, UP035, UP045
"""Shared result, redaction, manifest, and exec helpers."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from tools.stack_probe.access import AccessError, ExecResult, StackAccess

PASS = "PASS"
FAIL = "FAIL"
NOT_RUN = "NOT_RUN"


@dataclass(frozen=True)
class Result:
    rule: int
    name: str
    status: str
    detail: str

    def as_dict(self) -> Dict:
        return {"rule": self.rule, "name": self.name, "status": self.status, "detail": self.detail}


class Redactor:
    """Secrets are registered before any value derived from them can be reported."""

    def __init__(self) -> None:
        self._secrets: List[str] = []

    def add(self, value: Optional[str]) -> None:
        if value and value not in self._secrets:
            self._secrets.append(value)
            self._secrets.sort(key=len, reverse=True)

    def clean(self, value: object) -> str:
        text = str(value)
        for secret in self._secrets:
            text = text.replace(secret, "[REDACTED]")
        return text


@dataclass
class StackProbeOptions:
    redactor: Redactor = field(default_factory=Redactor)
    snapshots: Dict[str, Dict] = field(default_factory=dict)
    egress_connect: bool = False
    seed_approval: bool = False
    environment: Dict[str, str] = field(default_factory=dict)


def outcome(rule: int, name: str, status: str, detail: object, options: StackProbeOptions) -> Result:
    return Result(rule, name, status, options.redactor.clean(detail))


def failures(rule: int, name: str, problems: Sequence[str], clean: str, options: StackProbeOptions) -> Result:
    if problems:
        shown = list(problems[:30])
        if len(problems) > 30:
            shown.append("... (+%d more, %d total)" % (len(problems) - 30, len(problems)))
        return outcome(rule, name, FAIL, "; ".join(shown), options)
    return outcome(rule, name, PASS, clean, options)


def service_name(document: Dict) -> str:
    labels = (document.get("Config") or {}).get("Labels") or {}
    return str(labels.get("com.docker.compose.service") or "")


def container_name(document: Dict) -> str:
    return str(document.get("Name") or "").lstrip("/")


def running_containers(access: StackAccess) -> Dict[str, Dict]:
    found = {}
    for document in access.list_containers():
        name = service_name(document)
        if name and (document.get("State") or {}).get("Status") == "running":
            found[name] = document
    return found


def declared_running(manifest: Dict) -> List[str]:
    return [
        name
        for name, service in (manifest.get("services") or {}).items()
        if not service.get("oneshot") and not service.get("profile")
    ]


def project_resource(manifest: Dict, name: str) -> str:
    return "%s_%s" % (manifest["project"], name)


def expected_networks(service: Dict) -> List[str]:
    return sorted(endpoint["network"] for endpoint in service.get("endpoints") or [])


def actual_networks(document: Dict) -> Dict[str, Dict]:
    """Networks the container has joined.

    Docker always reports one builtin null-driver endpoint named ``none`` when
    ``HostConfig.NetworkMode`` is ``none``. That endpoint means no network, so
    it is omitted. Any other key is a real attachment and still fails a
    no-network service. The filter does not apply to any other network mode,
    so a networked service that also carries a ``none`` key still fails.
    """
    networks = dict(((document.get("NetworkSettings") or {}).get("Networks") or {}))
    if (document.get("HostConfig") or {}).get("NetworkMode") == "none":
        networks.pop("none", None)
    return networks


def endpoint(service: Dict, network: str) -> Optional[Dict]:
    for item in service.get("endpoints") or []:
        if item.get("network") == network:
            return item
    return None


def listener_port(listener: Dict, options: Optional[StackProbeOptions] = None) -> int:
    if "port" in listener:
        return int(listener["port"])
    environment = options.environment if options is not None else os.environ
    return int(environment.get(listener["port_env"]) or listener["default"])


def published_ports(manifest: Dict, options: StackProbeOptions) -> Dict[str, int]:
    return {
        item["backend"]: int(options.environment.get(item["env"]) or item["default"])
        for item in manifest.get("published_ports") or []
    }


def prefix(manifest: Dict, options: Optional[StackProbeOptions] = None) -> str:
    environment = options.environment if options is not None else os.environ
    variable = (manifest.get("prefix") or {}).get("env", "")
    return environment.get(variable) or manifest["prefix"]["default"]


def endpoint_address(manifest: Dict, item: Dict, options: Optional[StackProbeOptions] = None) -> str:
    return "%s.%d" % (prefix(manifest, options), int(item["octet"]))


def app_pairs(manifest: Dict) -> List[Tuple[str, str, str, str]]:
    """Return (token volume, runtime, node, app) from declared token mounts."""
    pairs = []
    for volume_name, volume in (manifest.get("volumes") or {}).items():
        if volume.get("kind") != "token":
            continue
        node = volume["holder"]
        readers = volume.get("readers") or []
        if len(readers) != 1:
            continue
        runtime = node[:-5] if node.endswith("-node") else node
        pairs.append((volume_name, runtime, node, readers[0]))
    return sorted(pairs)


def signer_pairs(manifest: Dict) -> List[Tuple[str, str]]:
    """Pair each isolated signer with the node reading its declared socket volume."""
    pairs = []
    volumes = manifest.get("volumes") or {}
    for service_name, service in (manifest.get("services") or {}).items():
        if service.get("module") != "wwaa_services.isolated_signer":
            continue
        for mount in service.get("volume_mounts") or []:
            volume = volumes.get(mount["volume"]) or {}
            if volume.get("kind") == "socket" and len(volume.get("readers") or []) == 1:
                pairs.append((service_name, volume["readers"][0]))
                break
    return sorted(pairs)


def environment(document: Dict) -> Dict[str, str]:
    values = {}
    for item in (document.get("Config") or {}).get("Env") or []:
        if "=" in item:
            key, value = item.split("=", 1)
            values[key] = value
    return values


def parse_json_exec(result: ExecResult) -> Tuple[Optional[object], Optional[str]]:
    if result.exit_code != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "exec exit %d" % result.exit_code
        return None, detail
    try:
        return json.loads(result.stdout), None
    except ValueError:
        return None, "snippet returned invalid JSON"


def exec_json(
    access: StackAccess,
    container: str,
    source: str,
    payload: Optional[Dict] = None,
    timeout: float = 8.0,
) -> Tuple[Optional[object], Optional[str]]:
    stdin_text = json.dumps(payload or {}, sort_keys=True) if payload is not None else None
    try:
        result = access.exec_python(container, source, stdin_text=stdin_text, timeout=timeout)
    except AccessError as exc:
        return None, str(exc)
    return parse_json_exec(result)


def memory_bytes(value: object) -> int:
    text = str(value).strip().lower()
    if text.endswith("m"):
        return int(text[:-1]) * 1024 * 1024
    if text.endswith("g"):
        return int(float(text[:-1]) * 1024 * 1024 * 1024)
    return int(text)


def unique(items: Iterable[str]) -> List[str]:
    return sorted(set(items))


def stub_reasons(manifest: Dict, running: Dict) -> List[str]:
    reasons = []
    for name in sorted(running):
        service = (manifest.get("services") or {}).get(name) or {}
        if service.get("stub_reason"):
            reasons.append("%s: %s" % (name, service["stub_reason"]))
    return reasons


def is_stub(manifest: Dict, name: str) -> bool:
    return bool((manifest.get("services") or {}).get(name, {}).get("stub_reason"))
