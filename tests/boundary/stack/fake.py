# ruff: noqa: UP006, UP031, UP035, UP045
"""Recorded StackAccess implementation; no Docker command is ever invoked."""
from __future__ import annotations

import json
from typing import Callable, Dict, List, Optional

from tools.stack_probe.access import AccessError, ExecResult, HTTPResult, StackAccess

PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"


class FakeAccess(StackAccess):
    def __init__(self, project: str, containers: List[Dict], networks: Dict[str, Dict], volumes: Dict[str, Dict]):
        self.project = project
        self.containers = containers
        self.networks = networks
        self.volumes = volumes
        self.pages: Dict[int, Dict[str, object]] = {}
        self.exec_callback: Optional[Callable] = None
        self.exec_calls: List[Dict] = []

    @staticmethod
    def _labels(document: Dict, kind: str = "container") -> Dict:
        if kind == "container":
            return (document.get("Config") or {}).get("Labels") or {}
        return document.get("Labels") or {}

    def _verify(self, document: Dict, kind: str, name: str) -> Dict:
        if self._labels(document, kind).get(PROJECT_LABEL) != self.project:
            raise AccessError("refused %s %s: foreign compose project" % (kind, name))
        return document

    def list_containers(self) -> List[Dict]:
        return [
            document for document in self.containers
            if self._labels(document).get(PROJECT_LABEL) == self.project
        ]

    def inspect_container(self, name: str) -> Dict:
        for document in self.containers:
            actual = str(document.get("Name") or "").lstrip("/")
            service = self._labels(document).get(SERVICE_LABEL)
            if name in (actual, service, document.get("Id")):
                return self._verify(document, "container", name)
        raise AccessError("unknown container %s" % name)

    def inspect_network(self, name: str) -> Dict:
        if name not in self.networks:
            raise AccessError("unknown network %s" % name)
        return self._verify(self.networks[name], "network", name)

    def inspect_volume(self, name: str) -> Dict:
        if name not in self.volumes:
            raise AccessError("unknown volume %s" % name)
        return self._verify(self.volumes[name], "volume", name)

    def exec_python(self, container: str, source: str, stdin_text: Optional[str] = None, timeout: float = 5.0) -> ExecResult:
        document = self.inspect_container(container)
        if (document.get("State") or {}).get("Status") != "running":
            raise AccessError("refused exec in non-running container %s" % container)
        service = self._labels(document)[SERVICE_LABEL]
        probe = source.split("# probe:", 1)[1].splitlines()[0].strip() if "# probe:" in source else "unknown"
        payload = json.loads(stdin_text) if stdin_text else {}
        self.exec_calls.append({"service": service, "probe": probe, "source": source, "stdin": payload})
        if self.exec_callback is None:
            raise AccessError("no recorded exec response for %s %s" % (service, probe))
        answer = self.exec_callback(service, probe, payload)
        if isinstance(answer, ExecResult):
            return answer
        return ExecResult(0, json.dumps(answer, sort_keys=True), "")

    def container_logs(self, container: str) -> List[str]:
        self.inspect_container(container)
        return []

    def fetch_url(
        self,
        port: int,
        path: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        timeout: float = 5.0,
    ) -> HTTPResult:
        routes = self.pages.get(port, {})
        if method != "GET" and ("ANY", path) in routes:
            response = routes[("ANY", path)]
        else:
            response = routes.get(path)
        if response is None:
            return HTTPResult(404, {}, "not found")
        if callable(response):
            return response(method, headers or {}, body)
        if isinstance(response, HTTPResult):
            return response
        status, headers_out, text = response
        return HTTPResult(status, headers_out, text)
