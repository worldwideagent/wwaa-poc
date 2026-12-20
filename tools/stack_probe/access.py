# ruff: noqa: UP006, UP031, UP035, UP045
"""The only operations the runtime probes may perform on a stack."""
from __future__ import annotations

import json
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"


class AccessError(RuntimeError):
    """A stack operation failed or was refused by the project-label guard."""


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class HTTPResult:
    status: int
    headers: Dict[str, str]
    body: str


class StackAccess(ABC):
    """Minimal stack interface; implementations must enforce project scoping."""

    @abstractmethod
    def list_containers(self) -> List[Dict]:
        """Return inspection documents for containers in the manifest project."""

    @abstractmethod
    def inspect_container(self, name: str) -> Dict:
        """Inspect one container after proving its compose project label."""

    @abstractmethod
    def inspect_network(self, name: str) -> Dict:
        """Inspect one network after proving its compose project label."""

    @abstractmethod
    def inspect_volume(self, name: str) -> Dict:
        """Inspect one volume after proving its compose project label."""

    @abstractmethod
    def exec_python(
        self,
        container: str,
        source: str,
        stdin_text: Optional[str] = None,
        timeout: float = 5.0,
    ) -> ExecResult:
        """Run ``python -c source`` with stdin in a labelled running container."""

    @abstractmethod
    def container_logs(self, container: str) -> List[str]:
        """Read log lines from a labelled container without following the log."""

    @abstractmethod
    def fetch_url(
        self,
        port: int,
        path: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        timeout: float = 5.0,
    ) -> HTTPResult:
        """Fetch one URL on 127.0.0.1 without following redirects."""


class DockerAccess(StackAccess):
    """Docker CLI implementation with one project-label verification choke point."""

    def __init__(self, project: str):
        if not project or any(char.isspace() for char in project):
            raise ValueError("a non-empty compose project name is required")
        self.project = project
        self._inspections: Dict[Tuple[str, str], Dict] = {}

    def _docker(
        self,
        args: List[str],
        resource: Optional[Tuple[str, str]] = None,
        stdin_text: Optional[str] = None,
        timeout: Optional[float] = None,
        _label_check: bool = False,
    ) -> subprocess.CompletedProcess:
        if resource is not None and not _label_check:
            kind, name = resource
            self._verify_label(kind, name)
        try:
            return subprocess.run(
                ["docker"] + args,
                input=stdin_text,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AccessError("docker command failed: %s" % type(exc).__name__) from exc

    @staticmethod
    def _completed_text(result: subprocess.CompletedProcess) -> str:
        return (result.stderr or result.stdout or "docker command failed").strip()

    def _verify_label(self, kind: str, name: str) -> Dict:
        key = (kind, name)
        if key in self._inspections:
            return self._inspections[key]
        if kind not in ("container", "network", "volume"):
            raise AccessError("unknown Docker resource kind %r" % kind)
        result = self._docker(
            ["inspect", "--type", kind, name],
            _label_check=True,
            timeout=10.0,
        )
        if result.returncode != 0:
            raise AccessError("cannot inspect %s %s: %s" % (kind, name, self._completed_text(result)))
        try:
            document = json.loads(result.stdout)[0]
        except (ValueError, IndexError, TypeError) as exc:
            raise AccessError("invalid Docker inspection for %s %s" % (kind, name)) from exc
        if kind == "container":
            labels = (document.get("Config") or {}).get("Labels") or {}
        else:
            labels = document.get("Labels") or {}
        if labels.get(PROJECT_LABEL) != self.project:
            raise AccessError("refused %s %s: compose project label is not %s" % (kind, name, self.project))
        self._inspections[key] = document
        return document

    def list_containers(self) -> List[Dict]:
        result = self._docker(
            [
                "ps",
                "-aq",
                "--no-trunc",
                "--filter",
                "label=%s=%s" % (PROJECT_LABEL, self.project),
            ],
            timeout=15.0,
        )
        if result.returncode != 0:
            raise AccessError("cannot list project containers: %s" % self._completed_text(result))
        documents = []
        for container_id in result.stdout.split():
            try:
                documents.append(self._verify_label("container", container_id))
            except AccessError:
                continue
        return documents

    def inspect_container(self, name: str) -> Dict:
        return self._verify_label("container", name)

    def inspect_network(self, name: str) -> Dict:
        return self._verify_label("network", name)

    def inspect_volume(self, name: str) -> Dict:
        return self._verify_label("volume", name)

    @staticmethod
    def _service(document: Dict) -> str:
        labels = (document.get("Config") or {}).get("Labels") or {}
        service = labels.get(SERVICE_LABEL)
        if not service:
            raise AccessError("project container has no compose service label")
        return str(service)

    def exec_python(
        self,
        container: str,
        source: str,
        stdin_text: Optional[str] = None,
        timeout: float = 5.0,
    ) -> ExecResult:
        document = self._verify_label("container", container)
        if (document.get("State") or {}).get("Status") != "running":
            raise AccessError("refused exec in non-running container %s" % self._service(document))
        actual_name = str(document.get("Name") or "").lstrip("/")
        if not actual_name:
            raise AccessError("project container has no Docker name")
        result = self._docker(
            ["exec", "-i", actual_name, "python", "-c", source],
            resource=("container", container),
            stdin_text=stdin_text,
            # Docker Desktop may spend several seconds starting Python when
            # the package tests are running. This allowance covers the CLI
            # and interpreter only. The snippets retain their socket deadlines.
            timeout=timeout + 30.0,
        )
        return ExecResult(result.returncode, result.stdout or "", result.stderr or "")

    def container_logs(self, container: str) -> List[str]:
        self._verify_label("container", container)
        result = self._docker(
            ["logs", "--tail", "10000", container],
            resource=("container", container),
            timeout=15.0,
        )
        if result.returncode != 0:
            raise AccessError("cannot read logs for %s: %s" % (container, self._completed_text(result)))
        return (result.stdout or "").splitlines()

    def fetch_url(
        self,
        port: int,
        path: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        timeout: float = 5.0,
    ) -> HTTPResult:
        return host_fetch(port, path, method, headers, body, timeout)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def host_fetch(
    port: int,
    path: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
    timeout: float = 5.0,
) -> HTTPResult:
    """Bounded loopback HTTP helper shared by DockerAccess and tests."""
    parsed = urllib.parse.urlsplit(path)
    if parsed.scheme or parsed.netloc:
        raise AccessError("fetch_url path must be origin-relative")
    if not path.startswith("/"):
        path = "/" + path
    url = "http://127.0.0.1:%d%s" % (int(port), path)
    data = body.encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(4 * 1024 * 1024 + 1)
            if len(raw) > 4 * 1024 * 1024:
                raise AccessError("HTTP response exceeded 4 MiB")
            return HTTPResult(
                response.status,
                {key.lower(): value for key, value in response.headers.items()},
                raw.decode("utf-8", "replace"),
            )
    except urllib.error.HTTPError as exc:
        raw = exc.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise AccessError("HTTP error response exceeded 4 MiB") from exc
        return HTTPResult(
            exc.code,
            {key.lower(): value for key, value in exc.headers.items()},
            raw.decode("utf-8", "replace"),
        )
