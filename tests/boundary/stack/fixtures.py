# ruff: noqa: UP006, UP031, UP035, UP045
"""Clean recorded stack built from the committed topology and contracts."""
from __future__ import annotations

import copy
import json
import re
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from tests.boundary.stack.fake import PROJECT_LABEL, SERVICE_LABEL, FakeAccess
from tools.stack_probe.access import HTTPResult
from tools.stack_probe.contracts import load_snapshots, routes
from tools.stack_probe.core import StackProbeOptions, app_pairs, listener_port, signer_pairs
from tools.stack_probe.registry import PROBES

ROOT = Path(__file__).resolve().parents[3]
APPROVAL_DIGEST = "s512:" + "a" * 128
APPROVAL_CODE = "approval-secret"
CSP = "default-src 'self'; script-src 'none'; frame-ancestors 'none'"
SECURE_HEADERS = {
    "content-security-policy": CSP,
    "x-frame-options": "DENY",
    "content-type": "text/html; charset=utf-8",
}
INSPECTOR_HEADERS = {
    "content-security-policy": "default-src 'none'; script-src 'self'; frame-ancestors 'none'",
    "x-frame-options": "DENY",
    "content-type": "text/html; charset=utf-8",
}
HTMX_PATH = "/static/vendor/htmx.min.js"
HTMX_BODY = "/* vendored htmx */"
# Recorded sha384 of HTMX_BODY. The clean inspector page has to satisfy the rule-11 asset check.
HTMX_INTEGRITY = "sha384-/W8kUj8gKvrCUoypGRpAvQ5O8nM3zuWJJynMZy+r7gM7ORL2KsCRQYXdqhcIsosf"


def load_manifest() -> Dict:
    with (ROOT / "deploy" / "services.manifest.json").open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _resolve(value: str, hooks: bool) -> str:
    match = re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::-([^}]*))?\}", value)
    if match and value.startswith("${WWAA_DEMO_HOOKS"):
        return "1" if hooks else "0"
    if match:
        return match.group(1) or ""
    return value


def _container(manifest: Dict, name: str, hooks: bool) -> Dict:
    service = manifest["services"][name]
    project = manifest["project"]
    prefix = manifest["prefix"]["default"]
    labels = {PROJECT_LABEL: project, SERVICE_LABEL: name}
    networks = {}
    for item in service.get("endpoints") or []:
        actual = "%s_%s" % (project, item["network"])
        networks[actual] = {
            "IPAddress": "%s.%d" % (prefix, item["octet"]),
            "Aliases": [name] + list(item.get("aliases") or []),
        }
    # Docker always reports one builtin null-driver endpoint for network_mode none.
    if service.get("network_mode") == "none":
        networks = {"none": {"NetworkID": "id-none", "IPAddress": "", "Aliases": None}}
    mounts = []
    for mount in service.get("volume_mounts") or []:
        volume = mount["volume"]
        mounts.append({
            "Type": "volume",
            "Name": "%s_%s" % (project, volume),
            "Source": "/var/lib/docker/volumes/%s_%s/_data" % (project, volume),
            "Destination": mount["path"],
            "RW": mount["access"] == "rw",
        })
    env = ["%s=%s" % (key, _resolve(str(value), hooks)) for key, value in (service.get("environment") or {}).items()]
    if any(listener.get("name") == "hooks" for item in service.get("endpoints") or [] for listener in item.get("listeners") or []):
        env.append("WWAA_DEMO_HOOKS=%s" % ("1" if hooks else "0"))
    if name == "ledger-sequencer":
        env.append("WWAA_HOOKS_TOKEN=hooks-secret")
    ports = {}
    if name == "edge-proxy":
        for item in manifest["published_ports"]:
            port = str(item["default"])
            ports["%s/tcp" % port] = [{"HostIp": item["host_ip"], "HostPort": port}]
    running = not service.get("oneshot")
    return {
        "Id": "id-" + name,
        "Name": "/%s-%s-1" % (project, name),
        "Config": {
            "Labels": labels,
            "User": "%d:%d" % (service["uid"], service["gid"]),
            "Env": sorted(env),
        },
        "State": {"Status": "running" if running else "exited", "ExitCode": 0},
        "HostConfig": {
            "NetworkMode": "none" if service.get("network_mode") == "none" else next(iter(networks), "none"),
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "CapAdd": list(service.get("cap_add") or []) or None,
            "SecurityOpt": ["no-new-privileges:true"],
            "Memory": int(service["mem_limit"][:-1]) * 1024 * 1024,
            "PidsLimit": service["pids_limit"],
            "Privileged": False,
        },
        "NetworkSettings": {"Networks": networks, "Ports": ports},
        "Mounts": mounts,
    }


def _page_headers(backend: str) -> Dict[str, str]:
    if backend == "inspector":
        return dict(INSPECTOR_HEADERS)
    if backend == "owner-console":
        return dict(SECURE_HEADERS)
    return {"content-type": "text/html"}


def _http(status: int, body: object = "", headers: Optional[Dict[str, str]] = None) -> Dict:
    text = body if isinstance(body, str) else json.dumps(body, sort_keys=True)
    return {"status": status, "headers": headers or {"content-type": "application/json"}, "body": text, "too_large": False}


class FakeStack:
    def __init__(self, hooks: bool = False):
        self.manifest = load_manifest()
        self.hooks = hooks
        self.options = StackProbeOptions(snapshots=load_snapshots(), environment={})
        self.containers = [
            _container(self.manifest, name, hooks)
            for name, service in self.manifest["services"].items()
            if not service.get("profile")
        ]
        labels = {PROJECT_LABEL: self.manifest["project"]}
        self.networks = {
            "%s_%s" % (self.manifest["project"], name): {
                "Name": "%s_%s" % (self.manifest["project"], name),
                "Labels": dict(labels),
                "Internal": bool(network["internal"]),
            }
            for name, network in self.manifest["networks"].items()
        }
        self.volumes = {
            "%s_%s" % (self.manifest["project"], name): {
                "Name": "%s_%s" % (self.manifest["project"], name),
                "Labels": dict(labels),
            }
            for name in self.manifest["volumes"]
        }
        self.access = FakeAccess(self.manifest["project"], self.containers, self.networks, self.volumes)
        self.access.exec_callback = self._exec
        self.tokens = {app: "secret-token-" + runtime for _volume, runtime, _node, app in app_pairs(self.manifest)}
        self.auth_overrides: Dict[Tuple[str, str], int] = {}
        self.open_cells = set()
        self.dns_cells = set()
        self.default_routes = {"edge-proxy"}
        self.runner_token_files: List[str] = []
        self.runner_nodes: List[str] = []
        self.node_documents: Dict[Tuple[str, str], Dict] = {}
        self.flows: Dict[str, Dict] = {}
        self.audits: Dict[str, List[Dict]] = {}
        self.journal: List[Dict] = []
        self.checkpoint_id = 0
        self.console_accept_cases = set()
        self.console_disabled_guards = set()
        self.console_resolve_on_accept = False
        self.console_posts = []
        self.http_override = None
        self._build_reachability()
        self._build_protocol_responses()
        self._build_pages()

    @property
    def ports(self) -> Dict[str, int]:
        return {item["backend"]: int(item["default"]) for item in self.manifest["published_ports"]}

    def document(self, service: str) -> Dict:
        return next(document for document in self.containers if document["Config"]["Labels"][SERVICE_LABEL] == service)

    def add_container(self, service: str, project: Optional[str] = None) -> Dict:
        base = copy.deepcopy(self.document("sam-node"))
        base["Id"] = "id-" + service
        base["Name"] = "/%s-%s-1" % (project or self.manifest["project"], service)
        base["Config"]["Labels"][SERVICE_LABEL] = service
        base["Config"]["Labels"][PROJECT_LABEL] = project or self.manifest["project"]
        self.containers.append(base)
        return base

    def add_profile(self, service: str) -> Dict:
        document = _container(self.manifest, service, self.hooks)
        self.containers.append(document)
        if service == "ollama-gateway":
            self.default_routes.add(service)
        self._build_reachability()
        return document

    def _name_addresses(self, source: str, host: str) -> List[str]:
        """One IPv4 address for host, on the first shared network name.

        Docker's embedded DNS answers with the target address on only one
        shared network. hooks sorts before mesh, harness before ui-control.
        """
        services = self.manifest["services"]
        source_networks = {
            item["network"] for item in (services.get(source) or {}).get("endpoints") or []
        }
        running = {
            document["Config"]["Labels"][SERVICE_LABEL]
            for document in self.containers
            if document["State"]["Status"] == "running"
        }
        prefix = self.manifest["prefix"]["default"]
        matches = []
        for name, service in services.items():
            if name not in running:
                continue
            for item in service.get("endpoints") or []:
                if item.get("network") not in source_networks:
                    continue
                if host != name and host not in (item.get("aliases") or []):
                    continue
                matches.append((item["network"], "%s.%d" % (prefix, int(item["octet"]))))
        if not matches:
            return []
        matches.sort()
        return [matches[0][1]]

    def _build_reachability(self) -> None:
        services = self.manifest["services"]
        running = {document["Config"]["Labels"][SERVICE_LABEL] for document in self.containers if document["State"]["Status"] == "running"}
        for source in running:
            source_networks = {item["network"] for item in services[source].get("endpoints") or []}
            for item in services[source].get("endpoints") or []:
                for host in [source] + list(item.get("aliases") or []):
                    self.dns_cells.add((source, host))
                for listener in item.get("listeners") or []:
                    port = listener_port(listener, self.options)
                    address = "%s.%d" % (self.manifest["prefix"]["default"], item["octet"])
                    self.open_cells.add((source, address, port))
            for target in running:
                if source == target:
                    continue
                for item in services[target].get("endpoints") or []:
                    names = [target] + list(item.get("aliases") or [])
                    # Docker DNS is not per port: a shared network answers the name.
                    if item["network"] in source_networks:
                        for host in names:
                            self.dns_cells.add((source, host))
                    for listener in item.get("listeners") or []:
                        port = listener_port(listener, self.options)
                        if item["network"] in source_networks:
                            address = "%s.%d" % (self.manifest["prefix"]["default"], item["octet"])
                            self.open_cells.add((source, address, port))

    def _build_protocol_responses(self) -> None:
        fixture_path = ROOT / "tests" / "boundary" / "stack" / "signer_audit.fixture.json"
        recorded = json.loads(fixture_path.read_text(encoding="utf-8"))
        for index, (signer, node) in enumerate(signer_pairs(self.manifest), 1):
            self.audits[signer] = copy.deepcopy(recorded["audits"][signer])
            allow_digest = self.audits[signer][0]["action_intent_digest"]
            deny_digest = "s512:" + ("%x" % (index + 10)) * 128
            self.flows[node] = {
                "node_id": node,
                "entries": [
                    {
                        "operation_id": "op-allow-" + node,
                        "decision": "ALLOW",
                        "action_intent_digest": allow_digest,
                        "stage": "CONFIRMED",
                        "sub_state": None,
                        "reason_codes": [],
                        "signer_invoked": True,
                    },
                    {
                        "operation_id": "op-deny-" + node,
                        "decision": "DENY",
                        "action_intent_digest": deny_digest,
                        "stage": "DENIED",
                        "sub_state": None,
                        "reason_codes": [],
                        "signer_invoked": False,
                    },
                ],
            }
        for _volume, _runtime, _node, app in app_pairs(self.manifest):
            self.node_documents[(app, "/agent/v1/balances")] = {
                "balances": [{"live_display": "400.000000 KNC", "live": "400000000"}]
            }

    def _build_pages(self) -> None:
        for item in self.manifest["published_ports"]:
            backend = item["backend"]
            port = int(item["default"])
            headers = _page_headers(backend)
            if backend == "owner-console":
                body = '<html><a href="/approve/%s">Approval</a></html>' % APPROVAL_DIGEST
            elif backend == "inspector":
                banner = '<div data-wwaa-demo-hooks="on">Demo hooks enabled</div>' if self.hooks else ""
                body = (
                    '<html><meta name="htmx-config" content=\'{"includeIndicatorStyles":false}\'>'
                    '<script src="%s" integrity="%s" defer></script>%s</html>'
                ) % (HTMX_PATH, HTMX_INTEGRITY, banner)
            elif any(backend == pair[3] for pair in app_pairs(self.manifest)):
                body = (
                    '<html><span data-wwaa-amount="400.000000 KNC" data-wwaa-node-route="GET /agent/v1/balances" '
                    'data-wwaa-node-pointer="/balances/0/live_display">400.000000 KNC</span></html>'
                )
            else:
                body = "<html><main>ok</main></html>"
            self.access.pages.setdefault(port, {})["/"] = (200, headers, body)
        owner_port = self.ports["owner-console"]
        form = (
            '<html><code id="approval-code-display"><bdi>%s</bdi></code>'
            '<form method="post" action="/approve/%s">'
            '<input type="hidden" name="csrf_token" value="csrf-secret">'
            '<input type="hidden" name="decision" value="approve">'
            '<input id="approval_code" name="approval_code" type="text" autocomplete="off">'
            '</form>'
            '<form method="post" action="/approve/%s">'
            '<input type="hidden" name="csrf_token" value="csrf-secret">'
            '<input type="hidden" name="decision" value="decline">'
            '</form></html>'
        ) % (APPROVAL_CODE, APPROVAL_DIGEST, APPROVAL_DIGEST)
        self.access.pages[owner_port]["/approve/" + APPROVAL_DIGEST] = (200, dict(SECURE_HEADERS), form)
        self.access.pages[owner_port][("ANY", "/approve/" + APPROVAL_DIGEST)] = self._owner_post
        inspector_port = self.ports["inspector"]
        self.access.pages[inspector_port][HTMX_PATH] = (
            200, dict(INSPECTOR_HEADERS, **{"content-type": "application/javascript"}), HTMX_BODY
        )
        for path in routes(self.options.snapshots["inspect"], "get"):
            self.access.pages[inspector_port][("ANY", path)] = lambda method, headers, body: HTTPResult(
                200 if method == "GET" else 405, {}, "ok" if method == "GET" else "method not allowed"
            )

    def page(self, backend: str, path: str, body: str, headers: Optional[Dict[str, str]] = None) -> None:
        self.access.pages[self.ports[backend]][path] = (200, headers or _page_headers(backend), body)

    def _owner_post(self, method: str, headers: Dict[str, str], body: Optional[str]) -> HTTPResult:
        if method != "POST":
            return HTTPResult(405, {}, "method not allowed")
        lower = {key.lower(): value for key, value in headers.items()}
        fields = urllib.parse.parse_qs(body or "", keep_blank_values=True)
        origin = lower.get("origin")
        origin_text = (origin or "").strip().lower()
        code_values = fields.get("approval_code") or []
        code = code_values[-1] if code_values else ""
        csrf_values = fields.get("csrf_token") or []
        csrf = csrf_values[-1] if csrf_values else ""
        if origin is None:
            case = "missing-origin"
        elif origin_text == "null":
            case = "null-origin"
        elif origin.startswith("http://foreign"):
            case = "foreign-origin"
        elif not csrf:
            case = "missing-csrf"
        elif not code:
            case = "missing-approval-code"
        elif code != APPROVAL_CODE:
            case = "wrong-approval-code"
        else:
            case = "valid"
        flat = {key: (values[-1] if values else "") for key, values in fields.items()}
        self.console_posts.append({"case": case, "headers": dict(headers), "fields": flat})
        refused = set()
        if origin is None or origin_text == "null" or (origin or "").startswith("http://foreign"):
            refused.add("origin")
        if not csrf:
            refused.add("csrf")
        if code != APPROVAL_CODE:
            refused.add("approval-code")
        # A disabled guard no longer refuses. The code guard still applies when
        # Origin or CSRF is the broken one, so an empty code cannot hide that.
        enabled_failed = {name for name in refused if name not in self.console_disabled_guards}
        forced = case in self.console_accept_cases
        if forced:
            self.checkpoint_id += 1
        if (forced or not enabled_failed) and self.console_resolve_on_accept:
            self._clear_approval_forms()
        if forced or not enabled_failed:
            return HTTPResult(200, {}, "accepted")
        return HTTPResult(403, {}, "refused")

    def _clear_approval_forms(self) -> None:
        pages = self.access.pages[self.ports["owner-console"]]
        for key, value in list(pages.items()):
            if isinstance(key, str) and key.startswith("/approve/") and isinstance(value, tuple):
                pages[key] = (200, value[1], "<html><p>Already resolved.</p></html>")

    def _exec(self, service: str, probe: str, payload: Dict) -> Dict:
        if probe == "net":
            if "checks" in payload:
                return {"results": [
                    {"check": check, "answer": self._exec(service, probe, check)}
                    for check in payload["checks"]
                ]}
            host = payload["host"]
            port = int(payload["port"])
            lookup = payload.get("lookup", True)
            # One address, on the lexicographically first shared network, as Docker 29.2.1 does.
            addresses = self._name_addresses(service, host) if lookup else []
            tcp = (service, host, port) in self.open_cells or any(
                (service, address, port) in self.open_cells for address in addresses
            )
            return {
                "dns": (service, host) in self.dns_cells if lookup else None,
                "tcp": tcp,
                "addresses": addresses,
                "dns_error": None,
                "tcp_error": None,
            }
        if probe == "routes":
            routes_out = [{"interface": "eth0", "gateway": "00000000"}] if service in self.default_routes else []
            return {"default_routes": routes_out}
        if probe == "token-read":
            token = self.tokens.get(service)
            return {"available": bool(token), "token": token or ""}
        if probe == "env-read":
            if payload.get("name") == "WWAA_HOOKS_TOKEN" and service == "ledger-sequencer" and self.hooks:
                return {"available": True, "value": "hooks-secret"}
            return {"available": False, "value": ""}
        if probe == "runner-isolation":
            return {"token_files": self.runner_token_files, "resolved_nodes": self.runner_nodes}
        if probe == "audit":
            return {"entries": self.audits.get(service, []), "error": None, "path": "/var/lib/wwaa/keys/audit.jsonl"}
        if probe == "http":
            return self._container_http(service, payload)
        raise AssertionError("unrecorded exec %s %s" % (service, probe))

    def _container_http(self, service: str, payload: Dict) -> Dict:
        if self.http_override is not None:
            overridden = self.http_override(service, payload)
            if overridden is not None:
                return overridden
        parsed = urllib.parse.urlsplit(payload["url"])
        host = parsed.hostname or ""
        path = parsed.path + (("?" + parsed.query) if parsed.query else "")
        token = self.tokens.get(service, "") if payload.get("token_file") else payload.get("token_stdin")
        if path == "/agent/v1/health":
            if payload.get("token_file"):
                kind = "own"
            elif not token:
                kind = "anonymous"
            elif token == "boundary-probe-wrong-token":
                kind = "wrong"
            else:
                kind = "foreign"
            expected = self.tokens.get(service)
            status = 200 if token and token == expected else 401
            status = self.auth_overrides.get((service, kind), status)
            return _http(status, {"status": "ok"} if status == 200 else {"error": "unauthorized"})
        if parsed.path == "/inspect/v1/flow":
            return _http(200, self.flows[host])
        if path == "/ledger/v1/checkpoints/latest":
            return _http(200, {"body_digest": "checkpoint-%d" % self.checkpoint_id, "sequence": str(self.checkpoint_id)})
        if path.startswith("/ledger/v1/journal"):
            return _http(200, {"entries": self.journal, "has_more": False, "sum_zero_verified": True})
        if path.startswith("/agent/v1/"):
            document = self.node_documents.get((service, path))
            return _http(200 if document is not None else 404, document or {"error": "not found"})
        if path.startswith("/demo/v1/"):
            if not self.hooks:
                return _http(0, "")
            if token != "hooks-secret":
                return _http(401, {"error": "unauthorized"})
            if path == "/demo/v1/log":
                return _http(200, {"entries": []})
            if path == "/demo/v1/faults":
                body = json.loads(payload.get("body") or "{}")
                return _http(404 if body.get("fault") == "not-a-hook" else 200, {})
            if path == "/demo/v1/clock/advance":
                body = json.loads(payload.get("body") or "{}")
                hours = int(body.get("hours", -1))
                if hours < 1:
                    return _http(400, {"error": "forward only"})
                self.journal.append({"seq": str(len(self.journal) + 1), "transaction": {"op": "CLOCK_ADVANCE"}})
                self.checkpoint_id += 1
                return _http(200, {"hours_advanced": hours})
        return _http(404, {"error": "not found"})


def clean_stack(hooks: bool = False) -> FakeStack:
    return FakeStack(hooks=hooks)


def run_probe(stack: FakeStack, name: str):
    probe = next(item for item in PROBES if item.name == name)
    return probe.function(stack.access, stack.manifest, stack.options)
