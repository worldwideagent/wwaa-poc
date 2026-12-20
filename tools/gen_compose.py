#!/usr/bin/env python3
"""Generate the compose files from deploy/services.manifest.json.

The manifest is the topology. These files are a split of it that `docker
compose` can load: the root file only includes the four plane files, and
the edge file holds networks and volumes. JSON is valid input for Compose,
so a drift check is a byte comparison.

When a service's `image` is not `wwaa-poc/stub:local` and its manifest entry
sets `module`, the generator switches its command to `python -m <module>` and
emits a self-contained healthcheck so switching a service from stub to real
only requires flipping `image` in the manifest.

Host tool: Python 3.9 standard library only.
"""
import json
import os
import sys

STUB_IMAGE = "wwaa-poc/stub:local"

PLANE_FILE = {
    "protocol": "deploy/compose.protocol.yml",
    "application": "deploy/compose.apps.yml",
    "harness": "deploy/compose.harness.yml",
    "deployment": "deploy/compose.edge.yml",
}

_SERVICE_KEYS = (
    "profiles",
    "image",
    "labels",
    "user",
    "group_add",
    "read_only",
    "cap_drop",
    "cap_add",
    "security_opt",
    "init",
    "pull_policy",
    "restart",
    "mem_limit",
    "pids_limit",
    "cpus",
    "stop_grace_period",
    "network_mode",
    "networks",
    "tmpfs",
    "environment",
    "volumes",
    "command",
    "healthcheck",
    "depends_on",
    "ports",
    "logging",
)

# Self-contained health probes for non-stub images (no /opt/wwaa-probe/probe.py needed).
# Ruling 10: signer and cold-device health checks NEVER connect to their sockets
# (connecting increments accepted_connections and appends PEER_UID_REJECTED to audit.jsonl).
# They verify only the daemon's ready file and that every socket path exists and is a socket.
_SIGNER_HEALTH_PY = (
    "import os, stat; "
    "rf = os.environ['WWAA_READY_FILE']; "
    "assert os.path.isfile(rf), 'ready file missing'; "
    "d = os.environ.get('WWAA_SOCKET_DIR', '/run/wwaa'); "
    "assert all("
    "stat.S_ISSOCK(os.stat(os.path.join(d, n)).st_mode) "
    "for n in ('delegate.sock', 'adjudicator.sock', 'kem.sock'))"
)

_COLD_HEALTH_PY = (
    "import os, stat; "
    "rf = os.environ['WWAA_READY_FILE']; "
    "assert os.path.isfile(rf), 'ready file missing'; "
    "p = os.environ.get('WWAA_COLD_SOCKET', '/run/wwaa/cold.sock'); "
    "assert stat.S_ISSOCK(os.stat(p).st_mode)"
)

_HTTP_HEALTH_PY = (
    "import os, urllib.parse, urllib.request; "
    "urls = [u for u in os.environ.get('WWAA_HEALTH', '').split(',') if u]; "
    "assert urls, 'WWAA_HEALTH empty'; "
    "po = os.environ.get('WWAA_PUBLIC_ORIGIN', ''); "
    "hdrs = {'Host': urllib.parse.urlsplit(po).netloc} if po else {}; "
    "[urllib.request.urlopen(urllib.request.Request(u, headers=hdrs), timeout=5).status == 200 "
    "or (_ for _ in ()).throw(OSError(u)) for u in urls]"
)

_UNIX_HEALTH_PY = (
    "import os, socket; "
    "paths = [u[5:] for u in os.environ.get('WWAA_HEALTH', '').split(',') if u.startswith('unix:')]; "
    "assert paths, 'WWAA_HEALTH empty'; "
    "[(lambda s: (s.settimeout(2), s.connect(p), s.close()))(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) for p in paths]"
)


def repo_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_manifest(root):
    path = os.path.join(root, "deploy", "services.manifest.json")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def is_stub(service):
    return service["image"] == STUB_IMAGE


def service_command(service):
    """Return the container command: `python -m <module>` for real services, else manifest command."""
    if not is_stub(service) and service.get("module"):
        cmd = ["python", "-m", service["module"]]
        if service.get("module_args"):
            cmd.extend(list(service["module_args"]))
        return cmd
    return list(service["command"])


def prefix_expr(manifest):
    info = manifest["prefix"]
    return "${%s:-%s}" % (info["env"], info["default"])


def ip_expr(manifest, octet):
    return "%s.%d" % (prefix_expr(manifest), int(octet))


def port_expr(listener):
    if "port_env" in listener:
        return "${%s:-%d}" % (listener["port_env"], int(listener["default"]))
    return str(int(listener["port"]))


def _dump(data):
    return json.dumps(data, indent=2) + "\n"


def _ui_octet(manifest, service):
    for endpoint in manifest["services"][service].get("endpoints") or []:
        if endpoint["network"].startswith("ui-"):
            return endpoint["octet"]
    raise KeyError("no ui endpoint for %s" % service)


def _published_for(manifest, backend):
    matches = [item for item in manifest["published_ports"] if item["backend"] == backend]
    if len(matches) != 1:
        raise KeyError("published port for %s" % backend)
    return matches[0]


def proxy_routes(manifest):
    """Front the published pages on the proxy's edge and harness addresses."""
    proxy = manifest["services"]["edge-proxy"]
    fronts = [
        endpoint["octet"]
        for endpoint in proxy["endpoints"]
        if endpoint["network"] in ("edge", "harness")
    ]
    routes = []
    for published in manifest["published_ports"]:
        port = "${%s:-%d}" % (published["env"], int(published["default"]))
        backend = ip_expr(manifest, _ui_octet(manifest, published["backend"]))
        for octet in fronts:
            routes.append("%s:%s=%s:%s" % (ip_expr(manifest, octet), port, backend, port))
    return ";".join(routes)


def lan_routes(manifest):
    """Hop the three phone-app ports to the proxy's edge address. Not published."""
    proxy_edge = None
    for endpoint in manifest["services"]["edge-proxy"]["endpoints"]:
        if endpoint["network"] == "edge":
            proxy_edge = endpoint["octet"]
    routes = []
    for endpoint in manifest["services"]["edge-lan"]["endpoints"]:
        for listener in endpoint.get("listeners") or []:
            published = _published_for(manifest, listener["relay_to"])
            port = "${%s:-%d}" % (published["env"], int(published["default"]))
            left = "%s:%d" % (ip_expr(manifest, endpoint["octet"]), int(listener["port"]))
            right = "%s:%s" % (ip_expr(manifest, proxy_edge), port)
            routes.append(left + "=" + right)
    return ";".join(routes)


def ollama_routes(manifest):
    routes = []
    for endpoint in manifest["services"]["ollama-gateway"]["endpoints"]:
        for listener in endpoint.get("listeners") or []:
            left = "%s:%d" % (ip_expr(manifest, endpoint["octet"]), int(listener["port"]))
            routes.append(left + "=" + listener["relay_to"])
    return ";".join(routes)


def _listen_and_health(manifest, service):
    """Listener env for the stub, and health targets for stub, relay or real HTTP services."""
    command = service_command(service)
    relay = any(part.endswith("relay.py") for part in command)
    stub = is_stub(service)
    listen = []
    health = []
    derived = {}
    for endpoint in service.get("endpoints") or []:
        ip = ip_expr(manifest, endpoint["octet"])
        for listener in endpoint.get("listeners") or []:
            port = port_expr(listener)
            name = listener.get("name")
            listen.append("tcp:%s:%s" % (ip, port))
            if relay:
                health.append("tcp://%s:%s" % (ip, port))
            elif stub or name not in ("hooks", "api"):
                # Real hooks listeners mount zero routes when disabled (boundary rule 14).
                # Real agent_node API listeners (7100) serve /agent/v1/health behind the
                # bearer token and do not serve /healthz; agent_node serves unauthenticated
                # /healthz on its mesh listener (7000) only (CR-NODE-05).
                health.append("http://%s:%s/healthz" % (ip, port))
            bind = "%s:%s" % (ip, port)
            if name == "wwap":
                derived["WWAA_BORDER_BIND"] = bind
            elif name == "api":
                derived["WWAA_API_BIND"] = bind
            elif name == "hooks":
                derived["WWAA_HOOKS_BIND"] = bind
            elif name == "ui":
                derived["WWAA_UI_BIND"] = bind
            elif name == "sequencer":
                derived["WWAA_SEQUENCER_BIND"] = bind
            elif name in {"ledger", "actor", "watch"}:
                derived["WWAA_BIND_ADDRESS"] = ip
                derived["WWAA_PORT"] = port
    for sock in service.get("sockets") or []:
        listen.append("unix:" + sock["path"])
        health.append("unix:" + sock["path"])
    return listen, health, derived


def _healthcheck_test(service):
    """Return the Docker healthcheck CMD list for a service."""
    if is_stub(service) or service["plane"] == "deployment":
        return ["CMD", "python", "-S", "/opt/wwaa-probe/probe.py", "health"]
    module = service.get("module")
    if module == "wwaa_services.isolated_signer":
        return ["CMD", "python", "-S", "-c", _SIGNER_HEALTH_PY]
    if module == "wwaa_services.cold_device":
        return ["CMD", "python", "-S", "-c", _COLD_HEALTH_PY]
    if service.get("sockets") and not service.get("endpoints"):
        return ["CMD", "python", "-S", "-c", _UNIX_HEALTH_PY]
    return ["CMD", "python", "-S", "-c", _HTTP_HEALTH_PY]


def _environment(manifest, name, service):
    defaults = manifest["defaults"]["environment"]
    env = dict(defaults)
    env["WWAA_SERVICE"] = name
    env["WWAA_UID"] = str(service["uid"])
    listen, health, derived = _listen_and_health(manifest, service)
    env.update(derived)
    stub = is_stub(service)
    if listen and stub:
        env["WWAA_LISTEN"] = ",".join(listen)
    real_signer = (not stub) and service.get("module") in (
        "wwaa_services.isolated_signer",
        "wwaa_services.cold_device",
    )
    if health and not service.get("oneshot") and not real_signer:
        env["WWAA_HEALTH"] = ",".join(health)
    peers = {int(sock["peer_uid"]) for sock in service.get("sockets") or []}
    if len(peers) == 1:
        if stub:
            env["WWAA_PEER_UID"] = str(peers.pop())
    elif len(peers) > 1:
        raise ValueError("%s has mixed peer uids" % name)
    for mount in service.get("volume_mounts") or []:
        if name == "vol-init":
            continue
        kind = manifest["volumes"][mount["volume"]]["kind"]
        if kind == "key" and mount["access"] == "rw":
            env["WWAA_KEYS_DIR"] = mount["path"]
        if kind == "pub" and mount["access"] == "rw":
            env["WWAA_PUB_DIR"] = mount["path"]
    if name == "bootstrap":
        pubs = sorted(
            mount["path"]
            for mount in service["volume_mounts"]
            if manifest["volumes"][mount["volume"]]["kind"] == "pub"
        )
        env["WWAA_PUB_DIRS"] = ",".join(pubs)
        env["WWAA_GENESIS_DIR"] = "/etc/wwaa/genesis"
    if name == "vol-init":
        parts = []
        for vol_name in sorted(manifest["volumes"]):
            vol = manifest["volumes"][vol_name]
            if vol["kind"] == "socket":
                continue
            parts.append("%s:%d:%d:%s" % (vol_name, vol["uid"], vol["gid"], vol["mode"]))
        env["WWAA_CHOWN"] = ",".join(parts)
    if name == "edge-proxy":
        env["WWAA_ROUTES"] = proxy_routes(manifest)
    elif name == "edge-lan":
        env["WWAA_ROUTES"] = lan_routes(manifest)
    elif name == "ollama-gateway":
        env["WWAA_ROUTES"] = ollama_routes(manifest)
    env.update(service.get("environment") or {})
    return {key: str(env[key]) for key in sorted(env)}


def render_service(manifest, name, service):
    defaults = manifest["defaults"]
    pieces = {
        "image": service["image"],
        "labels": {
            "wwaa.gid": str(service["gid"]),
            "wwaa.intended-image": service["intended_image"],
            "wwaa.milestone": service["milestone"],
            "wwaa.oneshot": "true" if service.get("oneshot") else "false",
            "wwaa.plane": service["plane"],
            "wwaa.uid": str(service["uid"]),
        },
        "user": "%d:%d" % (int(service["uid"]), int(service["gid"])),
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "init": True,
        "pull_policy": defaults["pull_policy"],
        "restart": defaults["restart"],
        "mem_limit": service["mem_limit"],
        "pids_limit": int(service["pids_limit"]),
        "cpus": service["cpus"],
        "stop_grace_period": defaults["stop_grace_period"],
        "tmpfs": list(defaults["tmpfs"]),
        "environment": _environment(manifest, name, service),
        "command": service_command(service),
        "logging": defaults["logging"],
    }
    if service.get("profile"):
        pieces["profiles"] = [service["profile"]]
    if service.get("group_add"):
        pieces["group_add"] = [str(item) for item in service["group_add"]]
    if service.get("cap_add"):
        pieces["cap_add"] = list(service["cap_add"])
    if service.get("network_mode"):
        pieces["network_mode"] = service["network_mode"]
    elif service.get("endpoints"):
        networks = {}
        for endpoint in service["endpoints"]:
            entry = {"ipv4_address": ip_expr(manifest, endpoint["octet"])}
            if endpoint.get("aliases"):
                entry["aliases"] = list(endpoint["aliases"])
            networks[endpoint["network"]] = entry
        pieces["networks"] = networks
    if service.get("volume_mounts"):
        mounts = []
        for mount in service["volume_mounts"]:
            item = {
                "type": "volume",
                "source": mount["volume"],
                "target": mount["path"],
            }
            if mount["access"] == "ro":
                item["read_only"] = True
            mounts.append(item)
        pieces["volumes"] = mounts
    if service.get("depends_on"):
        pieces["depends_on"] = {
            item["service"]: {"condition": item["condition"]} for item in service["depends_on"]
        }
    if not service.get("oneshot"):
        health = defaults["health"]
        pieces["healthcheck"] = {
            "test": _healthcheck_test(service),
            "interval": health["interval"],
            "timeout": health["timeout"],
            "retries": int(health["retries"]),
            "start_period": health["start_period"],
            "start_interval": health["start_interval"],
        }
    ports = []
    for published in manifest["published_ports"]:
        if published["service"] != name:
            continue
        port = "${%s:-%d}" % (published["env"], int(published["default"]))
        ports.append("%s:%s:%s" % (published["host_ip"], port, port))
    if ports:
        pieces["ports"] = ports
    return {key: pieces[key] for key in _SERVICE_KEYS if key in pieces}


def render_networks(manifest):
    rendered = {}
    prefix = prefix_expr(manifest)
    for name, net in manifest["networks"].items():
        item = {
            "internal": bool(net["internal"]),
            "enable_ipv6": False,
            "ipam": {"config": [{"subnet": "%s.%s" % (prefix, net["subnet"])}]},
        }
        if net.get("isolated_gateway"):
            item["driver_opts"] = {
                "com.docker.network.bridge.gateway_mode_ipv4": "isolated"
            }
        rendered[name] = item
    return rendered


def render_volumes(manifest):
    rendered = {}
    for name, vol in manifest["volumes"].items():
        if vol["kind"] == "socket":
            tmpfs = vol["tmpfs"]
            rendered[name] = {
                "driver": "local",
                "driver_opts": {
                    "type": "tmpfs",
                    "device": "tmpfs",
                    "o": "uid=%d,gid=%d,mode=%s" % (tmpfs["uid"], tmpfs["gid"], tmpfs["mode"]),
                },
            }
        else:
            rendered[name] = {"driver": "local"}
    return rendered


def render(manifest):
    """Return {relative path: file text} for the five compose files."""
    buckets = {path: {} for path in PLANE_FILE.values()}
    for name, service in manifest["services"].items():
        path = PLANE_FILE[service["plane"]]
        buckets[path][name] = render_service(manifest, name, service)
    files = {}
    for plane, path in PLANE_FILE.items():
        document = {"services": buckets[path]}
        if plane == "deployment":
            document["networks"] = render_networks(manifest)
            document["volumes"] = render_volumes(manifest)
        files[path] = _dump(document)
    root = {
        "name": manifest["project"],
        "include": [{"path": path} for path in (
            "deploy/compose.edge.yml",
            "deploy/compose.protocol.yml",
            "deploy/compose.apps.yml",
            "deploy/compose.harness.yml",
        )],
    }
    files["docker-compose.yml"] = _dump(root)
    return files


def write_files(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)


def check_files(root, files):
    drifted = []
    for rel, text in files.items():
        path = os.path.join(root, rel)
        with open(path, "r", encoding="utf-8") as handle:
            current = handle.read()
        if current != text:
            drifted.append(rel)
    return drifted


def main(argv):
    root = repo_root()
    manifest = load_manifest(root)
    files = render(manifest)
    if "--check" in argv:
        drifted = check_files(root, files)
        if drifted:
            print("compose files differ from the manifest:")
            for rel in drifted:
                print("  " + rel)
            return 1
        print("compose files match the manifest")
        return 0
    write_files(root, files)
    print("wrote %d compose files" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
