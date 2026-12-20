#!/usr/bin/env python3
"""Check the closed topology.

1. The manifest is internally consistent (no Docker required).
2. The compose files are the bytes `tools/gen_compose.py` emits.
3. `docker compose config` with profiles lan and ollama matches that
   topology: images, addresses, volumes, published ports, hardening.

Compose adds bookkeeping (`required`, project-prefixed network names,
memory as a byte count). The comparison is of the topology fields, not
of those extras. A bind mount, a wildcard publish, or a signer with a
network fails the check.

Host tool: Python 3.9 standard library and the docker CLI.
"""
import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys

ACT1 = {
    "ledger-sequencer",
    "validator-1",
    "validator-2",
    "validator-3",
    "sam-node",
    "sam-signer",
    "alex-node",
    "alex-signer",
    "owner-console",
    "cold-device",
    "wwaaa-client-app",
    "openstay-host-app",
    "inspector",
    "edge-proxy",
    "scenario-runner",
}
MILESTONES = {
    "M0": {"vol-init", "bootstrap"},
    "M1": ACT1,
    "M2": {"maya-node", "maya-signer", "turnover-oracle-app"},
    "M3": {"nomad-node", "nomad-signer", "nomad-client-app", "nomad-verify2"},
    "M4": {"watchtower", "redteam-actor"},
    "M5": {"edge-lan", "ollama-gateway"},
}
NO_NETWORK = {
    "sam-signer",
    "nomad-signer",
    "alex-signer",
    "maya-signer",
    "cold-device",
    "nomad-verify2",
    "vol-init",
    "bootstrap",
}
PUBLIC_ALIAS = {
    "inspector": "inspector.localhost",
    "wwaaa-client-app": "guest.localhost",
    "openstay-host-app": "host.localhost",
    "nomad-client-app": "nomad.localhost",
    "scenario-runner": "control.localhost",
    "turnover-oracle-app": "publisher.localhost",
    "owner-console": "owner.localhost",
}
SIGNER_SOCKETS = [
    "/run/wwaa/delegate.sock",
    "/run/wwaa/adjudicator.sock",
    "/run/wwaa/kem.sock",
]
TOKEN_PAIRS = {
    "sam-token": ("sam-node", "wwaaa-client-app"),
    "alex-token": ("alex-node", "openstay-host-app"),
    "nomad-token": ("nomad-node", "nomad-client-app"),
    "maya-token": ("maya-node", "turnover-oracle-app"),
}
HOOKS_TOKEN_SERVICES = {
    "sam-node",
    "nomad-node",
    "alex-node",
    "maya-node",
    "ledger-sequencer",
}
CONTROL_TOKEN_SERVICES = {"scenario-runner", "redteam-actor"}
HOOKS_TOKEN_EXPR = "${WWAA_HOOKS_TOKEN:-}"
DEMO_HOOKS_EXPR = "${WWAA_DEMO_HOOKS:-0}"
INSPECTOR_ORIGIN_EXPR = "http://inspector.localhost:${WWAA_PORT_INSPECTOR:-8080}"
_MODULE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def repo_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_manifest(root):
    with open(os.path.join(root, "deploy", "services.manifest.json"), "r", encoding="utf-8") as handle:
        return json.load(handle)


def _gen_compose():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen_compose.py")
    spec = importlib.util.spec_from_file_location("gen_compose", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def mem_bytes(value):
    """Compose config reports memory limits as byte counts."""
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    if text.endswith("m"):
        return int(text[:-1]) * 1024 * 1024
    if text.endswith("g"):
        return int(float(text[:-1]) * 1024 * 1024 * 1024)
    return int(text)


def resolve(text, env):
    """Resolve Compose ${VAR:-default} the way an empty project env does."""

    def repl(match):
        name, default = match.group(1), match.group(2)
        if env.get(name):
            return env[name]
        if default is not None:
            return default
        return ""

    return _VAR.sub(repl, str(text))


def parse_env_file(path):
    found = {}
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            found[key.strip()] = value.strip()
    return found


def interpolation_env(root):
    env = {}
    path = os.path.join(root, ".env")
    if os.path.isfile(path):
        env.update(parse_env_file(path))
    for key, value in os.environ.items():
        if key.startswith("WWAA_"):
            env[key] = value
    return env


def validate_manifest(manifest):
    """Return a list of topology errors. Empty means the manifest is closed."""
    errors = []

    def bad(text):
        errors.append(text)

    services = manifest.get("services") or {}
    networks = manifest.get("networks") or {}
    volumes = manifest.get("volumes") or {}
    prefix = manifest.get("prefix", {}).get("default", "")
    if prefix.count(".") != 2:
        bad("prefix default must be three octets")
        return errors
    parent = ipaddress.ip_network(prefix + ".0/24")
    by_milestone = {}
    for name, service in services.items():
        by_milestone.setdefault(service.get("milestone"), set()).add(name)
        if service.get("plane") not in ("protocol", "application", "harness", "deployment"):
            bad("%s has a bad plane" % name)
        if not str(service.get("image", "")).startswith("wwaa-poc/"):
            bad("%s image is not wwaa-poc" % name)
        if service.get("image") == "wwaa-poc/stub:local":
            if service.get("milestone") in ("M0", "M1"):
                bad("%s (milestone %s) must not use the stub image" % (name, service.get("milestone")))
            if not str(service.get("stub_reason") or "").strip():
                bad("%s uses the stub image without a stub_reason" % name)
        if service.get("uid") == 0 and name != "vol-init":
            bad("%s is root" % name)
        if service.get("cap_add") and name != "vol-init":
            bad("%s adds capabilities" % name)
        senv = service.get("environment") or {}
        if "WWAA_APP_TOKEN" in senv:
            bad("%s must not set secret env WWAA_APP_TOKEN" % name)
        if "WWAA_HOOKS_TOKEN" in senv:
            if name not in HOOKS_TOKEN_SERVICES:
                bad("%s must not set WWAA_HOOKS_TOKEN" % name)
            elif str(senv.get("WWAA_HOOKS_TOKEN")) != HOOKS_TOKEN_EXPR:
                bad("%s WWAA_HOOKS_TOKEN must be %s (never a literal value)" % (name, HOOKS_TOKEN_EXPR))
        if "WWAA_CONTROL_TOKEN" in senv:
            if name not in CONTROL_TOKEN_SERVICES:
                bad("%s must not set WWAA_CONTROL_TOKEN" % name)
            elif str(senv.get("WWAA_CONTROL_TOKEN")) != HOOKS_TOKEN_EXPR:
                bad("%s WWAA_CONTROL_TOKEN must be %s (never a literal value)" % (name, HOOKS_TOKEN_EXPR))
        if service.get("milestone") == "M1":
            for dep in service.get("depends_on") or []:
                dep_svc = services.get(dep.get("service")) or {}
                if dep_svc.get("milestone") in ("M4", "M5"):
                    bad(
                        "%s (M1) must not depend on later-milestone service %s (%s)"
                        % (name, dep.get("service"), dep_svc.get("milestone"))
                    )
        if "module" not in service:
            bad("%s is missing the module field" % name)
        else:
            mod = service["module"]
            if service.get("plane") == "deployment":
                if mod is not None:
                    bad("%s deployment service must have module null" % name)
            elif not isinstance(mod, str) or not _MODULE_RE.fullmatch(mod):
                bad("%s has invalid module %r" % (name, mod))
        if service.get("image") != "wwaa-poc/stub:local" and service.get("module") == "wwaa_services.agent_node":
            for req_key in (
                "WWAA_RUNTIME",
                "WWAA_ACCOUNT_ID",
                "WWAA_APP_ID",
                "WWAA_GENESIS_PATH",
                "WWAA_DATA_DIR",
                "WWAA_SIGNER_SOCK_DIR",
                "WWAA_LEDGER_URL",
                "WWAA_CONSOLE_ORIGIN",
                "WWAA_APP_TOKEN_FILE",
                "WWAA_MAX_STATUS_AGE",
                "WWAA_DEMO_HOOKS",
            ):
                if req_key not in senv or not str(senv.get(req_key)).strip():
                    bad("%s missing required agent_node env %s" % (name, req_key))
            if str(senv.get("WWAA_DEMO_HOOKS")) != DEMO_HOOKS_EXPR:
                bad("%s must set WWAA_DEMO_HOOKS=%s (off by default, PLAN rule 14)" % (name, DEMO_HOOKS_EXPR))
            if str(senv.get("WWAA_HOOKS_TOKEN")) != HOOKS_TOKEN_EXPR:
                bad("%s must set WWAA_HOOKS_TOKEN=%s" % (name, HOOKS_TOKEN_EXPR))
        if name == "ledger-sequencer" and service.get("image") != "wwaa-poc/stub:local":
            if str(senv.get("WWAA_DEMO_HOOKS")) != DEMO_HOOKS_EXPR:
                bad("%s must set WWAA_DEMO_HOOKS=%s (off by default, PLAN rule 14)" % (name, DEMO_HOOKS_EXPR))
            if str(senv.get("WWAA_HOOKS_TOKEN")) != HOOKS_TOKEN_EXPR:
                bad("%s must set WWAA_HOOKS_TOKEN=%s" % (name, HOOKS_TOKEN_EXPR))
        if name == "scenario-runner" and service.get("image") != "wwaa-poc/stub:local":
            if str(senv.get("WWAA_CONTROL_TOKEN")) != HOOKS_TOKEN_EXPR:
                bad("%s must set WWAA_CONTROL_TOKEN=%s" % (name, HOOKS_TOKEN_EXPR))
        if service.get("image") != "wwaa-poc/stub:local" and service.get("plane") == "application":
            for req_key in ("WWAA_NODE_URL", "WWAA_APP_TOKEN_FILE", "WWAA_PUBLIC_ORIGIN"):
                if not str(senv.get(req_key) or "").strip():
                    bad("%s missing required application env %s" % (name, req_key))
            if name == "wwaaa-client-app":
                if str(senv.get("WWAA_INSPECTOR_ORIGIN") or "") != INSPECTOR_ORIGIN_EXPR:
                    bad("%s must set WWAA_INSPECTOR_ORIGIN=%s" % (name, INSPECTOR_ORIGIN_EXPR))
    if services.get("vol-init", {}).get("cap_add") != ["CHOWN", "FOWNER", "FSETID"]:
        bad("vol-init capabilities are not CHOWN, FOWNER and FSETID only")
    if by_milestone != MILESTONES:
        bad("milestone sets differ from the plan: %s" % sorted(by_milestone))
    oneshots = {name for name, service in services.items() if service.get("oneshot")}
    if oneshots != {"vol-init", "bootstrap"}:
        bad("one-shots must be vol-init and bootstrap")
    profiled = {name: service.get("profile") for name, service in services.items() if service.get("profile")}
    if profiled != {"edge-lan": "lan", "ollama-gateway": "ollama"}:
        bad("profiles must be lan and ollama only, declared but not required to start")
    running = [
        name for name, service in services.items()
        if not service.get("oneshot") and not service.get("profile")
    ]
    if len(running) != 24:
        bad("expected 24 running services, found %d" % len(running))
    if set(NO_NETWORK) != {name for name, service in services.items() if service.get("network_mode") == "none"}:
        bad("network_mode none must be exactly the signers, cold-device, nomad-verify2 and the one-shots")
    for name in NO_NETWORK:
        service = services.get(name) or {}
        if service.get("endpoints"):
            bad("%s is on a network" % name)

    seen = {}
    subnets = []
    for net_name, net in networks.items():
        try:
            subnet = ipaddress.ip_network(prefix + "." + net["subnet"])
        except ValueError:
            bad("bad subnet on %s" % net_name)
            continue
        if not subnet.subnet_of(parent):
            bad("%s subnet is outside the /24" % net_name)
        for other in subnets:
            if subnet.overlaps(other):
                bad("subnet overlap %s" % net_name)
        subnets.append(subnet)
        internal = bool(net.get("internal"))
        if internal != bool(net.get("isolated_gateway")):
            bad("%s gateway mode does not match internal" % net_name)
        if net_name in ("edge", "llm-out"):
            if internal:
                bad("%s must not be internal" % net_name)
        elif not internal:
            bad("%s must be internal" % net_name)

    for name, service in services.items():
        for endpoint in service.get("endpoints") or []:
            net = networks.get(endpoint["network"])
            if net is None:
                bad("%s names unknown network %s" % (name, endpoint["network"]))
                continue
            subnet = ipaddress.ip_network(prefix + "." + net["subnet"])
            address = ipaddress.ip_address("%s.%d" % (prefix, int(endpoint["octet"])))
            if address not in subnet or address in (subnet.network_address, subnet.broadcast_address):
                bad("%s address %s is outside %s" % (name, address, endpoint["network"]))
            gateway = next(subnet.hosts())
            if address == gateway:
                bad("%s address %s collides with the gateway" % (name, address))
            if address in seen:
                bad("duplicate address %s" % address)
            seen[address] = name
        declared_here = {endpoint["network"] for endpoint in service.get("endpoints") or []}
        for net_name in declared_here:
            if name not in (networks.get(net_name, {}).get("members") or []):
                bad("network member %s missing from %s" % (name, net_name))
    for net_name, net in networks.items():
        actual = {
            name for name, service in services.items()
            if any(endpoint["network"] == net_name for endpoint in service.get("endpoints") or [])
        }
        if set(net.get("members") or []) != actual:
            bad("network member list for %s does not match service endpoints" % net_name)

    mounts = {}
    for name, service in services.items():
        for mount in service.get("volume_mounts") or []:
            mounts.setdefault(mount["volume"], []).append((name, mount))
            if mount["volume"] not in volumes:
                bad("%s mounts unknown volume %s" % (name, mount["volume"]))
            if not str(mount["path"]).startswith("/") or ".." in mount["path"].split("/"):
                bad("%s has a bad mount path" % name)
            if "docker.sock" in mount["path"] or "docker.sock" in mount["volume"]:
                bad("%s mentions docker.sock" % name)
    if "docker.sock" in json.dumps(manifest):
        bad("manifest mentions docker.sock")
    for vol_name, vol in volumes.items():
        used = mounts.get(vol_name, [])
        rw = [item for item in used if item[1]["access"] == "rw" and item[0] != "vol-init"]
        readers = sorted(item[0] for item in used if item[1]["access"] == "ro")
        init = [item for item in used if item[0] == "vol-init"]
        if len(rw) != 1 or rw[0][0] != vol.get("holder"):
            bad("volume %s holder is not unique" % vol_name)
        if readers != sorted(vol.get("readers") or []):
            bad("volume %s readers differ from its mounts" % vol_name)
        if vol.get("kind") == "key" and readers:
            bad("key volume %s has a second holder" % vol_name)
        if vol.get("kind") == "socket":
            if init:
                bad("socket volume %s is mounted by vol-init" % vol_name)
            if "tmpfs" not in vol:
                bad("socket volume %s is not tmpfs" % vol_name)
        else:
            if len(init) != 1 or init[0][1]["path"] != "/mnt/" + vol_name:
                bad("volume %s is not chowned by vol-init" % vol_name)
        if vol.get("kind") == "socket" and rw:
            holder = services.get(rw[0][0]) or {}
            tmpfs = vol.get("tmpfs") or {}
            if not holder or "gid" not in tmpfs:
                bad("socket volume %s holder is missing" % vol_name)
                continue
            holder_groups = {int(holder["gid"])} | {int(item) for item in holder.get("group_add") or []}
            if int(tmpfs["gid"]) not in holder_groups:
                bad("socket volume %s group is not held by %s" % (vol_name, rw[0][0]))
            for reader_name in readers:
                reader = services.get(reader_name) or {}
                if not reader:
                    bad("socket reader %s is not a service" % reader_name)
                    continue
                if int(reader["uid"]) == int(holder["uid"]):
                    bad("socket volume %s shares a uid across containers" % vol_name)
                groups = {int(reader["gid"])} | {int(item) for item in reader.get("group_add") or []}
                if int(tmpfs["gid"]) not in groups:
                    bad("socket reader %s cannot access %s" % (reader_name, vol_name))
        if vol.get("kind") == "token":
            pair = TOKEN_PAIRS.get(vol_name)
            if pair is None:
                bad("unexpected token volume %s" % vol_name)
                continue
            expected_node, expected_app = pair
            if vol.get("holder") != expected_node or readers != [expected_app]:
                bad("token volume %s must pair %s (rw) with %s (ro)" % (vol_name, expected_node, expected_app))
            mode_val = int(str(vol.get("mode", "0")), 8)
            if mode_val != 0o2750:
                bad("token volume %s mode must be 2750, got %s" % (vol_name, vol.get("mode")))
            tok_gid = int(vol["gid"])
            node_svc = services.get(expected_node) or {}
            app_svc = services.get(expected_app) or {}
            if int(node_svc.get("uid", -1)) != int(vol["uid"]):
                bad("token volume %s uid must match %s" % (vol_name, expected_node))
            if int(node_svc.get("uid", -1)) == int(app_svc.get("uid", -1)):
                bad("token volume %s shares a uid across node and app" % vol_name)
            holders_of_gid = sorted(
                svc_name
                for svc_name, svc in services.items()
                if tok_gid in ({int(svc["gid"])} | {int(g) for g in svc.get("group_add") or []})
            )
            if holders_of_gid != sorted([expected_node, expected_app]):
                bad("token volume %s group %d held by %s" % (vol_name, tok_gid, holders_of_gid))
            for svc_name in (expected_node, expected_app):
                svc = services.get(svc_name) or {}
                tok_file = (svc.get("environment") or {}).get("WWAA_APP_TOKEN_FILE", "")
                mount_paths = [m["path"] for m in svc.get("volume_mounts") or [] if m["volume"] == vol_name]
                if not mount_paths or not tok_file.startswith(mount_paths[0].rstrip("/") + "/"):
                    bad("%s WWAA_APP_TOKEN_FILE %r is not inside %s" % (svc_name, tok_file, vol_name))
    token_vols = {v for v, info in volumes.items() if info.get("kind") == "token"}
    if token_vols != set(TOKEN_PAIRS):
        bad("token volumes must be %s, found %s" % (sorted(TOKEN_PAIRS), sorted(token_vols)))
    for svc_name, svc in services.items():
        if svc.get("plane") != "application":
            continue
        app_tokens = [
            m["volume"] for m in svc.get("volume_mounts") or []
            if volumes.get(m["volume"], {}).get("kind") == "token"
        ]
        if len(app_tokens) != 1:
            bad("application %s must mount exactly one token volume, got %s" % (svc_name, app_tokens))
    for name in ("sam-signer", "nomad-signer", "alex-signer", "maya-signer"):
        described = services.get(name) or {}
        paths = [sock["path"] for sock in described.get("sockets") or []]
        peers = {sock.get("peer_uid") for sock in described.get("sockets") or []}
        if paths != SIGNER_SOCKETS or peers != {10002}:
            bad("socket path or peer uid on %s" % name)
        if described.get("image") != "wwaa-poc/stub:local":
            senv = described.get("environment") or {}
            for req_key in (
                "WWAA_SOCKET_DIR",
                "WWAA_AUDIT_LOG",
                "WWAA_ALLOWED_UIDS",
                "WWAA_GENESIS_PATH",
                "WWAA_READY_FILE",
            ):
                if not senv.get(req_key):
                    bad("%s missing required signer env %s" % (name, req_key))
            if name == "nomad-signer":
                if senv.get("WWAA_ACCOUNT_ID"):
                    bad("standby nomad-signer must not set WWAA_ACCOUNT_ID (ruling 16)")
            elif not senv.get("WWAA_ACCOUNT_ID"):
                bad("%s missing required signer env WWAA_ACCOUNT_ID" % name)
    cold_svc = services.get("cold-device") or {}
    cold = [sock["path"] for sock in cold_svc.get("sockets") or []]
    if cold != ["/run/wwaa/cold.sock"]:
        bad("socket path on cold-device")
    if cold_svc.get("image") != "wwaa-poc/stub:local":
        cenv = cold_svc.get("environment") or {}
        for req_key in (
            "WWAA_COLD_SOCKET",
            "WWAA_COLD_KEYS_DIR",
            "WWAA_COLD_AUDIT_LOG",
            "WWAA_COLD_ALLOWED_UIDS",
            "WWAA_COLD_OWNERS",
            "WWAA_READY_FILE",
            "WWAA_SEED_FILE",
        ):
            if not cenv.get(req_key):
                bad("cold-device missing required env %s" % req_key)
    for vid in ("validator-1", "validator-2", "validator-3"):
        val_svc = services.get(vid) or {}
        if val_svc.get("image") != "wwaa-poc/stub:local":
            venv = val_svc.get("environment") or {}
            if venv.get("WWAA_SIGNING_PROFILE") != "production-128s":
                bad("%s must use WWAA_SIGNING_PROFILE=production-128s in the stack" % vid)
    boot_svc = services.get("bootstrap") or {}
    if boot_svc.get("image") != "wwaa-poc/stub:local":
        benv = boot_svc.get("environment") or {}
        for req_key in ("WWAA_SEED_FILE", "WWAA_PEERS_FILE", "WWAA_SIGNING_PROFILE"):
            if not benv.get(req_key):
                bad("bootstrap missing required env %s" % req_key)
        if benv.get("WWAA_SIGNING_PROFILE") != "production-128s":
            bad("bootstrap must use WWAA_SIGNING_PROFILE=production-128s in the stack")
        if "WWAA_ALLOW_UNSIGNED_ACCEPTANCES" in benv:
            bad("bootstrap must not set WWAA_ALLOW_UNSIGNED_ACCEPTANCES in the manifest")
    verify = [sock["path"] for sock in services.get("nomad-verify2", {}).get("sockets") or []]
    if verify != ["/run/wwaa-verify2/verify2.sock"]:
        bad("socket path on nomad-verify2")

    published = manifest.get("published_ports") or []
    if [item.get("default") for item in published] != [8080, 8081, 8082, 8083, 8084, 8085, 8088]:
        bad("published ports are not 8080-8085 and 8088")
    aliases = set()
    for item in published:
        if item.get("service") != "edge-proxy" or item.get("host_ip") != "127.0.0.1":
            bad("published port is not on edge-proxy loopback")
        if PUBLIC_ALIAS.get(item.get("backend")) != item.get("alias"):
            bad("published alias for %s" % item.get("backend"))
        aliases.add(item.get("alias"))
        backend = services.get(item.get("backend")) or {}
        ui = [
            endpoint for endpoint in backend.get("endpoints") or []
            if endpoint["network"].startswith("ui-")
        ]
        if len(ui) != 1:
            bad("published backend %s has no single ui network" % item.get("backend"))
            continue
        ports = []
        for listener in ui[0].get("listeners") or []:
            ports.append(listener.get("default", listener.get("port")))
        if item["default"] not in ports:
            bad("published backend %s does not listen on its page port" % item.get("backend"))
        if item["backend"] == "scenario-runner":
            if item["alias"] in (ui[0].get("aliases") or []):
                bad("control alias is also on scenario-runner, so the name is ambiguous")
        elif item["alias"] not in (ui[0].get("aliases") or []):
            bad("page %s is missing its public alias" % item["backend"])
    proxy = services.get("edge-proxy") or {}
    for endpoint in proxy.get("endpoints") or []:
        if endpoint["network"] in ("edge", "harness"):
            if set(endpoint.get("aliases") or []) != aliases:
                bad("edge-proxy %s aliases are not the public names" % endpoint["network"])
            ports = [listener.get("default", listener.get("port")) for listener in endpoint.get("listeners") or []]
            if sorted(ports) != [8080, 8081, 8082, 8083, 8084, 8085, 8088]:
                bad("edge-proxy does not listen for every published port on %s" % endpoint["network"])
        elif endpoint.get("listeners"):
            bad("edge-proxy listens on %s" % endpoint["network"])
    # C2 §2.3 names 42 volumes (38 from round one plus the four app-token volumes).
    if len(networks) != 18 or len(volumes) != 42 or len(services) != 28:
        bad("closed size is %d services, %d networks, %d volumes" % (
            len(services), len(networks), len(volumes)))
    return errors


def expected_peers_from_manifest(manifest):
    """Derive the deploy/seed/peers.v1.json structure from the manifest's default subnet."""
    prefix = manifest["prefix"]["default"]
    services = manifest["services"]

    def _endpoint(svc_name, net_name, listener_name):
        for ep in services[svc_name].get("endpoints") or []:
            if ep["network"] != net_name:
                continue
            for listener in ep.get("listeners") or []:
                if listener.get("name") == listener_name:
                    return {
                        "address": "%s.%d" % (prefix, int(ep["octet"])),
                        "port": int(listener.get("default", listener["port"])),
                    }
        raise KeyError((svc_name, net_name, listener_name))

    nodes = {
        name: _endpoint(name, "mesh", "wwap")
        for name in ("sam-node", "nomad-node", "alex-node", "maya-node")
    }
    seq_ep = _endpoint("ledger-sequencer", "mesh", "sequencer")
    validators = {
        vid: _endpoint(vid, "ledger", "ledger")
        for vid in ("validator-1", "validator-2", "validator-3")
    }
    return {
        "schema": "wwaa-poc/peers/1",
        "nodes": nodes,
        "sequencer": {
            "node_id": "ledger-sequencer",
            "address": seq_ep["address"],
            "port": seq_ep["port"],
        },
        "validators": validators,
    }


def validate_peers_match(manifest, peers):
    """Return errors when deploy/seed/peers.v1.json disagrees with the manifest."""
    expected = expected_peers_from_manifest(manifest)
    errors = []
    if peers.get("schema") != expected["schema"]:
        errors.append("peers schema %r != %r" % (peers.get("schema"), expected["schema"]))
    if peers.get("sequencer") != expected["sequencer"]:
        errors.append("peers sequencer %r != manifest %r" % (peers.get("sequencer"), expected["sequencer"]))
    for group in ("nodes", "validators"):
        got = peers.get(group) or {}
        want = expected[group]
        if set(got) != set(want):
            errors.append("peers %s set %s != manifest %s" % (group, sorted(got), sorted(want)))
        for name, want_ep in want.items():
            if got.get(name) != want_ep:
                errors.append("peers %s.%s %r != manifest %r" % (group, name, got.get(name), want_ep))
    return errors


def load_peers_file(root):
    path = os.path.join(root, "deploy", "seed", "peers.v1.json")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _merged(files):
    services, networks, volumes = {}, {}, {}
    for path, text in files.items():
        if path == "docker-compose.yml":
            continue
        document = json.loads(text)
        services.update(document.get("services") or {})
        networks.update(document.get("networks") or {})
        volumes.update(document.get("volumes") or {})
    return services, networks, volumes


def _port_tuples(specs, env):
    found = []
    for spec in specs or []:
        resolved = resolve(spec, env)
        host_ip, published, target = resolved.split(":")
        found.append((host_ip, int(published), int(target)))
    return sorted(found)


def _live_ports(live):
    found = []
    for item in live.get("ports") or []:
        found.append((item.get("host_ip"), int(item["published"]), int(item["target"])))
    return sorted(found)


def _plain_volume(source):
    """Drop the project prefix Compose may add to a volume name."""
    text = str(source or "")
    prefix = "wwaa-poc_"
    if text.startswith(prefix):
        return text[len(prefix):]
    return text


def compare_config(manifest, files, config, env):
    """Return differences between compose config and the generated files."""
    problems = []
    source_services, source_networks, source_volumes = _merged(files)
    live_services = config.get("services") or {}
    if set(source_services) != set(live_services):
        problems.append("service set mismatch: %s" % sorted(set(source_services) ^ set(live_services)))
    for name, source in source_services.items():
        live = live_services.get(name)
        if live is None:
            continue

        def bad(text, service=name):
            problems.append("%s: %s" % (service, text))

        for key in ("image", "user", "read_only", "init", "pull_policy", "restart", "command", "tmpfs"):
            if live.get(key) != source.get(key):
                bad("%s %r != %r" % (key, live.get(key), source.get(key)))
        if live.get("cap_drop") != ["ALL"]:
            bad("cap_drop %r" % (live.get("cap_drop"),))
        if (live.get("cap_add") or None) != (source.get("cap_add") or None):
            bad("cap_add %r" % (live.get("cap_add"),))
        if "no-new-privileges:true" not in (live.get("security_opt") or []):
            bad("missing no-new-privileges")
        if live.get("privileged") or live.get("pid") == "host":
            bad("privileged or host pid")
        try:
            if mem_bytes(live.get("mem_limit")) != mem_bytes(source["mem_limit"]):
                bad("mem_limit")
        except (TypeError, ValueError):
            bad("mem_limit unreadable")
        if int(live.get("pids_limit") or 0) != int(source["pids_limit"]):
            bad("pids_limit")
        live_cpus = live.get("cpus")
        if live_cpus is None:
            limits = ((live.get("deploy") or {}).get("resources") or {}).get("limits") or {}
            live_cpus = limits.get("cpus")
        if "cpus" in source and abs(float(-1 if live_cpus is None else live_cpus) - float(source["cpus"])) > 1e-6:
            bad("cpus %r" % (live_cpus,))
        if (live.get("network_mode") or None) != (source.get("network_mode") or None):
            bad("network_mode %r" % (live.get("network_mode"),))
        if source.get("group_add") or live.get("group_add"):
            if sorted(str(item) for item in (live.get("group_add") or [])) != sorted(
                str(item) for item in (source.get("group_add") or [])
            ):
                bad("group_add")
        if (live.get("profiles") or None) != (source.get("profiles") or None):
            bad("profiles %r" % (live.get("profiles"),))
        labels = live.get("labels") or {}
        for key, value in (source.get("labels") or {}).items():
            if labels.get(key) != value:
                bad("label %s" % key)
        expected_env = {key: resolve(value, env) for key, value in (source.get("environment") or {}).items()}
        live_env = live.get("environment") or {}
        if live_env != expected_env:
            missing = sorted(set(expected_env) ^ set(live_env))
            differ = sorted(
                key for key in set(expected_env) & set(live_env) if expected_env[key] != live_env[key]
            )
            bad("environment keys %s differ %s" % (missing, differ[:4]))
        expected_nets = source.get("networks") or {}
        live_nets = live.get("networks") or {}
        if set(expected_nets) != set(live_nets):
            bad("networks %s" % sorted(set(expected_nets) ^ set(live_nets)))
        for net_name, expected in expected_nets.items():
            got = live_nets.get(net_name) or {}
            if got.get("ipv4_address") != resolve(expected["ipv4_address"], env):
                bad("address on %s" % net_name)
            # Compose also aliases the service name. That is bookkeeping.
            expected_aliases = set(expected.get("aliases") or [])
            got_aliases = set(got.get("aliases") or [])
            if not expected_aliases <= got_aliases or (got_aliases - expected_aliases - {name}):
                bad("aliases on %s" % net_name)
        expected_mounts = []
        for mount in source.get("volumes") or []:
            expected_mounts.append((
                mount["source"], mount["target"], bool(mount.get("read_only")), mount.get("type"),
            ))
        got_mounts = []
        for mount in live.get("volumes") or []:
            if mount.get("type") != "volume" or str(mount.get("source", "")).startswith(("/", ".")):
                bad("bind mount %r" % (mount,))
            if "docker.sock" in json.dumps(mount):
                bad("docker.sock mount")
            got_mounts.append((
                _plain_volume(mount.get("source")),
                mount.get("target"),
                bool(mount.get("read_only")),
                mount.get("type"),
            ))
        if sorted(expected_mounts) != sorted(got_mounts):
            bad("volume mounts differ")
        expected_deps = {key: value["condition"] for key, value in (source.get("depends_on") or {}).items()}
        got_deps = {key: value.get("condition") for key, value in (live.get("depends_on") or {}).items()}
        if expected_deps != got_deps:
            bad("depends_on")
        if _port_tuples(source.get("ports"), env) != _live_ports(live):
            bad("ports %r" % (_live_ports(live),))
        if source.get("healthcheck"):
            got = live.get("healthcheck") or {}
            for key in ("test", "interval", "timeout", "retries", "start_period", "start_interval"):
                if got.get(key) != source["healthcheck"].get(key):
                    bad("healthcheck %s %r != %r" % (key, got.get(key), source["healthcheck"].get(key)))
        elif live.get("healthcheck"):
            bad("unexpected healthcheck")
        m_svc = manifest["services"].get(name) or {}
        if m_svc.get("module") == "wwaa_services.agent_node" and m_svc.get("image") != "wwaa-poc/stub:local":
            hc_urls = [u for u in str(live_env.get("WWAA_HEALTH", "")).split(",") if u]
            if len(hc_urls) != 1 or not hc_urls[0].endswith(":7000/healthz"):
                bad("agent_node WWAA_HEALTH must probe only mesh :7000/healthz (CR-NODE-05), got %r" % (hc_urls,))
        if live.get("ports") and name != "edge-proxy":
            bad("published ports exist only on edge-proxy")
        for host_ip, _published, _target in _live_ports(live):
            if host_ip != "127.0.0.1":
                bad("published port is not on 127.0.0.1")
    for name in NO_NETWORK:
        live = live_services.get(name) or {}
        if live.get("network_mode") != "none" or live.get("networks"):
            problems.append("%s: signer has a network" % name)
        if name in ("sam-signer", "nomad-signer", "alex-signer", "maya-signer", "cold-device"):
            hc_text = " ".join(str(x) for x in ((live.get("healthcheck") or {}).get("test") or []))
            if "Client" in hc_text or ".connect(" in hc_text:
                problems.append("%s: healthcheck violates ruling 10 by connecting to socket" % name)
    for vol_name, vol in manifest["volumes"].items():
        if vol["kind"] != "key":
            continue
        holders = []
        for svc_name, live in live_services.items():
            if svc_name == "vol-init":
                continue
            for mount in live.get("volumes") or []:
                if _plain_volume(mount.get("source")) == vol_name:
                    holders.append(svc_name)
        if holders != [vol["holder"]]:
            problems.append("key volume %s holders %s" % (vol_name, holders))
    live_networks = config.get("networks") or {}
    if set(source_networks) != set(live_networks):
        problems.append("network set mismatch")
    for name, source in source_networks.items():
        live = live_networks.get(name) or {}
        subnet = resolve(source["ipam"]["config"][0]["subnet"], env)
        got = [item.get("subnet") for item in (live.get("ipam") or {}).get("config") or []]
        if got != [subnet]:
            problems.append("network %s subnet %s" % (name, got))
        if bool(live.get("internal", False)) != bool(source["internal"]):
            problems.append("network %s internal flag" % name)
        if live.get("enable_ipv6") not in (False, None):
            problems.append("network %s has ipv6" % name)
        if source.get("driver_opts") and live.get("driver_opts") != source["driver_opts"]:
            problems.append("network %s driver_opts %r" % (name, live.get("driver_opts")))
    live_volumes = config.get("volumes") or {}
    if set(source_volumes) != set(live_volumes):
        problems.append("volume set mismatch")
    for name, source in source_volumes.items():
        live = live_volumes.get(name) or {}
        if live.get("driver") not in (None, "local"):
            problems.append("volume %s driver" % name)
        if (live.get("driver_opts") or None) != (source.get("driver_opts") or None):
            problems.append("volume %s options %r" % (name, live.get("driver_opts")))
    return problems


def compose_config(root):
    command = [
        "docker", "compose", "-p", "wwaa-poc", "-f", "docker-compose.yml",
        "--profile", "lan", "--profile", "ollama", "config", "--format", "json",
    ]
    raw = subprocess.check_output(command, cwd=root, text=True)
    return json.loads(raw)


def main():
    root = repo_root()
    manifest = load_manifest(root)
    errors = validate_manifest(manifest)
    peers_path = os.path.join(root, "deploy", "seed", "peers.v1.json")
    if os.path.isfile(peers_path):
        errors.extend(validate_peers_match(manifest, load_peers_file(root)))
    if errors:
        print("manifest is not closed:")
        for item in errors:
            print("  " + item)
        return 1
    gen = _gen_compose()
    files = gen.render(manifest)
    drifted = gen.check_files(root, files)
    if drifted:
        print("compose files differ from the manifest:")
        for item in drifted:
            print("  " + item)
        return 1
    try:
        config = compose_config(root)
    except (OSError, subprocess.CalledProcessError) as exc:
        print("docker compose config failed: %s" % exc)
        return 1
    problems = compare_config(manifest, files, config, interpolation_env(root))
    if problems:
        print("compose config does not match the manifest:")
        for item in problems[:40]:
            print("  " + item)
        if len(problems) > 40:
            print("  ... %d more" % (len(problems) - 40))
        return 1
    print("manifest check ok: %d services" % len(manifest["services"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
