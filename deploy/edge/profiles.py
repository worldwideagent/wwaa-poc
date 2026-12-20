"""Render one opt-in Compose project without starting containers or binding ports."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[1]
PHONE_APPS = {"wwaaa-client-app": 9081, "openstay-host-app": 9082, "nomad-client-app": 9083}
PRIVATE = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
GUEST = "wwaaa-client-app"


def configuration(*, address="", model=""):
    """Read the generated plan and enable one relay in a separate project."""
    if bool(address) == bool(model):
        raise ValueError("select exactly one LAN address or Ollama model")
    services = {}
    for plane in ("edge", "apps", "harness", "protocol"):
        source = json.loads((DEPLOY / f"compose.{plane}.yml").read_bytes())
        if plane == "edge":
            networks, volumes = source["networks"], source["volumes"]
        services.update(source["services"])
    # Leave every default service on its declared networks. Keep demo hooks
    # disabled even when the user's shell previously ran a hooked web stack.
    for service in services.values():
        env = service.get("environment", {})
        for key in ("WWAA_HOOKS_TOKEN", "WWAA_CONTROL_TOKEN"):
            if key in env:
                env[key] = ""
        if "WWAA_DEMO_HOOKS" in env:
            env["WWAA_DEMO_HOOKS"] = "0"

    if address:
        ip = ipaddress.IPv4Address(address)
        if not any(ip in net for net in PRIVATE) or ip.packed[-1] in (0, 255):
            raise ValueError("specify a private IPv4 host address on the intended network")
        name = "wwaa-phone"
        del services["ollama-gateway"], networks["llm-out"]
        relay = services["edge-lan"]
        if relay.pop("profiles") != ["lan"] or set(relay["networks"]) != {"edge"}:
            raise ValueError("unexpected LAN relay profile or network")
        relay["ports"] = [f"{ip}:{port}:{port}" for port in PHONE_APPS.values()]
        for app, port in PHONE_APPS.items():
            services[app]["environment"]["WWAA_PUBLIC_ORIGIN"] = f"http://{ip}:{port}"
        services[GUEST]["environment"]["WWAA_INSPECTOR_ORIGIN"] = ""
    else:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", model):
            raise ValueError("specify an exact local Ollama model identifier")
        name = "wwaa-ollama"
        del services["edge-lan"]
        relay = services["ollama-gateway"]
        if relay.pop("profiles") != ["ollama"] or set(relay["networks"]) != {"llm", "llm-out"}:
            raise ValueError("unexpected Ollama relay profile or network")
        services[GUEST]["depends_on"]["ollama-gateway"] = {"condition": "service_healthy"}
        services[GUEST]["environment"].update(
            OLLAMA_BASE_URL="http://ollama.internal:11434", OLLAMA_MODEL=model, OLLAMA_TIMEOUT_S="45",
        )
    return {"name": name, "services": services, "networks": networks, "volumes": volumes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    pick = parser.add_mutually_exclusive_group(required=True)
    pick.add_argument("--lan", metavar="PRIVATE_IPV4", help="publish only the three phone apps")
    pick.add_argument("--ollama", metavar="MODEL", help="use one installed model for the guest proposer")
    args = parser.parse_args()
    try:
        selected = configuration(address=args.lan, model=args.ollama)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(selected, indent=2))


if __name__ == "__main__":
    main()
