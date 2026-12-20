"""Check the explicit optional configurations without opening a socket."""

import json
import re

import pytest

from deploy.edge.profiles import DEPLOY, configuration
from deploy.edge.relay import parse_routes

pytestmark = [pytest.mark.unit, pytest.mark.boundary]


def routes(service):
    spec = service["environment"]["WWAA_ROUTES"]
    return parse_routes(re.sub(r"\$\{[^:}]+:-([^}]+)\}", r"\1", spec))


def test_default_does_not_publish_an_optional_endpoint():
    edge = json.loads((DEPLOY / "compose.edge.yml").read_bytes())["services"]
    apps = json.loads((DEPLOY / "compose.apps.yml").read_bytes())["services"]
    for name in ("edge-lan", "ollama-gateway"):
        assert edge[name]["profiles"] and not edge[name].get("ports")
    assert all(p.startswith("127.0.0.1:") for p in edge["edge-proxy"]["ports"])
    assert not any(k.startswith("OLLAMA_") for app in apps.values() for k in app["environment"])


def test_phone_profile_publishes_only_the_three_matching_origins():
    ip = "192.168.1.42"
    config = configuration(address=ip)
    services = config["services"]
    assert "ollama-gateway" not in services and "llm-out" not in config["networks"]
    relay = services["edge-lan"]
    proxy = dict(routes(services["edge-proxy"]))
    assert set(relay["networks"]) == {"edge"}
    assert relay["ports"] == [f"{ip}:{p}:{p}" for p in (9081, 9082, 9083)]
    assert len(routes(relay)) == 3
    apps = ("wwaaa-client-app", "openstay-host-app", "nomad-client-app")
    for port, app, (bind, backend) in zip((9081, 9082, 9083), apps, routes(relay), strict=True):
        env = services[app]["environment"]
        assert bind == ("10.213.77.139", port)
        assert env["WWAA_PUBLIC_ORIGIN"] == f"http://{ip}:{port}"
        assert ":".join(map(str, proxy[backend])) == re.sub(
            r"\$\{[^:}]+:-([^}]+)\}", r"\1", env["WWAA_UI_BIND"]
        )
    assert all(p.startswith("127.0.0.1:") for n, service in services.items()
               if n != "edge-lan" for p in service.get("ports", []))
    assert all(not s["environment"].get("WWAA_HOOKS_TOKEN") for s in services.values())


def test_ollama_only_guest_gets_the_fixed_destination():
    model = "example/demo:local"
    config = configuration(model=model)
    services = config["services"]
    gateway = services["ollama-gateway"]
    assert not gateway.get("ports") and "edge-lan" not in services
    assert routes(gateway) == [(("10.213.77.131", 11434), ("host.docker.internal", 11434))]
    assert "ollama.internal" in gateway["networks"]["llm"]["aliases"]
    assert config["networks"]["llm"]["internal"]
    assert {name for name, s in services.items() if "llm" in s.get("networks", {})} == {
        "wwaaa-client-app", "ollama-gateway",
    }
    assert {name for name, s in services.items() if "llm-out" in s.get("networks", {})} == {"ollama-gateway"}
    assert {name for name, s in services.items() if "OLLAMA_BASE_URL" in s["environment"]} == {"wwaaa-client-app"}
    guest = services["wwaaa-client-app"]
    assert guest["environment"]["OLLAMA_BASE_URL"] == "http://ollama.internal:11434"
    assert guest["environment"]["OLLAMA_MODEL"] == model
    assert guest["depends_on"]["ollama-gateway"]["condition"] == "service_healthy"


def test_profile_arguments_fail_closed():
    for address in ("", "0.0.0.0", "127.0.0.1", "::", "169.254.1.1", "8.8.8.8", "192.168.0.255", "localhost"):
        with pytest.raises(ValueError):
            configuration(address=address)
    for model in ("", "http://example?token", "model;extra", "${INJECT}", "x" * 129):
        with pytest.raises(ValueError):
            configuration(model=model)
    with pytest.raises(ValueError):
        configuration(address="10.0.0.25", model="example:local")
