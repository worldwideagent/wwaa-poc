"""The compose files are the bytes the generator emits from the manifest."""
import importlib.util
import json
import os

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.boundary]

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def load_generator():
    path = os.path.join(ROOT, "tools", "gen_compose.py")
    spec = importlib.util.spec_from_file_location("gen_compose", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_render_is_stable_and_matches_committed_files():
    generator = load_generator()
    manifest = generator.load_manifest(ROOT)
    first = generator.render(manifest)
    second = generator.render(manifest)
    assert first == second
    assert generator.check_files(ROOT, first) == []


def test_root_file_only_includes():
    generator = load_generator()
    files = generator.render(generator.load_manifest(ROOT))
    root = json.loads(files["docker-compose.yml"])
    assert set(root) == {"name", "include"}
    assert root["name"] == "wwaa-poc"
    assert [item["path"] for item in root["include"]] == [
        "deploy/compose.edge.yml",
        "deploy/compose.protocol.yml",
        "deploy/compose.apps.yml",
        "deploy/compose.harness.yml",
    ]


def test_every_service_is_hardened_and_unpublished_except_the_proxy():
    generator = load_generator()
    files = generator.render(generator.load_manifest(ROOT))
    seen = set()
    for path, text in files.items():
        if path == "docker-compose.yml":
            continue
        assert "docker.sock" not in text
        document = json.loads(text)
        for name, service in document.get("services", {}).items():
            seen.add(name)
            assert service["read_only"] is True
            assert service["cap_drop"] == ["ALL"]
            assert "no-new-privileges:true" in service["security_opt"]
            assert service["user"] != "0:0" or name == "vol-init"
            listen = service["environment"].get("WWAA_LISTEN", "")
            assert "0.0.0.0" not in listen
            assert "0.0.0.0" not in service["environment"].get("WWAA_ROUTES", "")
            for spec in service.get("ports") or []:
                assert spec.startswith("127.0.0.1:")
                assert name == "edge-proxy"
            for mount in service.get("volumes") or []:
                assert mount["type"] == "volume"
                assert not str(mount["source"]).startswith(("/", "."))
            if name in ("sam-signer", "nomad-signer", "alex-signer", "maya-signer", "cold-device", "nomad-verify2"):
                assert service["network_mode"] == "none"
                assert "networks" not in service
    assert "edge-proxy" in seen
    assert len(seen) == 28


def test_real_signers_and_cold_device_follow_ruling_10_healthchecks():
    generator = load_generator()
    files = generator.render(generator.load_manifest(ROOT))
    protocol = json.loads(files["deploy/compose.protocol.yml"])["services"]
    for name in ("sam-signer", "nomad-signer", "alex-signer", "maya-signer"):
        svc = protocol[name]
        assert svc["image"] == "wwaa-poc/signer:local"
        assert svc["command"] == ["python", "-m", "wwaa_services.isolated_signer"]
        assert "WWAA_READY_FILE" in svc["environment"]
        assert "WWAA_AUDIT_LOG" in svc["environment"]
        assert "WWAA_ALLOWED_UIDS" in svc["environment"]
        assert svc["environment"]["WWAA_GENESIS_PATH"] == "/etc/wwaa/genesis/genesis.json"
        if name == "nomad-signer":
            assert "WWAA_ACCOUNT_ID" not in svc["environment"]
        else:
            assert "WWAA_ACCOUNT_ID" in svc["environment"]
        hc = " ".join(svc["healthcheck"]["test"])
        assert "WWAA_READY_FILE" in hc
        assert "S_ISSOCK" in hc
        # Ruling 10: signer health checks must never connect to the socket.
        assert "Client" not in hc
        assert ".connect(" not in hc
    cold = protocol["cold-device"]
    assert cold["image"] == "wwaa-poc/signer:local"
    assert cold["command"] == ["python", "-m", "wwaa_services.cold_device"]
    assert "WWAA_READY_FILE" in cold["environment"]
    assert cold["environment"]["WWAA_SEED_FILE"] == "/etc/wwaa/seed/seed.v1.json"
    cold_hc = " ".join(cold["healthcheck"]["test"])
    assert "WWAA_READY_FILE" in cold_hc
    assert "S_ISSOCK" in cold_hc
    assert "Client" not in cold_hc
    assert ".connect(" not in cold_hc
    assert "WWAA_ALLOW_UNSIGNED_ACCEPTANCES" not in protocol["bootstrap"]["environment"]


def test_real_bootstrap_ledger_console_and_inspector_rendered_from_manifest():
    generator = load_generator()
    files = generator.render(generator.load_manifest(ROOT))
    protocol = json.loads(files["deploy/compose.protocol.yml"])["services"]

    boot = protocol["bootstrap"]
    assert boot["image"] == "wwaa-poc/signer:local"
    assert boot["command"] == ["python", "-m", "wwaa_services.bootstrap"]
    assert boot["environment"]["WWAA_SEED_FILE"] == "/etc/wwaa/seed/seed.v1.json"
    assert boot["environment"]["WWAA_PEERS_FILE"] == "/etc/wwaa/seed/peers.v1.json"
    assert boot["environment"]["WWAA_SIGNING_PROFILE"] == "production-128s"

    for vid in ("validator-1", "validator-2", "validator-3"):
        val = protocol[vid]
        assert val["image"] == "wwaa-poc/protocol:local"
        assert val["command"] == ["python", "-m", "wwaa_services.ledger_node", "validator"]
        assert val["environment"]["WWAA_SIGNING_PROFILE"] == "production-128s"
        assert val["environment"]["WWAA_PORT"] == "7300"
        assert val["environment"]["WWAA_BIND_ADDRESS"].startswith("${WWAA_SUBNET_PREFIX:-10.213.77}.")
        assert "WWAA_LISTEN" not in val["environment"]

    seq = protocol["ledger-sequencer"]
    assert seq["image"] == "wwaa-poc/protocol:local"
    assert seq["command"] == ["python", "-m", "wwaa_services.ledger_node", "sequencer"]
    assert seq["environment"]["WWAA_SEQUENCER_BIND"].endswith(":7200")
    assert seq["environment"]["WWAA_HOOKS_BIND"].endswith(":7900")
    assert seq["environment"]["WWAA_DEMO_HOOKS"] == "${WWAA_DEMO_HOOKS:-0}"
    assert seq["environment"]["WWAA_HOOKS_TOKEN"] == "${WWAA_HOOKS_TOKEN:-}"
    assert ":7200/healthz" in seq["environment"]["WWAA_HEALTH"]
    assert ":7900/healthz" not in seq["environment"]["WWAA_HEALTH"]

    console = protocol["owner-console"]
    assert console["image"] == "wwaa-poc/protocol:local"
    assert console["command"] == ["python", "-m", "wwaa_services.owner_console"]
    assert console["environment"]["WWAA_COLD_SOCKET"] == "/run/wwaa/cold.sock"
    assert "Host" in " ".join(console["healthcheck"]["test"])

    insp = protocol["inspector"]
    assert insp["image"] == "wwaa-poc/protocol:local"
    assert insp["command"] == ["python", "-m", "wwaa_services.inspector"]
    assert "WWAA_PUBLIC_ORIGIN" in insp["environment"]
    assert "Host" in " ".join(insp["healthcheck"]["test"])


def test_real_agent_nodes_apps_and_scenario_runner_rendered_correctly():
    generator = load_generator()
    files = generator.render(generator.load_manifest(ROOT))
    protocol = json.loads(files["deploy/compose.protocol.yml"])["services"]
    apps = json.loads(files["deploy/compose.apps.yml"])["services"]
    harness = json.loads(files["deploy/compose.harness.yml"])["services"]

    expected_nodes = {
        "sam-node": ("sam", "sam", "wwaaa-client-app"),
        "alex-node": ("alex", "alex", "openstay-host-app"),
        "nomad-node": ("nomad", "nomad", "nomad-client-app"),
        "maya-node": ("maya", "maya", "turnover-oracle-app"),
    }
    for name, (rt, acct, app_id) in expected_nodes.items():
        node = protocol[name]
        env = node["environment"]
        assert node["image"] == "wwaa-poc/protocol:local"
        assert node["command"] == ["python", "-m", "wwaa_services.agent_node"]
        assert env["WWAA_RUNTIME"] == rt
        assert env["WWAA_SERVICE"] == name
        assert env["WWAA_ACCOUNT_ID"] == acct
        assert env["WWAA_APP_ID"] == app_id
        assert env["WWAA_GENESIS_PATH"] == "/etc/wwaa/genesis/genesis.json"
        assert env["WWAA_DATA_DIR"] == "/var/lib/wwaa/data"
        assert env["WWAA_SIGNER_SOCK_DIR"] == "/run/wwaa"
        assert env["WWAA_LEDGER_URL"].endswith(".6:7200")
        assert env["WWAA_APP_TOKEN_FILE"] == "/run/wwaa-token/app.token"
        assert env["WWAA_MAX_STATUS_AGE"] == "10"
        assert env["WWAA_DEMO_HOOKS"] == "${WWAA_DEMO_HOOKS:-0}"
        assert env["WWAA_HOOKS_TOKEN"] == "${WWAA_HOOKS_TOKEN:-}"
        assert env["WWAA_API_BIND"].endswith(":7100")
        assert env["WWAA_BORDER_BIND"].endswith(":7000")
        assert env["WWAA_HOOKS_BIND"].endswith(":7900")
        assert "WWAA_APP_TOKEN" not in env
        assert "WWAA_CONTROL_TOKEN" not in env
        assert "WWAA_LISTEN" not in env
        # CR-NODE-05: agent_node health check probes ONLY mesh :7000/healthz.
        health_urls = env["WWAA_HEALTH"].split(",")
        assert len(health_urls) == 1
        assert health_urls[0].endswith(":7000/healthz")
        assert ":7100" not in env["WWAA_HEALTH"]
        assert ":7900" not in env["WWAA_HEALTH"]

    expected_apps = {
        "wwaaa-client-app": ("wwaa-poc/app-wwaaa-client:local", "wwaaa_client", "http://sam-node:7100"),
        "openstay-host-app": ("wwaa-poc/app-openstay-host:local", "openstay_host", "http://alex-node:7100"),
        "nomad-client-app": ("wwaa-poc/app-nomad-client:local", "nomad_client", "http://nomad-node:7100"),
        "turnover-oracle-app": ("wwaa-poc/app-turnover-oracle:local", "turnover_oracle", "http://maya-node:7100"),
    }
    for name, (img, mod, node_url) in expected_apps.items():
        app = apps[name]
        env = app["environment"]
        assert app["image"] == img
        assert app["command"] == ["python", "-m", mod]
        assert env["WWAA_NODE_URL"] == node_url
        assert env["WWAA_APP_TOKEN_FILE"] == "/run/wwaa-token/app.token"
        assert "WWAA_PUBLIC_ORIGIN" in env
        assert "WWAA_UI_BIND" in env
        assert "WWAA_APP_TOKEN" not in env
        assert "WWAA_LISTEN" not in env
        hc = " ".join(app["healthcheck"]["test"])
        assert "/opt/wwaa-probe/probe.py" not in hc
        assert "urllib.request" in hc

    guest = apps["wwaaa-client-app"]
    assert guest["environment"]["WWAA_INSPECTOR_ORIGIN"] == (
        "http://inspector.localhost:${WWAA_PORT_INSPECTOR:-8080}"
    )
    assert set(guest["networks"]) == {"app-sam", "ui-wwaaa", "llm"}

    runner = harness["scenario-runner"]
    assert runner["image"] == "wwaa-poc/harness:local"
    assert runner["command"] == ["python", "-m", "scenarios.control"]
    assert runner["environment"]["WWAA_DEMO_FIXTURE_STATE"] == "off"
    assert runner["environment"]["WWAA_CONTROL_TOKEN"] == "${WWAA_HOOKS_TOKEN:-}"
    assert runner["environment"]["WWAA_SEQUENCER_HOOK_URL"] == "http://${WWAA_SUBNET_PREFIX:-10.213.77}.19:7900"
    assert runner["environment"]["WWAA_SAM_HOOK_URL"] == "http://${WWAA_SUBNET_PREFIX:-10.213.77}.20:7900"
    assert runner["environment"]["WWAA_ALEX_HOOK_URL"] == "http://${WWAA_SUBNET_PREFIX:-10.213.77}.22:7900"
    assert "WWAA_HOOKS_TOKEN" not in runner["environment"]
    assert "WWAA_APP_TOKEN" not in runner["environment"]
    assert "redteam-actor" not in (runner.get("depends_on") or {})
    assert "redteam-actor" not in (protocol["bootstrap"].get("depends_on") or {})


def test_flipping_image_from_stub_switches_to_module_and_self_contained_healthcheck():
    generator = load_generator()
    doc = generator.load_manifest(ROOT)
    service = doc["services"]["watchtower"]
    live = generator.render_service(doc, "watchtower", service)
    assert live["image"] == "wwaa-poc/protocol:local"
    service["image"] = generator.STUB_IMAGE
    service["stub_reason"] = "Explicit offline generator fixture"
    service["command"] = ["python", "-S", "/opt/wwaa-stub/stub.py", "serve"]
    stub = generator.render_service(doc, "watchtower", service)
    assert stub["command"] == service["command"]
    assert stub["environment"]["WWAA_LISTEN"] == "tcp:${WWAA_SUBNET_PREFIX:-10.213.77}.7:7310"
    assert "/opt/wwaa-probe/probe.py" in stub["healthcheck"]["test"]

    # Retain the old stub command to check that the real module takes precedence.
    service["image"] = live["image"]
    del service["stub_reason"]
    files = generator.render(doc)

    proto = json.loads(files["deploy/compose.protocol.yml"])["services"]
    wt = proto["watchtower"]
    assert wt == live
    assert wt["command"] == ["python", "-m", "wwaa_services.watchtower"]
    assert "WWAA_LISTEN" not in wt["environment"]
    assert "/opt/wwaa-probe/probe.py" not in " ".join(wt["healthcheck"]["test"])
    assert "urllib.request" in " ".join(wt["healthcheck"]["test"])


def test_optional_profiles_keep_rendering():
    generator = load_generator()
    files = generator.render(generator.load_manifest(ROOT))
    edge = json.loads(files["deploy/compose.edge.yml"])["services"]
    assert edge["edge-lan"]["profiles"] == ["lan"]
    assert edge["ollama-gateway"]["profiles"] == ["ollama"]

