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
    cold_hc = " ".join(cold["healthcheck"]["test"])
    assert "WWAA_READY_FILE" in cold_hc
    assert "S_ISSOCK" in cold_hc
    assert "Client" not in cold_hc
    assert ".connect(" not in cold_hc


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
    assert ":7200/healthz" in seq["environment"]["WWAA_HEALTH"]
    assert ":7900/healthz" not in seq["environment"]["WWAA_HEALTH"]

    console = protocol["owner-console"]
    assert console["image"] == "wwaa-poc/protocol:local"
    assert console["command"] == ["python", "-m", "wwaa_services.owner_console"]
    assert console["environment"]["WWAA_COLD_SOCKET"] == "/run/wwaa/cold.sock"
    assert "Host" in " ".join(console["healthcheck"]["test"])

    # inspector stays on stub pending CR-0D-INSPECTOR-01; flipping its image switches cleanly.
    doc_flip = generator.load_manifest(ROOT)
    doc_flip["services"]["inspector"]["image"] = "wwaa-poc/protocol:local"
    flipped = json.loads(generator.render(doc_flip)["deploy/compose.protocol.yml"])["services"]["inspector"]
    assert flipped["command"] == ["python", "-m", "wwaa_services.inspector"]
    assert "WWAA_PUBLIC_ORIGIN" in flipped["environment"]
    assert "Host" in " ".join(flipped["healthcheck"]["test"])


def test_flipping_image_from_stub_switches_to_module_and_self_contained_healthcheck():
    generator = load_generator()
    doc = generator.load_manifest(ROOT)
    doc["services"]["wwaaa-client-app"]["image"] = "wwaa-poc/app-wwaaa-client:local"
    doc["services"]["sam-node"]["image"] = "wwaa-poc/protocol:local"
    doc["services"]["scenario-runner"]["image"] = "wwaa-poc/harness:local"
    files = generator.render(doc)

    apps = json.loads(files["deploy/compose.apps.yml"])["services"]
    guest = apps["wwaaa-client-app"]
    assert guest["command"] == ["python", "-m", "wwaaa_client"]
    assert "WWAA_LISTEN" not in guest["environment"]
    assert "/opt/wwaa-probe/probe.py" not in " ".join(guest["healthcheck"]["test"])
    assert "urllib.request" in " ".join(guest["healthcheck"]["test"])

    proto = json.loads(files["deploy/compose.protocol.yml"])["services"]
    sam = proto["sam-node"]
    assert sam["command"] == ["python", "-m", "wwaa_services.agent_node"]
    assert "WWAA_LISTEN" not in sam["environment"]

    harness = json.loads(files["deploy/compose.harness.yml"])["services"]
    runner = harness["scenario-runner"]
    assert runner["command"] == ["python", "-m", "scenarios.control"]


def test_optional_profiles_keep_rendering():
    generator = load_generator()
    files = generator.render(generator.load_manifest(ROOT))
    edge = json.loads(files["deploy/compose.edge.yml"])["services"]
    assert edge["edge-lan"]["profiles"] == ["lan"]
    assert edge["ollama-gateway"]["profiles"] == ["ollama"]

