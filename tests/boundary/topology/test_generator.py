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
