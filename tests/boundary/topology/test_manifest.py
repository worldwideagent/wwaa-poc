"""Manifest self-consistency. No Docker: the file is the topology."""
import copy
import importlib.util
import json
import os

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.boundary]

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def load_checker():
    path = os.path.join(ROOT, "tools", "manifest_check.py")
    spec = importlib.util.spec_from_file_location("manifest_check", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def manifest():
    with open(os.path.join(ROOT, "deploy", "services.manifest.json"), encoding="utf-8") as handle:
        return json.load(handle)


def endpoint(document, service, network):
    for item in document["services"][service]["endpoints"]:
        if item["network"] == network:
            return item
    raise KeyError(network)


def test_manifest_is_closed():
    checker = load_checker()
    doc = manifest()
    assert checker.validate_manifest(doc) == []
    assert all(service["image"] != "wwaa-poc/stub:local" and not service.get("stub_reason")
               for service in doc["services"].values())


def test_duplicate_address_is_rejected():
    document = manifest()
    endpoint(document, "sam-node", "mesh")["octet"] = endpoint(document, "alex-node", "mesh")["octet"]
    errors = load_checker().validate_manifest(document)
    assert any("duplicate address" in item for item in errors)


def test_address_outside_subnet_is_rejected():
    document = manifest()
    endpoint(document, "sam-node", "mesh")["octet"] = 200
    errors = load_checker().validate_manifest(document)
    assert any("outside" in item for item in errors)


def test_gateway_address_is_rejected():
    document = manifest()
    endpoint(document, "sam-node", "mesh")["octet"] = 1
    errors = load_checker().validate_manifest(document)
    assert any("gateway" in item for item in errors)


def test_overlapping_subnet_is_rejected():
    document = manifest()
    document["networks"]["hooks"]["subnet"] = document["networks"]["mesh"]["subnet"]
    errors = load_checker().validate_manifest(document)
    assert any("overlap" in item for item in errors)


def test_second_key_holder_is_rejected():
    document = manifest()
    document["services"]["sam-node"]["volume_mounts"].append(
        {"volume": "sam-signer-keys", "path": "/tmp/keys", "access": "ro"}
    )
    errors = load_checker().validate_manifest(document)
    assert any("key volume" in item for item in errors)


def test_network_member_must_match_both_sides():
    document = manifest()
    document["networks"]["mesh"]["members"].remove("sam-node")
    errors = load_checker().validate_manifest(document)
    assert any("network member" in item for item in errors)


def test_published_port_must_be_loopback_on_the_proxy():
    document = manifest()
    document["published_ports"][0]["host_ip"] = "0.0.0.0"
    errors = load_checker().validate_manifest(document)
    assert any("published" in item for item in errors)


def test_signer_network_mode_is_closed():
    document = manifest()
    del document["services"]["sam-signer"]["network_mode"]
    errors = load_checker().validate_manifest(document)
    assert any("network_mode" in item for item in errors)


def test_milestone_set_is_closed():
    document = manifest()
    document["services"]["sam-node"]["milestone"] = "M9"
    errors = load_checker().validate_manifest(document)
    assert any("milestone" in item for item in errors)


def test_signer_socket_paths_are_closed():
    document = manifest()
    document["services"]["sam-signer"]["sockets"][0]["path"] = "/tmp/other.sock"
    errors = load_checker().validate_manifest(document)
    assert any("socket path" in item for item in errors)


def test_deepcopy_does_not_share_with_the_file():
    """A mutation helper must not be able to rewrite the committed manifest."""
    original = manifest()
    document = copy.deepcopy(original)
    document["services"]["sam-node"]["milestone"] = "M9"
    assert manifest()["services"]["sam-node"]["milestone"] == original["services"]["sam-node"]["milestone"]


def test_env_example_declares_every_published_port_and_subnet_prefix():
    checker = load_checker()
    doc = manifest()
    env_example = checker.parse_env_file(os.path.join(ROOT, ".env.example"))
    prefix = doc["prefix"]
    assert env_example.get(prefix["env"]) == prefix["default"]
    for item in doc["published_ports"]:
        assert env_example.get(item["env"]) == str(item["default"])


def test_token_volume_isolation_and_mode_are_enforced():
    checker = load_checker()

    # World-readable token volume is rejected.
    doc = manifest()
    doc["volumes"]["sam-token"]["mode"] = "0755"
    assert any("token volume sam-token mode" in e for e in checker.validate_manifest(doc))

    # An app mounting a second runtime's token volume is rejected.
    doc2 = manifest()
    doc2["services"]["wwaaa-client-app"]["volume_mounts"].append(
        {"volume": "alex-token", "path": "/run/other-token", "access": "ro"}
    )
    errors = checker.validate_manifest(doc2)
    assert any("token" in e for e in errors)

    # Sharing one token supplementary gid with an unrelated service is rejected.
    doc3 = manifest()
    doc3["services"]["openstay-host-app"]["group_add"].append("10031")
    errors3 = checker.validate_manifest(doc3)
    assert any("token volume sam-token group 10031" in e for e in errors3)

    # Missing WWAA_APP_TOKEN_FILE is rejected.
    doc4 = manifest()
    del doc4["services"]["wwaaa-client-app"]["environment"]["WWAA_APP_TOKEN_FILE"]
    errors4 = checker.validate_manifest(doc4)
    assert any("WWAA_APP_TOKEN_FILE" in e for e in errors4)


def test_every_service_declares_a_valid_module_field():
    checker = load_checker()
    doc = manifest()
    del doc["services"]["wwaaa-client-app"]["module"]
    assert any("missing the module field" in e for e in checker.validate_manifest(doc))

    doc2 = manifest()
    doc2["services"]["sam-signer"]["module"] = "Not A Module!"
    assert any("invalid module" in e for e in checker.validate_manifest(doc2))


def test_seed_peers_file_matches_manifest_and_detects_drift():
    checker = load_checker()
    doc = manifest()
    peers = checker.load_peers_file(ROOT)
    assert checker.validate_peers_match(doc, peers) == []

    drifted = copy.deepcopy(peers)
    drifted["validators"]["validator-1"]["port"] = 7399
    errors = checker.validate_peers_match(doc, drifted)
    assert any("validator-1" in e for e in errors)

    drifted2 = copy.deepcopy(peers)
    drifted2["nodes"]["sam-node"]["address"] = "10.213.77.99"
    errors2 = checker.validate_peers_match(doc, drifted2)
    assert any("sam-node" in e for e in errors2)


def test_stack_refuses_test_signing_profile_on_validators_and_bootstrap():
    checker = load_checker()
    doc = manifest()
    doc["services"]["validator-1"]["environment"]["WWAA_SIGNING_PROFILE"] = "test-128f"
    assert any("production-128s" in e for e in checker.validate_manifest(doc))

    doc2 = manifest()
    doc2["services"]["bootstrap"]["environment"]["WWAA_SIGNING_PROFILE"] = "test-128f"
    assert any("production-128s" in e for e in checker.validate_manifest(doc2))


def test_no_m0_or_m1_service_uses_stub_and_later_stubs_have_reason():
    checker = load_checker()
    doc = manifest()
    doc["services"]["sam-node"]["image"] = "wwaa-poc/stub:local"
    doc["services"]["sam-node"]["stub_reason"] = "test"
    assert any("must not use the stub image" in e for e in checker.validate_manifest(doc))

    doc2 = manifest()
    doc2["services"]["watchtower"]["image"] = "wwaa-poc/stub:local"
    assert any("without a stub_reason" in e for e in checker.validate_manifest(doc2))
    doc2["services"]["watchtower"]["stub_reason"] = "Explicit offline topology fixture"
    assert checker.validate_manifest(doc2) == []


def test_no_secret_tokens_in_manifest_environment():
    checker = load_checker()
    # WWAA_APP_TOKEN is banned everywhere, literal or interpolated.
    for svc, val in (
        ("wwaaa-client-app", "not-allowed"),
        ("wwaaa-client-app", "${WWAA_APP_TOKEN:-}"),
        ("sam-node", "not-allowed"),
    ):
        doc = manifest()
        doc["services"][svc]["environment"]["WWAA_APP_TOKEN"] = val
        assert any("WWAA_APP_TOKEN" in e for e in checker.validate_manifest(doc))

    # Literal values or non-empty defaults on hooks/control tokens are rejected.
    for svc, var, bad_val in (
        ("sam-node", "WWAA_HOOKS_TOKEN", "not-allowed"),
        ("sam-node", "WWAA_HOOKS_TOKEN", "${WWAA_HOOKS_TOKEN:-default}"),
        ("ledger-sequencer", "WWAA_HOOKS_TOKEN", "literal-token"),
        ("scenario-runner", "WWAA_CONTROL_TOKEN", "not-allowed"),
        ("scenario-runner", "WWAA_CONTROL_TOKEN", "${WWAA_CONTROL_TOKEN:-}"),
        ("redteam-actor", "WWAA_CONTROL_TOKEN", "not-allowed"),
    ):
        doc = manifest()
        doc["services"][svc]["environment"][var] = bad_val
        assert any(var in e for e in checker.validate_manifest(doc))

    # The exact interpolation string is still rejected outside each token's allowlist.
    for svc, var in (
        ("wwaaa-client-app", "WWAA_HOOKS_TOKEN"),
        ("wwaaa-client-app", "WWAA_CONTROL_TOKEN"),
        ("inspector", "WWAA_HOOKS_TOKEN"),
        ("owner-console", "WWAA_CONTROL_TOKEN"),
        ("validator-1", "WWAA_HOOKS_TOKEN"),
        ("sam-signer", "WWAA_HOOKS_TOKEN"),
        ("sam-node", "WWAA_CONTROL_TOKEN"),
        ("ledger-sequencer", "WWAA_CONTROL_TOKEN"),
        ("scenario-runner", "WWAA_HOOKS_TOKEN"),
        ("redteam-actor", "WWAA_HOOKS_TOKEN"),
    ):
        doc = manifest()
        doc["services"][svc]["environment"][var] = "${WWAA_HOOKS_TOKEN:-}"
        assert any(var in e for e in checker.validate_manifest(doc))


def test_m1_cannot_depend_on_later_milestone_service():
    checker = load_checker()
    doc = manifest()
    doc["services"]["scenario-runner"]["depends_on"].append(
        {"service": "redteam-actor", "condition": "service_healthy"}
    )
    assert any("must not depend on later-milestone" in e for e in checker.validate_manifest(doc))


def test_real_agent_node_requires_explicit_config_and_interpolated_hooks():
    checker = load_checker()
    doc = manifest()
    del doc["services"]["sam-node"]["environment"]["WWAA_ACCOUNT_ID"]
    assert any("missing required agent_node env WWAA_ACCOUNT_ID" in e for e in checker.validate_manifest(doc))

    for bad_hooks in ("0", "1", "${WWAA_DEMO_HOOKS:-1}"):
        doc2 = manifest()
        doc2["services"]["sam-node"]["environment"]["WWAA_DEMO_HOOKS"] = bad_hooks
        assert any("WWAA_DEMO_HOOKS" in e for e in checker.validate_manifest(doc2))

    # Nodes, sequencer and runner must carry the exact hooks interpolation strings.
    doc3 = manifest()
    for node_name in ("sam-node", "nomad-node", "alex-node", "maya-node"):
        env = doc3["services"][node_name]["environment"]
        assert env["WWAA_DEMO_HOOKS"] == "${WWAA_DEMO_HOOKS:-0}"
        assert env["WWAA_HOOKS_TOKEN"] == "${WWAA_HOOKS_TOKEN:-}"
    seq_env = doc3["services"]["ledger-sequencer"]["environment"]
    assert seq_env["WWAA_DEMO_HOOKS"] == "${WWAA_DEMO_HOOKS:-0}"
    assert seq_env["WWAA_HOOKS_TOKEN"] == "${WWAA_HOOKS_TOKEN:-}"
    runner_env = doc3["services"]["scenario-runner"]["environment"]
    assert runner_env["WWAA_CONTROL_TOKEN"] == "${WWAA_HOOKS_TOKEN:-}"
    assert runner_env["WWAA_SEQUENCER_HOOK_URL"] == "http://${WWAA_SUBNET_PREFIX:-10.213.77}.19:7900"
    assert runner_env["WWAA_SAM_HOOK_URL"] == "http://${WWAA_SUBNET_PREFIX:-10.213.77}.20:7900"
    assert runner_env["WWAA_ALEX_HOOK_URL"] == "http://${WWAA_SUBNET_PREFIX:-10.213.77}.22:7900"
    assert runner_env["WWAA_DEMO_FIXTURE_STATE"] == "off"


def test_make_web_target_enables_hooks_without_wiping_volumes_or_writing_env():
    with open(os.path.join(ROOT, "mk", "0D.mk"), encoding="utf-8") as handle:
        mk_text = handle.read()
    assert "web:" in mk_text
    assert "WWAA_DEMO_HOOKS=1" in mk_text
    assert "WWAA_HOOKS_TOKEN=" in mk_text
    assert "secrets.token_urlsafe(32)" in mk_text
    assert "$(MAKE) up" in mk_text
    assert "make down VOLUMES=1" in mk_text
    assert ".env" not in mk_text
    # Plain `up:` must not set WWAA_DEMO_HOOKS=1.
    up_block = mk_text.split("\nup:\n", 1)[1].split("\n\n", 1)[0]
    assert "WWAA_DEMO_HOOKS" not in up_block
    assert "WWAA_HOOKS_TOKEN" not in up_block


def test_topo_smoke_probes_demo_v1_log_route():
    with open(os.path.join(ROOT, "deploy", "smoke", "topo_smoke.py"), encoding="utf-8") as handle:
        smoke_text = handle.read()
    assert "/hooks/v1/log" not in smoke_text
    assert "/demo/v1/log" in smoke_text


def test_signers_require_genesis_path_and_standby_nomad_omits_account_id():
    checker = load_checker()

    doc = manifest()
    del doc["services"]["sam-signer"]["environment"]["WWAA_GENESIS_PATH"]
    assert any("WWAA_GENESIS_PATH" in e for e in checker.validate_manifest(doc))

    doc2 = manifest()
    doc2["services"]["nomad-signer"]["environment"]["WWAA_ACCOUNT_ID"] = "sam"
    assert any("standby nomad-signer must not set WWAA_ACCOUNT_ID" in e for e in checker.validate_manifest(doc2))

    doc3 = manifest()
    del doc3["services"]["cold-device"]["environment"]["WWAA_SEED_FILE"]
    assert any("WWAA_SEED_FILE" in e for e in checker.validate_manifest(doc3))

    doc4 = manifest()
    doc4["services"]["bootstrap"]["environment"]["WWAA_ALLOW_UNSIGNED_ACCEPTANCES"] = "1"
    assert any("WWAA_ALLOW_UNSIGNED_ACCEPTANCES" in e for e in checker.validate_manifest(doc4))


def test_guest_app_declares_inspector_origin_and_runner_resolves_inspector_via_harness():
    checker = load_checker()
    expected = "http://inspector.localhost:${WWAA_PORT_INSPECTOR:-8080}"

    doc = manifest()
    guest = doc["services"]["wwaaa-client-app"]
    assert guest["environment"].get("WWAA_INSPECTOR_ORIGIN") == expected
    # Plain navigation link only (RELEASE-14): guest app must not join ui-inspector or mesh.
    guest_nets = {ep["network"] for ep in guest["endpoints"]}
    assert "ui-inspector" not in guest_nets
    assert "mesh" not in guest_nets

    # scenario-runner already resolves inspector.localhost via edge-proxy's harness alias.
    harness_ep = endpoint(doc, "edge-proxy", "harness")
    assert "inspector.localhost" in (harness_ep.get("aliases") or [])

    # Missing or drifted WWAA_INSPECTOR_ORIGIN on wwaaa-client-app is rejected.
    doc_missing = manifest()
    doc_missing["services"]["wwaaa-client-app"]["environment"].pop("WWAA_INSPECTOR_ORIGIN", None)
    assert any("WWAA_INSPECTOR_ORIGIN" in e for e in checker.validate_manifest(doc_missing))

    for bad_origin in (
        "http://inspector.localhost:8080",
        "http://127.0.0.1:${WWAA_PORT_INSPECTOR:-8080}",
        "http://evil.invalid:${WWAA_PORT_INSPECTOR:-8080}",
    ):
        doc_bad = manifest()
        doc_bad["services"]["wwaaa-client-app"]["environment"]["WWAA_INSPECTOR_ORIGIN"] = bad_origin
        assert any("WWAA_INSPECTOR_ORIGIN" in e for e in checker.validate_manifest(doc_bad))





