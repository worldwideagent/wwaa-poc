"""Stand-in behaviour the topology smoke depends on. Files stay under /tmp."""
import importlib.util
import os
import socket
import threading

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.boundary]

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def load(name, relative):
    path = os.path.join(ROOT, relative)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_peer_verdict_allows_only_the_configured_uid():
    stub = load("stub", "deploy/stub/stub.py")
    assert stub.peer_verdict(5, 5) == "allow"
    assert stub.peer_verdict(5, 6) == "deny"
    assert stub.peer_verdict(5, None) == "deny"


def test_socketpair_ping_and_peer_cred():
    """SO_PEERCRED on a socketpair is this process. The pid is not the verdict."""
    stub = load("stub", "deploy/stub/stub.py")
    me = os.geteuid()

    def exchange(allowed, line):
        client, server = socket.socketpair()
        thread = threading.Thread(target=stub.handle_client, args=(server, allowed))
        thread.start()
        client.sendall(line)
        data = client.recv(64)
        thread.join(2)
        client.close()
        assert not thread.is_alive()
        return data

    assert exchange(me, b"ping\n").strip() == b"pong"
    assert exchange(me, b"peer\n").decode().strip() == f"allow {me}"
    assert exchange(me + 1, b"peer\n").decode().strip().startswith("deny ")


def test_parse_listen_rejects_a_wildcard():
    stub = load("stub", "deploy/stub/stub.py")
    with pytest.raises(ValueError):
        stub.parse_listen("tcp:0.0.0.0:7100")
    assert stub.parse_listen("tcp:10.213.77.2:7000,unix:/run/wwaa/delegate.sock") == [
        ("tcp", "10.213.77.2", 7000),
        ("unix", "/run/wwaa/delegate.sock"),
    ]


def test_assemble_genesis_catalogues_publics_and_rejects_the_secret_marker():
    stub = load("stub", "deploy/stub/stub.py")
    encoded = stub.assemble_genesis(
        {"b-holder": "stand-in-public\nservice=b\n", "a-holder": "stand-in-public\nservice=a\n"}
    )
    assert encoded.index("a-holder") < encoded.index("b-holder")
    assert "stand-in-genesis" in encoded
    assert "stand-in-secret" not in encoded
    with pytest.raises(ValueError):
        stub.assemble_genesis({"a-holder": "stand-in-secret\n"})


def test_bootstrap_is_idempotent_and_fails_on_a_different_catalogue(tmp_path, monkeypatch):
    stub = load("stub", "deploy/stub/stub.py")
    pub = tmp_path / "sam-signer"
    pub.mkdir()
    (pub / "public_keys.json").write_text('{"delegate":{"key_id":"s512:aa"}}\n', encoding="utf-8")
    cold = tmp_path / "cold-device"
    cold.mkdir()
    (cold / "cold_public_keys.json").write_text('{"sam":{"key_id":"s512:bb"}}\n', encoding="utf-8")
    val = tmp_path / "validator-1"
    val.mkdir()
    (val / "stand-in-public.txt").write_text("stand-in-public\nservice=validator-1\nuid=10003\n", encoding="utf-8")
    dest = tmp_path / "genesis"
    dest.mkdir()
    monkeypatch.setenv("WWAA_PUB_DIRS", ",".join([str(pub), str(cold), str(val)]))
    monkeypatch.setenv("WWAA_GENESIS_DIR", str(dest))
    stub.bootstrap()
    first = (dest / "genesis.json").read_text(encoding="utf-8")
    stub.bootstrap()
    assert (dest / "genesis.json").read_text(encoding="utf-8") == first
    assert "sam-signer" in first
    assert "cold-device" in first
    assert "validator-1" in first
    assert "stand-in-secret" not in first
    assert '"secret_key"' not in first
    (dest / "genesis.json").write_text("{}\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        stub.bootstrap()


def test_assemble_genesis_rejects_secret_key_json_field():
    stub = load("stub", "deploy/stub/stub.py")
    with pytest.raises(ValueError):
        stub.assemble_genesis({"sam-signer": '{"secret_key": "deadbeef"}'})


def test_stub_node_writes_token_file_0640_and_app_does_not(tmp_path, monkeypatch):
    stub = load("stub", "deploy/stub/stub.py")
    tok_path = tmp_path / "app.token"
    monkeypatch.delenv("WWAA_KEYS_DIR", raising=False)
    monkeypatch.delenv("WWAA_PUB_DIR", raising=False)
    monkeypatch.setenv("WWAA_APP_TOKEN_FILE", str(tok_path))
    monkeypatch.setenv("WWAA_RUNTIME", "sam")
    stub.write_standins("wwaaa-client-app", "20001")
    assert not tok_path.exists()
    stub.write_standins("sam-node", "10002")
    assert tok_path.read_text(encoding="utf-8") == "stub-token-sam\n"
    assert (tok_path.stat().st_mode & 0o777) == 0o640


def test_validate_public_export_accepts_public_and_rejects_secret_length():
    smoke = load("topo_smoke", "deploy/smoke/topo_smoke.py")
    good_json = (
        '{"delegate":{"key_id":"s512:' + "a" * 128 + '",'
        '"key":{"schema":"wwaa-poc/key/1","suite_id":"slh-dsa-shake-128f","public_key":"' + "00" * 32 + '"}}}'
    )
    ok, _detail = smoke.validate_public_export(
        [{"name": "public_keys.json", "size": len(good_json), "mode": "0o644"}],
        good_json,
        "public_keys.json",
        ("delegate",),
    )
    assert ok

    bad_len_json = (
        '{"delegate":{"key_id":"s512:' + "a" * 128 + '",'
        '"key":{"schema":"wwaa-poc/key/1","suite_id":"slh-dsa-shake-128f","public_key":"' + "00" * 64 + '"}}}'
    )
    ok2, _detail2 = smoke.validate_public_export(
        [{"name": "public_keys.json", "size": len(bad_len_json), "mode": "0o644"}],
        bad_len_json,
        "public_keys.json",
        ("delegate",),
    )
    assert not ok2

    ok3, _detail3 = smoke.validate_public_export(
        [{"name": "delegate.key", "size": 64, "mode": "0o600"}],
        good_json,
        "public_keys.json",
        ("delegate",),
    )
    assert not ok3


def test_stub_leaves_redteam_actor_pub_empty_for_real_bootstrap(tmp_path, monkeypatch):
    stub = load("stub", "deploy/stub/stub.py")
    keys = tmp_path / "keys"
    pub = tmp_path / "pub"
    keys.mkdir()
    pub.mkdir()
    monkeypatch.setenv("WWAA_KEYS_DIR", str(keys))
    monkeypatch.setenv("WWAA_PUB_DIR", str(pub))
    monkeypatch.delenv("WWAA_APP_TOKEN_FILE", raising=False)
    stub.write_standins("redteam-actor", "30003")
    assert list(pub.iterdir()) == []
    assert (keys / "stand-in-secret.txt").is_file()


def test_parse_chown_accepts_octal_modes_and_rejects_paths():
    volinit = load("volinit", "deploy/vol-init/volinit.py")
    assert volinit.parse_chown("sam-signer-keys:10001:10001:0700,genesis:10009:10009:0755") == [
        ("sam-signer-keys", 10001, 10001, 0o700),
        ("genesis", 10009, 10009, 0o755),
    ]
    with pytest.raises(ValueError):
        volinit.parse_chown("../keys:1:1:0700")
    with pytest.raises(ValueError):
        volinit.parse_chown("keys:1:1:070")
    with pytest.raises(ValueError):
        volinit.parse_chown("keys:1:1:0890")
    with pytest.raises(ValueError):
        volinit.parse_chown("")
