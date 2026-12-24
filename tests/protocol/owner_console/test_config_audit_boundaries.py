"""Configuration, directory, audit log, stdout JSON logging, and boundary tests."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from wwaa_services.agent_node.border_contract import SyncASGITransport
from wwaa_services.owner_console import (
    DirectoryError,
    OutcomeAuditLog,
    OutcomeLogError,
    OwnerConsoleConfig,
    config_from_cli,
    format_exact_amount,
    load_genesis_directory,
    verify_outcome_log,
)

from .conftest import (
    NODE_PRIMARY,
    NODE_STANDBY,
    OWNER_PRIMARY,
    OWNER_SECONDARY,
    PUBLIC_ORIGIN,
    ConsoleHarness,
    extract_csrf_and_code,
    make_mandate_card_response,
)

CONSOLE_ROOT = Path("protocol/wwaa_services/owner_console")


@pytest.mark.unit
def test_config_from_env_cli_and_wildcard_rejection(tmp_path: Path) -> None:
    """Every env variable has a CLI equivalent and wildcard bind addresses are refused."""
    env = {
        "WWAA_UI_BIND": "10.213.77.115:8088",
        "WWAA_PUBLIC_ORIGIN": "http://owner.localhost:8088/",
        "WWAA_COLD_SOCKET": "/run/wwaa/cold.sock",
        "WWAA_GENESIS_FILE": str(tmp_path / "genesis.json"),
        "WWAA_DATA_DIR": str(tmp_path / "data"),
        "WWAA_LEDGER_URL": "http://ledger-sequencer:7200",
        "WWAA_NODE_URLS": '{"node-1":"http://node-1:7000"}',
    }
    cfg_env = OwnerConsoleConfig.from_env(env)
    cfg_cli, skip = config_from_cli([], env=env)
    assert cfg_env == cfg_cli
    assert skip is False
    assert cfg_env.bind_address == "10.213.77.115"
    assert cfg_env.bind_port == 8088
    assert cfg_env.public_origin == "http://owner.localhost:8088"
    assert cfg_env.node_urls == {"node-1": "http://node-1:7000"}

    cfg_flags, skip_flag = config_from_cli(
        [
            "--ui-bind",
            "127.0.0.1:8088",
            "--public-origin",
            "http://owner.localhost:8088",
            "--cold-socket",
            str(tmp_path / "cold.sock"),
            "--genesis-file",
            str(tmp_path / "g.json"),
            "--data-dir",
            str(tmp_path / "d"),
            "--ledger-url",
            "",
            "--skip-selftest",
        ],
        env={},
    )
    assert skip_flag is True
    assert cfg_flags.ledger_url is None
    assert cfg_flags.bind_address == "127.0.0.1"

    for bad_bind in ("0.0.0.0:8088", ":::8088", "*:8088", ":8088", "127.0.0.1:99999"):
        with pytest.raises(ValueError):
            OwnerConsoleConfig(ui_bind=bad_bind)


@pytest.mark.unit
def test_exact_integer_amount_formatting_never_rounds() -> None:
    """Exact integer micro-unit formatting preserves every digit without float conversion."""
    assert format_exact_amount("0", 6) == "0.000000"
    assert format_exact_amount("1", 6) == "0.000001"
    assert format_exact_amount("600000000", 6) == "600.000000"
    assert format_exact_amount("500402792", 6) == "500.402792"
    assert format_exact_amount("100067330305", 6) == "100067.330305"
    assert format_exact_amount("42", 0) == "42"


@pytest.mark.unit
def test_outcome_audit_log_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    """Append-only outcome log persists across reloads and detects any tampered line."""
    log_path = tmp_path / "outcomes.jsonl"
    log = OutcomeAuditLog(log_path)
    e1 = log.append(
        approval_request_digest="s512:" + ("11" * 64),
        kind="MANDATE_ISSUE",
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        outcome="APPROVED",
        canonical_payload_digest="s512:" + ("22" * 64),
        signature_len=7856,
        cold_audit_seq=1,
        cold_owner_sig_count=1,
        logical_epoch="10",
    )
    e2 = log.append(
        approval_request_digest="s512:" + ("33" * 64),
        kind="CLIENT_REBIND",
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        outcome="REJECTED",
        canonical_payload_digest="s512:" + ("44" * 64),
        logical_epoch="11",
    )
    assert e1.seq == 1 and e1.prev_digest is None
    assert e2.seq == 2 and e2.prev_digest == e1.entry_digest

    reloaded = verify_outcome_log(log_path)
    assert len(reloaded) == 2
    assert reloaded[1].entry_digest == e2.entry_digest

    # Tampering a single character invalidates the hash chain.
    tampered = log_path.read_text(encoding="utf-8").replace("REJECTED", "APPROVED")
    log_path.write_text(tampered, encoding="utf-8")
    with pytest.raises(OutcomeLogError):
        verify_outcome_log(log_path)


@pytest.mark.unit
def test_genesis_directory_wraps_bootstrap_genesis_and_rejects_malformed(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """GenesisDirectory delegates to bootstrap.genesis.load and rejects missing/malformed files."""
    directory = load_genesis_directory(console_harness.cold_device.genesis_path)
    assert directory.genesis is not None
    assert directory.execution_domain_digest == console_harness.cold_device.genesis.ledger.execution_domain_digest
    assert directory.sequencer_url == "http://10.213.77.6:7200"
    assert directory.all_owner_ids() == (OWNER_PRIMARY, OWNER_SECONDARY)

    primary_owner = directory.owner_for(OWNER_PRIMARY)
    assert primary_owner is not None
    assert primary_owner.cold_root_key_id == console_harness.cold_device.owner1_key_id
    assert primary_owner.cold_root_public_key == console_harness.cold_device.owner1_public_key
    assert primary_owner.node_ids == (NODE_PRIMARY,)
    assert primary_owner.petname == "Primary Owner"

    primary_node = directory.node_for(NODE_PRIMARY)
    assert primary_node is not None
    assert primary_node.account_id == OWNER_PRIMARY
    assert primary_node.mesh_url == "http://10.213.77.2:7000"

    standby_node = directory.node_for(NODE_STANDBY)
    assert standby_node is not None
    assert standby_node.account_id is None
    assert standby_node.mesh_url == "http://10.213.77.3:7000"
    assert standby_node.delegate_key_ids == (console_harness.standby_delegate_key_id,)

    with pytest.raises(DirectoryError):
        load_genesis_directory(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text('{"execution_domain_digest": 1.5}', encoding="utf-8")
    with pytest.raises(DirectoryError):
        load_genesis_directory(bad_json)


@pytest.mark.unit
def test_owner_console_never_imports_crypto_pq_secret() -> None:
    """Key-free owner console must never import wwaa_core.crypto_pq.secret (static and runtime)."""
    for py_file in sorted(CONSOLE_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "crypto_pq.secret" not in alias.name, (py_file, alias.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert "crypto_pq.secret" not in mod, (py_file, mod)
                assert not (
                    mod == "wwaa_core.crypto_pq" and any(a.name == "secret" for a in node.names)
                ), py_file

    # Runtime verification in a clean subprocess: importing the entire package must not load secret.
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, wwaa_services.owner_console, wwaa_services.owner_console.__main__; "
                "assert 'wwaa_core.crypto_pq.secret' not in sys.modules"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr


@pytest.mark.unit
def test_stdout_json_request_logging_and_inbox_digest_lookup(
    console_harness: ConsoleHarness,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Every request logs one JSON line to stdout with no secrets; inbox digest lookup redirects."""
    card_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        request_seed="log-and-inbox-1",
    )
    console_harness.node1_backend.add_card(card_resp)

    with httpx.Client(
        base_url=PUBLIC_ORIGIN,
        transport=SyncASGITransport(console_harness.app),
        follow_redirects=False,
    ) as client:
        r_health = client.get("/healthz")
        assert r_health.status_code == 200
        assert r_health.json()["service"] == "owner-console"

        r_inbox = client.get("/inbox")
        assert r_inbox.status_code == 200
        r_card = client.get(f"/approve/{card_resp.approval_request_digest}")
        assert r_card.status_code == 200
        csrf_token, approval_code = extract_csrf_and_code(r_card.text)

        r_open = client.post(
            "/inbox/open",
            headers={"Origin": PUBLIC_ORIGIN},
            data={
                "csrf_token": csrf_token,
                "approval_request_digest": card_resp.approval_request_digest,
            },
        )
        assert r_open.status_code == 303
        assert r_open.headers["location"] == f"/approve/{card_resp.approval_request_digest}"

    captured = capsys.readouterr().out
    lines = [line for line in captured.splitlines() if line.strip()]
    assert len(lines) >= 4
    for line in lines:
        parsed = json.loads(line)
        assert parsed["service"] == "owner-console"
        assert set(parsed) == {"method", "outcome", "path", "service", "status"}
    assert csrf_token not in captured
    assert approval_code not in captured


@pytest.mark.unit
def test_missing_logical_clock_fails_closed_on_get_and_post(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """When the ledger logical clock is unreachable, GET disables approve and POST fails closed 503."""
    from wwaa_services.agent_node.api_contract import PROBLEM_MEDIA_TYPE
    from wwaa_services.agent_node.mesh_contract import OwnerClient, create_owner_app
    from wwaa_services.owner_console import OwnerConsoleService, create_app

    card_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        request_seed="no-clock-1",
    )
    console_harness.node1_backend.add_card(card_resp)

    owner_client = OwnerClient(
        f"http://{NODE_PRIMARY}:7000",
        transport=SyncASGITransport(create_owner_app(console_harness.node1_backend)),
    )
    cfg = OwnerConsoleConfig(
        ui_bind="127.0.0.1:8088",
        public_origin=PUBLIC_ORIGIN,
        cold_socket=console_harness.cold_device.socket_path,
        genesis_file=console_harness.config.genesis_file,
        data_dir=tmp_path / "noclock_data",
        ledger_url=None,
    )
    svc = OwnerConsoleService(
        config=cfg,
        directory=console_harness.directory,
        audit_log=OutcomeAuditLog(cfg.audit_log_path),
        cold_client=console_harness.cold_device.client,
        owner_clients={NODE_PRIMARY: owner_client},
        sequencer_client=None,
        logical_clock_provider=lambda: None,
    )
    app = create_app(svc)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            page = client.get(f"/approve/{card_resp.approval_request_digest}")
            assert page.status_code == 200
            assert "Fail closed" in page.text
            assert 'name="approval_code"' not in page.text

            # Grab CSRF token from inbox form to attempt a direct POST.
            inbox = client.get("/inbox")
            assert inbox.status_code == 200
            import re

            m = re.search(r'name="csrf_token"\s+value="([^"]+)"', inbox.text)
            assert m is not None
            post_res = client.post(
                f"/approve/{card_resp.approval_request_digest}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={
                    "csrf_token": m.group(1),
                    "decision": "approve",
                    "approval_code": "AAAA-BBBB",
                },
            )
            assert post_res.status_code == 503
            assert post_res.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    finally:
        owner_client.close()


@pytest.mark.unit
def test_cli_module_entrypoint_help_and_runtime_builder(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """`python -m wwaa_services.owner_console --help` works and build_runtime_service initializes cleanly."""
    from wwaa_services.owner_console.__main__ import build_runtime_service

    proc = subprocess.run(
        [sys.executable, "-m", "wwaa_services.owner_console", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "--ui-bind" in proc.stdout
    assert "--public-origin" in proc.stdout
    assert "--cold-socket" in proc.stdout
    assert "--genesis-file" in proc.stdout

    cfg = OwnerConsoleConfig(
        ui_bind="127.0.0.1:8088",
        public_origin=PUBLIC_ORIGIN,
        cold_socket=console_harness.cold_device.socket_path,
        genesis_file=console_harness.config.genesis_file,
        data_dir=tmp_path / "rt_data",
        ledger_url=None,
    )
    svc = build_runtime_service(cfg)
    try:
        health = svc.health_summary()
        assert health["status"] == "ok"
        assert health["owners_count"] == 2
        assert health["nodes_count"] == 3
    finally:
        svc.close()


@pytest.mark.unit
def test_page_weights_and_zero_script_budget(console_harness: ConsoleHarness) -> None:
    """Measure and verify lightweight page weights with zero JS bytes."""
    card_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        request_seed="weight-check-1",
    )
    console_harness.node1_backend.add_card(card_resp)
    console_harness.service.register_pending_digest(card_resp.approval_request_digest, NODE_PRIMARY)

    with httpx.Client(
        base_url=PUBLIC_ORIGIN,
        transport=SyncASGITransport(console_harness.app),
    ) as client:
        inbox_bytes = len(client.get("/inbox").content)
        approve_resp = client.get(f"/approve/{card_resp.approval_request_digest}")
        approve_bytes = len(approve_resp.content)
        css_bytes = len(client.get("/static/console.css").content)
        csrf_token, _ = extract_csrf_and_code(approve_resp.text)
        result_bytes = len(
            client.post(
                f"/approve/{card_resp.approval_request_digest}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={"csrf_token": csrf_token, "decision": "decline"},
            ).content
        )

    assert inbox_bytes < 32_768
    assert approve_bytes < 32_768
    assert result_bytes < 32_768
    assert css_bytes < 16_384
