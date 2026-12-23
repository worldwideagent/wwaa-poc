"""Stage 1 tests: config, append-only SQLite store, route table snapshots, auth & port isolation."""

from __future__ import annotations

import json
import sqlite3
import stat
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.broker.budget import BudgetKey, BudgetLedger, BudgetReservation, reserve
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_services.agent_node import (
    AgentNodeConfig,
    BindEndpoint,
    build_node_apps,
    ensure_app_token,
    parse_bind,
)
from wwaa_services.agent_node.api_contract import CallerAuth
from wwaa_services.agent_node.store import NodeStore

from tests.protocol.node.conftest import REPO_ROOT, NodeTestCluster

OPENAPI_DIR = REPO_ROOT / "protocol" / "schemas" / "openapi"


def _route_table(openapi_doc: dict[str, Any]) -> set[tuple[str, str]]:
    """Extract ``(METHOD, path)`` pairs from an OpenAPI 3.x document."""
    routes: set[tuple[str, str]] = set()
    for path, methods in (openapi_doc.get("paths") or {}).items():
        for method in methods:
            if method.lower() in {"get", "post", "put", "patch", "delete", "head", "options"}:
                routes.add((method.upper(), path))
    return routes


def _load_snapshot_routes(filename: str) -> set[tuple[str, str]]:
    doc = json.loads((OPENAPI_DIR / filename).read_text(encoding="utf-8"))
    return _route_table(doc)


def test_stage1_config_env_cli_and_wildcard_rejection(tmp_path: Path) -> None:
    """Config parses env + CLI flags and refuses wildcard bind addresses."""
    for bad in ("0.0.0.0:7100", ":::7000", "[::]:7000", "*:7900", "127.0.0.1:0", "not-a-bind"):
        with pytest.raises(ValueError):
            parse_bind(bad, field_name="WWAA_API_BIND")

    env = {
        "WWAA_SERVICE": "test-node",
        "WWAA_ACCOUNT_ID": "acct-alpha",
        "WWAA_RUNTIME": "alpha",
        "WWAA_DATA_DIR": str(tmp_path / "data"),
        "WWAA_GENESIS_PATH": str(tmp_path / "genesis.json"),
        "WWAA_SIGNER_SOCK_DIR": str(tmp_path / "socks"),
        "WWAA_LEDGER_URL": "http://ledger-sequencer:7200",
        "WWAA_API_BIND": "127.0.0.1:7111",
        "WWAA_BORDER_BIND": "127.0.0.1:7011",
        "WWAA_HOOKS_BIND": "127.0.0.1:7911",
        "WWAA_APP_TOKEN_FILE": str(tmp_path / "tok" / "app.token"),
        "WWAA_DEMO_HOOKS": "1",
        "WWAA_HOOKS_TOKEN": "hooks-secret-xyz",
    }
    cfg = AgentNodeConfig.from_env_and_args([], env=env)
    assert cfg.node_id == "test-node"
    assert cfg.account_id == "acct-alpha"
    assert cfg.api_bind.address == "127.0.0.1"
    assert cfg.api_bind.port == 7111
    assert cfg.demo_hooks_enabled is True
    assert cfg.hooks_token == "hooks-secret-xyz"

    # CLI flags override environment variables.
    cfg_cli = AgentNodeConfig.from_env_and_args(
        ["--api-bind", "127.0.0.1:7122", "--no-demo-hooks"],
        env=env,
    )
    assert cfg_cli.api_bind.port == 7122
    assert cfg_cli.demo_hooks_enabled is False


def test_stage1_app_token_generated_mode_0440_and_persisted(tmp_path: Path) -> None:
    """First start generates a persistent token file with mode 0440 and reuses it on restart."""
    token_path = tmp_path / "tokens" / "app.token"
    cfg = AgentNodeConfig(
        runtime_id="alpha",
        node_id="alpha-node",
        account_id="acct-alpha",
        app_id="alpha-app",
        genesis_path=tmp_path / "genesis.json",
        data_dir=tmp_path / "data",
        signer_sock_dir=tmp_path / "socks",
        ledger_url="http://ledger-sequencer:7200",
        console_origin="http://owner.localhost:8088",
        api_bind=BindEndpoint("127.0.0.1", 7100),
        border_bind=BindEndpoint("127.0.0.1", 7000),
        hooks_bind=BindEndpoint("127.0.0.1", 7900),
        app_token_file=token_path,
    )
    first = ensure_app_token(cfg)
    assert len(first) >= 32
    mode = stat.S_IMODE(token_path.stat().st_mode)
    assert mode == 0o440
    # Second call reads the same token without rotating it.
    second = ensure_app_token(cfg)
    assert second == first


def test_a_reservation_made_again_is_stored_as_it_is_now(tmp_path: Path) -> None:
    """The same id can come back with another mandate or amount. The store must not bring back the old one."""
    store = NodeStore(tmp_path / "node.sqlite3")
    try:
        for authority, amount in (("budget-old", 5), ("budget-new", 7)):
            key = BudgetKey(principal_id="alex", budget_authority_id=authority, asset_id=FIXTURE_ASSET_ID)
            made = BudgetReservation(
                reservation_id="res:op", key=key, operation_id="op", amount=amount, fee_amount=1, term_cid=None
            )
            with store.write_tx():
                store.save_budget_ledger(reserve(BudgetLedger.empty(), made, 10))
            assert store.load_budget_ledger("alex").reservations == (("res:op", made),)
            # Outside of a transaction another thread could reserve between the load and the save.
            with pytest.raises(RuntimeError, match="in one write_tx"):
                store.save_budget_ledger(BudgetLedger.empty())
            assert store.load_budget_ledger("alex").reservations == (("res:op", made),)
            with store.write_tx():
                store.save_budget_ledger(BudgetLedger.empty())
            assert store.load_budget_ledger("alex").reservations == ()
    finally:
        store.close()


def test_only_a_withdrawn_question_is_asked_again(tmp_path: Path) -> None:
    """What the owner has answered remains answered, also if the answer arrives while the node asks."""
    store = NodeStore(tmp_path / "node.sqlite3")
    try:
        for answer, later in (("PENDING", "PENDING"), ("EXPIRED", "PENDING"), ("APPROVED",) * 2, ("REJECTED",) * 2):
            store.save_approval_request(
                approval_request_digest=answer, kind="ACTION_APPROVAL", subject_digest=answer, status="PENDING",
                expires_at="9", card={}, canonical_payload_b64="", canonical_payload_digest=answer, epoch=1,
            )
            if answer != "PENDING":
                assert store.resolve_approval(approval_request_digest=answer, status=answer)
            store.ask_again(answer, card={"operation_id": "op"}, epoch=2)
            row = store.get_approval(answer)
            assert row is not None
            asked = answer == "EXPIRED"
            assert (row["status"], row["recorded_epoch"], bool(row["card"])) == (later, 2 if asked else 1, asked)
    finally:
        store.close()


def test_stage1_store_append_only_triggers(tmp_path: Path) -> None:
    """Evidence tables (flow_log, events, operation_history, hook_log) refuse UPDATE and DELETE."""
    store = NodeStore(tmp_path / "node.sqlite3")
    try:
        store.append_flow_log(
            operation_id="op-test-1",
            proposal_id="prop-1",
            action_kind="DISCOVER",
            decision="ALLOW",
            sub_state=None,
            reason_codes=[],
            stage="CONFIRMED",
            action_intent_digest="s512:" + "aa" * 64,
            term_cid=None,
            signer_invoked=True,
            epoch=0,
        )
        store.append_event(
            kind="operation.updated",
            operation_id="op-test-1",
            episode_id=None,
            term_cid=None,
            sealed_id=None,
            verification={"verified": True},
            payload={"ok": True},
        )
        store.append_operation_history(
            operation_id="op-test-1",
            from_stage="DRAFT",
            to_stage="SENT",
            event_name="SEND",
            epoch=0,
        )
        store.append_hook_log(
            hook_kind="drop_ack_once",
            active=True,
            reason="armed",
            epoch=0,
        )

        for table in ("flow_log", "events", "operation_history", "hook_log"):
            with pytest.raises(sqlite3.IntegrityError):
                store._conn.execute(f"DELETE FROM {table}")
            col = {
                "flow_log": "decision",
                "events": "kind",
                "operation_history": "event_name",
                "hook_log": "reason",
            }[table]
            with pytest.raises(sqlite3.IntegrityError):
                store._conn.execute(f"UPDATE {table} SET {col} = 'tampered'")
    finally:
        store.close()


def test_stage1_live_route_tables_equal_committed_snapshots(cluster: NodeTestCluster) -> None:
    """Boundary Rule 12: every listener's live route table matches its committed OpenAPI snapshot."""
    # 1. Local Agent API listener (port 7100)
    expected_api = _load_snapshot_routes("local_agent_api.v1.openapi.json")
    live_api = _route_table(cluster.sam.api_app.openapi())
    assert live_api == expected_api

    # 2. Mesh listener (port 7000) = border + owner + inspect (no extra routes)
    expected_mesh = (
        _load_snapshot_routes("wwap_border.v1.openapi.json")
        | _load_snapshot_routes("owner.v1.openapi.json")
        | _load_snapshot_routes("inspect.v1.openapi.json")
    )
    live_mesh = _route_table(cluster.sam.mesh_app.openapi())
    assert live_mesh == expected_mesh

    # 3. Demo hooks listener (port 7900) when enabled vs disabled
    expected_hooks_on = _load_snapshot_routes("hooks_node.v1.openapi.json")
    live_hooks_on = _route_table(cluster.sam.hooks_app.openapi())
    assert live_hooks_on == expected_hooks_on

    apps_off = build_node_apps(cluster.sam.engine, hooks_enabled=False)
    assert _route_table(apps_off.hooks_app.openapi()) == set()

    # 4. Swagger/Redoc/OpenAPI doc endpoints are switched off on all three listeners.
    for app in (cluster.sam.api_app, cluster.sam.mesh_app, cluster.sam.hooks_app):
        with cluster.raw_client(app) as client:
            for doc_path in ("/docs", "/redoc", "/openapi.json"):
                resp = client.get(doc_path)
                assert resp.status_code == 404, f"{doc_path} must be disabled"

    # 5. Health routes answer cleanly.
    with cluster.raw_client(cluster.sam.mesh_app) as mesh_c:
        h = mesh_c.get("/healthz")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"
    with cluster.raw_client(cluster.sam.api_app) as api_c:
        h_api = api_c.get(
            "/agent/v1/health",
            headers={"Authorization": f"Bearer {cluster.sam.app_token}"},
        )
        assert h_api.status_code == 200
        assert h_api.json()["status"] == "ok"


def test_stage1_token_isolation_capabilities_and_listener_separation(
    cluster: NodeTestCluster,
) -> None:
    """Boundary Rule 9: cross-node token refused, missing capability 403, ports strictly separated."""
    assert cluster.sam.app_token != cluster.alex.app_token

    # Node A's token is refused by Node B, and vice versa.
    with cluster.raw_client(cluster.alex.api_app) as alex_api:
        r_cross = alex_api.get(
            "/agent/v1/principal",
            headers={"Authorization": f"Bearer {cluster.sam.app_token}"},
        )
        assert r_cross.status_code == 401
        assert r_cross.headers["content-type"].startswith("application/problem+json")
        assert r_cross.json()["code"] == "TOKEN_INVALID"

    with cluster.raw_client(cluster.sam.api_app) as sam_api:
        r_cross_b = sam_api.get(
            "/agent/v1/principal",
            headers={"Authorization": f"Bearer {cluster.alex.app_token}"},
        )
        assert r_cross_b.status_code == 401
        assert r_cross_b.json()["code"] == "TOKEN_INVALID"

        # Missing Authorization header -> 401 TOKEN_INVALID.
        r_missing = sam_api.get("/agent/v1/principal")
        assert r_missing.status_code == 401
        assert r_missing.json()["code"] == "TOKEN_INVALID"

        # Capability check: read-only token can read principal, cannot submit drafts (403).
        readonly_token = "readonly-test-token-123456"
        cluster.sam.engine._app_tokens[readonly_token] = CallerAuth(
            app_id="readonly-app",
            account_id="sam",
            node_id="sam-node",
            capabilities=frozenset({"read"}),
        )
        r_ok = sam_api.get(
            "/agent/v1/principal",
            headers={"Authorization": f"Bearer {readonly_token}"},
        )
        assert r_ok.status_code == 200

        r_forbid = sam_api.post(
            "/agent/v1/drafts",
            headers={
                "Authorization": f"Bearer {readonly_token}",
                "Idempotency-Key": "cap-test-1",
            },
            json={"action_kind": "DISCOVER"},
        )
        assert r_forbid.status_code == 403
        assert r_forbid.headers["content-type"].startswith("application/problem+json")
        assert r_forbid.json()["code"] == "CAPABILITY_MISSING"

        # Local Agent API listener refuses mesh/border/owner/inspect/hooks routes (404).
        for forbidden_path in (
            "/wwap/v1/route/interest",
            "/wwap/v1/quotes",
            "/wwap/v1/consultations",
            "/owner/v1/approvals",
            "/inspect/v1/flow",
            "/demo/v1/faults",
        ):
            r_sep = sam_api.get(forbidden_path)
            assert r_sep.status_code == 404, f"api listener must not expose {forbidden_path}"

    # Mesh/border listener refuses Local Agent API paths and demo hooks paths (404).
    with cluster.raw_client(cluster.sam.mesh_app) as sam_mesh:
        for forbidden_path in (
            "/agent/v1/principal",
            "/agent/v1/drafts",
            "/agent/v1/events",
            "/agent/v1/balances",
            "/demo/v1/faults",
        ):
            r_sep = sam_mesh.get(
                forbidden_path,
                headers={"Authorization": f"Bearer {cluster.sam.app_token}"},
            )
            assert r_sep.status_code == 404, f"mesh listener must not expose {forbidden_path}"
