"""Round 13 tests: WWAA_LEDGER_WAIT_MS, ledger client timeout, pending registration sync, and slow-FINAL vs lost-ack."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage, SubState
from wwaa_core.types import record_digest, validate
from wwaa_services.agent_node import AgentNodeConfig, AgentNodeEngine, BindEndpoint, ConfigError
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest
from wwaa_services.ledger_node.contract import LedgerOpRequest
from wwaa_services.owner_console.service import ConsoleProblemError

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster, _stop_proc
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS


def _setup_accepted_terms(
    cluster: NodeTestCluster,
    *,
    suffix: str,
    ensure_mandates: bool = True,
    primary_amount: str | None = None,
    refundable_amount: str | None = None,
) -> Any:
    """Provision mandates, pin terms with close fields, publish, quote, and accept (before PAY_HOLD)."""
    if ensure_mandates:
        cluster.ensure_alex_provider_mandate()
        cluster.ensure_sam_buyer_mandate()
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"r13-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = cluster.alex.app_client.registered_act1_terms()
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    proto["holds"][0]["hold_id"] = f"hold-stay-{suffix}"
    proto["holds"][0]["default_action"] = "settle"
    proto["holds"][0]["settle_slot"] = proto["observation_slots"][0]
    if primary_amount is not None:
        proto["holds"][0]["amount"] = primary_amount
    proto["holds"][1]["hold_id"] = f"hold-dep-{suffix}"
    proto["holds"][1]["default_action"] = "release"
    proto["holds"][1]["claim_window_epochs"] = "24"
    if refundable_amount is not None:
        proto["holds"][1]["amount"] = refundable_amount
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"r13-terms-{suffix}",
    )
    for node, prop_id, kind, recip, purpose, scope in (
        (cluster.alex, f"r13-pub-{suffix}", ActionKind.PUBLISH, "sam", "openstay:discover", ["openstay:region_coarse"]),
        (cluster.alex, f"r13-quote-{suffix}", ActionKind.QUOTE_OFFER, "sam", "openstay:quote", ["openstay:terms_summary"]),
        (cluster.sam, f"r13-acc-{suffix}", ActionKind.QUOTE_ACCEPT, "alex", "openstay:book", ["openstay:terms_summary"]),
    ):
        res = node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=prop_id,
                action_kind=kind,
                recipient_authority_id=recip,
                purpose=purpose,
                data_scope=scope,
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=prop_id,
        )
        assert res.decision is Decision.ALLOW
        assert res.stage is Stage.CONFIRMED
    return pinned


def test_r13_config_ledger_wait_ms_default_env_cli_bounds_and_http_timeout(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """WWAA_LEDGER_WAIT_MS defaults to 20000, enforces <= 30000, and keeps SequencerClient timeout strictly above it."""
    from wwaa_services.agent_node import config as cfg_mod

    assert cfg_mod.DEFAULT_LEDGER_WAIT_MS == 20000
    assert cfg_mod.MAX_LEDGER_WAIT_MS == 30000

    base_env = {
        "WWAA_RUNTIME": "sam",
        "WWAA_DATA_DIR": str(tmp_path / "data"),
        "WWAA_GENESIS_PATH": str(crypto_cluster.genesis_128f_path),
        "WWAA_SIGNER_SOCK_DIR": str(crypto_cluster.signers["sam-signer"].socket_dir),
    }

    # 1. Default is 20000 ms (the sequencer's quorum limit).
    cfg_default = AgentNodeConfig.from_env_and_args([], env=base_env)
    assert cfg_default.ledger_wait_ms == 20000

    # 2. Env var and CLI override both work.
    cfg_env = AgentNodeConfig.from_env_and_args(
        [],
        env={**base_env, "WWAA_LEDGER_WAIT_MS": "15000"},
    )
    assert cfg_env.ledger_wait_ms == 15000

    cfg_cli = AgentNodeConfig.from_env_and_args(
        ["--ledger-wait-ms", "30000"],
        env={**base_env, "WWAA_LEDGER_WAIT_MS": "15000"},
    )
    assert cfg_cli.ledger_wait_ms == 30000

    # 3. Validation refuses negative, non-integer, and > 30000 values.
    for bad in ("-1", "30001", "not-a-number"):
        with pytest.raises(ConfigError):
            AgentNodeConfig.from_env_and_args(
                [],
                env={**base_env, "WWAA_LEDGER_WAIT_MS": bad},
            )
    with pytest.raises(ConfigError):
        AgentNodeConfig.from_env_and_args(["--ledger-wait-ms", "30001"], env=base_env)
    with pytest.raises(ConfigError):
        AgentNodeConfig(
            runtime_id="sam",
            node_id="sam-node",
            account_id="sam",
            app_id="sam-app",
            genesis_path=crypto_cluster.genesis_128f_path,
            data_dir=tmp_path / "bad_data",
            signer_sock_dir=crypto_cluster.signers["sam-signer"].socket_dir,
            ledger_url="http://ledger-sequencer:7200",
            console_origin="http://owner.localhost:8088",
            api_bind=BindEndpoint("127.0.0.1", 7100),
            border_bind=BindEndpoint("127.0.0.1", 7000),
            hooks_bind=BindEndpoint("127.0.0.1", 7900),
            app_token_file=tmp_path / "bad_data" / "app.token",
            ledger_wait_ms=30001,
        )

    # 4. AgentNodeEngine constructs SequencerClient with HTTP timeout strictly above ledger_wait_ms.
    from wwaa_services.bootstrap.genesis import load as load_genesis

    genesis = load_genesis(crypto_cluster.genesis_128f_path)
    for wait_ms in (20000, 30000):
        node_dir = tmp_path / f"engine-{wait_ms}"
        cfg = AgentNodeConfig.from_env_and_args(
            ["--ledger-wait-ms", str(wait_ms)],
            env={**base_env, "WWAA_DATA_DIR": str(node_dir)},
        )
        engine = AgentNodeEngine(
            config=cfg,
            genesis=genesis,
            signer_client=crypto_cluster.signers["sam-signer"].client,
        )
        try:
            read_timeout = engine.ledger._http.timeout.read
            assert read_timeout is not None
            assert read_timeout >= 30.0
            assert read_timeout > (wait_ms / 1000.0), (
                f"SequencerClient read timeout {read_timeout}s must stay strictly above wait_ms={wait_ms}ms"
            )
        finally:
            engine.close()


def test_r13_every_ledger_request_carries_configured_wait_ms(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Every LedgerOpRequest and PolicyUpdateRequest carries configured wait_ms."""
    custom_wait_ms = 17500
    sam_clone = crypto_cluster.spawn_signer_clone("sam-signer", tmp_path / "r13_wait_sam")
    cluster = NodeTestCluster(
        tmp_path=tmp_path / "r13_wait_cluster",
        crypto=crypto_cluster,
        sam_signer_override=sam_clone,
        use_real_ledger=False,
        ledger_wait_ms=custom_wait_ms,
    )
    try:
        # 1. Mandate registration (approvals.py -> LedgerOpRequest): explicitly request & approve
        # a fresh mandate so this test always exercises approvals.py regardless of session cache.
        fresh_req = cluster.sam.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.DISCOVER],
                recipient_rules=["alex"],
                purpose_rules=["openstay:discover"],
                data_scope=["openstay:region_coarse"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
                fee_limits=[],
                window_epochs="168",
                expires_at="168",
            ),
            idempotency_key="r13-wait-fresh-mandate",
        )
        fresh_ack = cluster.approve_via_owner_console(
            cluster.sam,
            fresh_req.approval.approval_request_digest,
        )
        assert fresh_ack.outcome == "APPROVED"
        assert any(env_type == "auth.mandate" for _, env_type, _ in cluster.ledger_backend.recorded_op_requests)

        pinned = _setup_accepted_terms(cluster, suffix="wait-all")

        # 2. The first delivery fails before application. A lookup must not redispatch.
        cluster.ledger_backend.fail_next_op_before_apply = True
        pay = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r13-wait-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r13-wait-pay",
        )
        assert pay.stage is Stage.UNKNOWN
        signs_before_rec = cluster.sam.delegate_sign_count()
        rec = cluster.sam.app_client.reconcile_operation(
            pay.operation_id,
            idempotency_key="r13-wait-pay-rec",
        )
        assert rec.stage is Stage.UNKNOWN
        assert cluster.sam.delegate_sign_count() == signs_before_rec
        terms_ops = [r for r in cluster.ledger_backend.recorded_op_requests if r[1] == "terms"]
        assert terms_ops == [(pay.operation_id, "terms", custom_wait_ms)]

        # 3. Simulate arrival of the original signed packet independently of the
        # status API. A later lookup may now observe the effect and settle it.
        stored = cluster.sam.engine.store.get_operation(pay.operation_id)
        assert stored is not None
        cluster.sam.engine.ledger.submit_ledger_op(
            LedgerOpRequest(
                operation_id=pay.operation_id, envelope=stored["dispatched_envelope"],
                await_finality=True, wait_ms=custom_wait_ms,
            ),
            idempotency_key=f"idem-{pay.operation_id[:64]}",
        )
        observed = cluster.sam.app_client.reconcile_operation(
            pay.operation_id, idempotency_key="r13-wait-after-delivery",
        )
        assert observed.stage is Stage.CONFIRMED
        assert cluster.sam.delegate_sign_count() == signs_before_rec
        assert len([r for r in cluster.ledger_backend.recorded_op_requests if r[1] == "terms"]) == 2

        # 4. Co-signed observation evidence settlement (border_intake.py -> LedgerOpRequest).
        sam_obs = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r13-wait-obs-sam",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="alex",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r13-wait-obs-sam",
        )
        assert sam_obs.stage is Stage.CONFIRMED
        alex_obs = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r13-wait-obs-alex",
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id="sam",
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r13-wait-obs-alex",
        )
        assert alex_obs.stage is Stage.CONFIRMED
        slot = pinned.protocol_terms.observation_slots[0]
        obs = cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
        assert obs is not None
        settle_id = str(obs["statement_digest"])[5:]
        assert any(
            op_id == settle_id and env_type == "vouch.instruction"
            for op_id, env_type, _ in cluster.ledger_backend.recorded_op_requests
        ), "expected evidence settlement LedgerOpRequest"

        # 5. Policy update (approvals.py -> PolicyUpdateRequest).
        sam_status = cluster.ledger_client.get_account_status("sam")
        new_ks = copy.deepcopy(sam_status.keyset)
        new_ks["policy_epoch"] = "2"
        pol_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": "sam",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "keyset_commitment": digest_text(record_digest("keyset", new_ks)),
                "active_policy_root": digest_text(
                    digest("wwaa-poc/v1/genesis.policy_root", dumps({"account_id": "sam", "policy_epoch": "2"}))
                ),
                "predecessor_update_digest": sam_status.policy_state["predecessor_update_digest"],
            },
        )
        handoff = cluster.sam.engine.approvals.create_policy_update_request(
            kind="EPOCH_BUMP",
            policy_update_body=pol_body,
            expires_at="200",
        )
        pol_ack = cluster.approve_via_owner_console(
            cluster.sam,
            handoff.approval_request_digest,
            with_sequencer=False,
        )
        assert pol_ack.outcome == "APPROVED"
        assert len(cluster.ledger_backend.recorded_policy_requests) == 1

        # Assert EVERY recorded LedgerOpRequest and PolicyUpdateRequest carried custom_wait_ms.
        for op_id, env_type, wait_ms in cluster.ledger_backend.recorded_op_requests:
            assert wait_ms == custom_wait_ms, (
                f"LedgerOpRequest ({op_id}, {env_type}) sent wait_ms={wait_ms}, expected {custom_wait_ms}"
            )
        for rec_type, wait_ms in cluster.ledger_backend.recorded_policy_requests:
            assert wait_ms == custom_wait_ms, (
                f"PolicyUpdateRequest ({rec_type}) sent wait_ms={wait_ms}, expected {custom_wait_ms}"
            )
    finally:
        cluster.close()
        _stop_proc(sam_clone.proc)


def test_r13_pending_mandate_503_indeterminate_resolves_to_final_on_sync_without_signer(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer (503 INDETERMINATE on submit, FINAL on status read).

    Mandate is listed in GET /agent/v1/principal after one sync, scoped by account_id,
    with 0 signer calls and 0 new ledger submit requests.
    """
    req = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER, ActionKind.PAY_HOLD],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover", "openstay:book"],
            data_scope=["openstay:region_coarse", "openstay:terms_summary"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
            fee_limits=[],
            window_epochs="168",
            expires_at="168",
        ),
        idempotency_key="r13-pending-mandate-final",
    )

    # Fake ledger applies the mandate registration then answers 503 INDETERMINATE on submit.
    cluster.ledger_backend.drop_next_op_after_apply = True
    ack = cluster.approve_via_owner_console(cluster.sam, req.approval.approval_request_digest)
    assert ack.outcome == "APPROVED"

    mandates_after_approve = cluster.sam.engine.store.list_mandates(active_only=True, registered_only=False)
    assert len(mandates_after_approve) == 1
    m_row = mandates_after_approve[0]
    assert m_row["ledger_registered"] is False
    assert m_row["ledger_registration_status"] == "UNKNOWN"
    reg_op_id = m_row["ledger_registration_op_id"]
    assert reg_op_id and reg_op_id.startswith("reg-mandate-")

    # 1. While ledger status read still answers UNKNOWN, mandate stays hidden.
    cluster.ledger_backend.status_read_override[reg_op_id] = ("UNKNOWN", [ReasonCode.VERIFICATION_UNAVAILABLE])
    still_unknown = cluster.sam.app_client.get_principal()
    assert still_unknown.mandates == []
    assert still_unknown.budgets == []

    # 2. While pause_status_follower is active, sync is a no-op even if ledger is FINAL.
    cluster.ledger_backend.status_read_override.pop(reg_op_id, None)
    cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="pause_status_follower", active=True),
        idempotency_key="r13-pause-on",
    )
    paused_principal = cluster.sam.app_client.get_principal()
    assert paused_principal.mandates == []
    cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="pause_status_follower", active=False),
        idempotency_key="r13-pause-off",
    )

    # 3. Record signer counter and ledger submit count, then perform ONE sync via GET /agent/v1/principal.
    assert cluster.sam.engine.store.list_known_holds() == []
    signs_before = cluster.sam.delegate_sign_count()
    submits_before = len(cluster.ledger_backend.recorded_op_requests)
    cluster.ledger_backend.recorded_get_op_calls.clear()

    principal = cluster.sam.app_client.get_principal()

    assert len(principal.mandates) == 1
    assert principal.mandates[0].mandate_digest == m_row["mandate_digest"]
    assert len(principal.budgets) == 1
    assert cluster.sam.delegate_sign_count() == signs_before, "sync must not invoke delegate signer"
    assert len(cluster.ledger_backend.recorded_op_requests) == submits_before, "sync must be read-only (no new envelope)"
    assert (reg_op_id, "sam") in cluster.ledger_backend.recorded_get_op_calls, (
        "pending mandate status read must be scoped by account_id='sam'"
    )

    updated_row = cluster.sam.engine.store.get_mandate(m_row["mandate_digest"])
    assert updated_row is not None
    assert updated_row["ledger_registered"] is True
    assert updated_row["ledger_registration_status"] == "FINAL"


def test_r13_pending_mandate_503_indeterminate_resolves_to_rejected_on_sync(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer (503 INDETERMINATE on submit, REJECTED on status read)."""
    req = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover"],
            data_scope=["openstay:region_coarse"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
            fee_limits=[],
            window_epochs="168",
            expires_at="168",
        ),
        idempotency_key="r13-pending-mandate-rej",
    )
    cluster.ledger_backend.drop_next_op_after_apply = True
    cluster.approve_via_owner_console(cluster.sam, req.approval.approval_request_digest)

    m_row = cluster.sam.engine.store.list_mandates(active_only=True, registered_only=False)[0]
    reg_op_id = m_row["ledger_registration_op_id"]
    assert m_row["ledger_registration_status"] == "UNKNOWN"

    cluster.ledger_backend.status_read_override[reg_op_id] = (
        "REJECTED",
        [ReasonCode.EVIDENCE_SIGNATURE_INVALID],
    )
    signs_before = cluster.sam.delegate_sign_count()
    submits_before = len(cluster.ledger_backend.recorded_op_requests)
    cluster.ledger_backend.recorded_get_op_calls.clear()

    principal = cluster.sam.app_client.get_principal()
    assert principal.mandates == []
    assert principal.budgets == []
    assert cluster.sam.delegate_sign_count() == signs_before
    assert len(cluster.ledger_backend.recorded_op_requests) == submits_before
    assert (reg_op_id, "sam") in cluster.ledger_backend.recorded_get_op_calls

    updated_row = cluster.sam.engine.store.get_mandate(m_row["mandate_digest"])
    assert updated_row is not None
    assert updated_row["ledger_registered"] is False
    assert updated_row["ledger_registration_status"] == "REJECTED"
    assert ReasonCode.EVIDENCE_SIGNATURE_INVALID.value in updated_row["ledger_registration_reasons"]

    # Once REJECTED, subsequent sync does not re-query the ledger for this mandate.
    cluster.ledger_backend.recorded_get_op_calls.clear()
    cluster.sam.app_client.get_principal()
    assert cluster.ledger_backend.recorded_get_op_calls == []


def test_r13_pending_policy_update_503_indeterminate_resolves_on_sync_without_signer(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: FakeLedgerSequencer (503 INDETERMINATE after policy update apply, FINAL on account status read)."""
    sam_clone = crypto_cluster.spawn_signer_clone("sam-signer", tmp_path / "r13_pol_sam")
    cluster = NodeTestCluster(
        tmp_path=tmp_path / "r13_pol_cluster",
        crypto=crypto_cluster,
        sam_signer_override=sam_clone,
        use_real_ledger=False,
    )
    try:
        sam_status = cluster.ledger_client.get_account_status("sam")
        new_ks = copy.deepcopy(sam_status.keyset)
        new_ks["policy_epoch"] = "2"
        pol_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": "sam",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "keyset_commitment": digest_text(record_digest("keyset", new_ks)),
                "active_policy_root": digest_text(
                    digest("wwaa-poc/v1/genesis.policy_root", dumps({"account_id": "sam", "policy_epoch": "2"}))
                ),
                "predecessor_update_digest": sam_status.policy_state["predecessor_update_digest"],
            },
        )
        update_digest = digest_text(record_digest("auth.policy_update", pol_body))
        handoff = cluster.sam.engine.approvals.create_policy_update_request(
            kind="EPOCH_BUMP",
            policy_update_body=pol_body,
            expires_at="200",
        )

        # Ledger applies policy update to epoch 2, then returns 503 INDETERMINATE.
        cluster.ledger_backend.drop_next_policy_update_after_apply = True
        with pytest.raises((ConsoleProblemError, ServiceClientError)):
            cluster.approve_via_owner_console(
                cluster.sam,
                handoff.approval_request_digest,
                with_sequencer=False,
            )

        pending = cluster.sam.engine.store.get_policy_update_registration(update_digest)
        assert pending is not None
        assert pending["ledger_registration_status"] == "UNKNOWN"
        assert str(cluster.sam.signer_stats()["policy_epoch"]) == "1"

        # Record a second competing pending update at epoch 2 (different digest) to verify REJECTED path too.
        stale_digest = "s512:" + ("aa" * 64)
        cluster.sam.engine.store.save_policy_update_registration(
            update_digest=stale_digest,
            record_type="auth.policy_update",
            expected_policy_epoch="1",
            policy_epoch="2",
            ledger_registration_status="UNKNOWN",
        )

        signs_before = cluster.sam.delegate_sign_count()
        pol_submits_before = len(cluster.ledger_backend.recorded_policy_requests)

        # One sync via GET /agent/v1/principal reads attested account status and resolves both pending policy updates.
        principal = cluster.sam.app_client.get_principal()
        assert principal.policy_epoch == "2"
        assert cluster.sam.delegate_sign_count() == signs_before
        assert len(cluster.ledger_backend.recorded_policy_requests) == pol_submits_before

        resolved = cluster.sam.engine.store.get_policy_update_registration(update_digest)
        assert resolved is not None
        assert resolved["ledger_registration_status"] == "FINAL"

        superseded = cluster.sam.engine.store.get_policy_update_registration(stale_digest)
        assert superseded is not None
        assert superseded["ledger_registration_status"] == "REJECTED"
    finally:
        cluster.close()
        _stop_proc(sam_clone.proc)


def test_r13_slow_final_vs_drop_ack_once_and_wait_limit_reconcile(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: FakeLedgerSequencer simulating 6.5 s validator signing.

    - With default wait_ms=20000 (> 6500): ordinary slow FINAL is CONFIRMED directly (not UNKNOWN).
    - With drop_ack_once armed and wait_ms=20000: keeps UNKNOWN stage and reconciles with 0 signer calls.
    - With wait_ms=5000 (< 6500): 503 INDETERMINATE leaves stage UNKNOWN and reconciles to CONFIRMED with 0 signer calls.
    """
    # Part A: default wait_ms=20000 against simulated 6500 ms quorum signing.
    cluster_ok = NodeTestCluster(
        tmp_path=tmp_path / "r13_slow_ok",
        crypto=crypto_cluster,
        use_real_ledger=False,
    )
    try:
        cluster_ok.ledger_backend.simulated_quorum_ms = 6500
        pinned1 = _setup_accepted_terms(
            cluster_ok,
            suffix="slow-ok-1",
            primary_amount="100000000",
            refundable_amount="50000000",
        )

        # 1. Ordinary slow FINAL must NOT be shown as a lost acknowledgement.
        pay_ok = cluster_ok.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r13-slow-ok-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned1.term_cid),
                expires_at="200",
            ),
            idempotency_key="r13-slow-ok-pay",
        )
        assert pay_ok.decision is Decision.ALLOW
        assert pay_ok.stage is Stage.CONFIRMED
        assert pay_ok.sub_state is None
        assert pay_ok.signer_invoked is True

        # 2. Lost-ack demo (drop_ack_once) MUST still produce UNKNOWN and reconcile cleanly.
        pinned2 = _setup_accepted_terms(
            cluster_ok,
            suffix="slow-drop-2",
            ensure_mandates=False,
            primary_amount="100000000",
            refundable_amount="50000000",
        )
        cluster_ok.sam.hooks_client.trigger_node_fault(
            NodeFaultRequest(fault="drop_ack_once", active=True),
            idempotency_key="r13-drop-ack-arm",
        )
        pay_drop = cluster_ok.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r13-slow-drop-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned2.term_cid),
                expires_at="200",
            ),
            idempotency_key="r13-slow-drop-pay",
        )
        assert pay_drop.decision is Decision.INDETERMINATE
        assert pay_drop.sub_state is SubState.PENDING
        assert pay_drop.stage is Stage.UNKNOWN
        assert pay_drop.signer_invoked is True

        signs_before = cluster_ok.sam.delegate_sign_count()
        rec_drop = cluster_ok.sam.app_client.reconcile_operation(
            pay_drop.operation_id,
            idempotency_key="r13-drop-ack-rec",
        )
        assert rec_drop.stage is Stage.CONFIRMED
        assert rec_drop.reconciled is True
        assert cluster_ok.sam.delegate_sign_count() == signs_before
    finally:
        cluster_ok.close()

    # Part B: tight wait_ms=5000 (< 6500) -> 503 INDETERMINATE on submit -> reconcilable via existing path.
    cluster_tight = NodeTestCluster(
        tmp_path=tmp_path / "r13_slow_tight",
        crypto=crypto_cluster,
        use_real_ledger=False,
        ledger_wait_ms=5000,
    )
    try:
        # Provision mandates & terms before arming the 6500 ms quorum delay.
        pinned3 = _setup_accepted_terms(cluster_tight, suffix="tight-wait")
        cluster_tight.ledger_backend.simulated_quorum_ms = 6500

        signs_before_pay = cluster_tight.sam.delegate_sign_count()
        pay_timeout = cluster_tight.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r13-tight-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned3.term_cid),
                expires_at="200",
            ),
            idempotency_key="r13-tight-pay",
        )
        assert pay_timeout.decision is Decision.INDETERMINATE
        assert pay_timeout.sub_state is SubState.PENDING
        assert pay_timeout.stage is Stage.UNKNOWN
        assert pay_timeout.signer_invoked is True
        assert cluster_tight.sam.delegate_sign_count() - signs_before_pay == 1

        signs_before_rec = cluster_tight.sam.delegate_sign_count()
        submits_before_rec = len(cluster_tight.ledger_backend.recorded_op_requests)
        cluster_tight.ledger_backend.recorded_get_op_calls.clear()

        rec_timeout = cluster_tight.sam.app_client.reconcile_operation(
            pay_timeout.operation_id,
            idempotency_key="r13-tight-pay-rec",
        )
        assert rec_timeout.stage is Stage.CONFIRMED
        assert rec_timeout.decision is Decision.ALLOW
        assert rec_timeout.reconciled is True
        assert cluster_tight.sam.delegate_sign_count() == signs_before_rec
        assert len(cluster_tight.ledger_backend.recorded_op_requests) == submits_before_rec
        assert (pay_timeout.operation_id, "sam") in cluster_tight.ledger_backend.recorded_get_op_calls
    finally:
        cluster_tight.close()
