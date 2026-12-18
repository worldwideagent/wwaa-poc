"""Policy updates, gate snapshot integration, clock hook governance, route snapshots, and custody."""

from __future__ import annotations

import json
import secrets
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import GateSnapshot, PinnedTermsEntry, ProposedEffect, evaluate
from wwaa_core.canonical import format_hex, parse_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import SignedMandate
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import prepare_signed_context
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.hooks_contract import (
    ClockAdvanceRequest,
    SequencerHooksClient,
)
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.ledger_node.config import (
    SequencerConfig,
    ValidatorConfig,
    sequencer_config_from_env,
    validator_config_from_env,
)
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    PolicyUpdateRequest,
    SyncASGITransport,
    live_route_table,
)

from tests.protocol.ledger_service.conftest import (
    OPENAPI_DIR,
    SessionCryptoRig,
    build_act1_terms,
    sign_cold_policy_update,
    sign_wwap_envelope,
)

_HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def _snapshot_route_table(filename: str) -> dict[tuple[str, str], str]:
    doc = json.loads((OPENAPI_DIR / filename).read_text(encoding="ascii"))
    routes: dict[tuple[str, str], str] = {}
    for path, item in doc["paths"].items():
        for method, op in item.items():
            if method.lower() in _HTTP_METHODS:
                routes[(method.upper(), path)] = op["operationId"]
    return routes


def test_policy_update_cas_and_old_epoch_envelope_refused(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Cold-root policy update bumps epoch 1->2, enforces CAS, and rejects old-epoch envelopes."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        st1 = client.get_account_status("maya")
        assert st1.policy_state["policy_epoch"] == "1"

        # Pre-sign an envelope under OLD policy epoch 1 before advancing maya-signer.
        sample_royalty = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"maya-bom-1")),
                "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"maya-lic-1")),
                "fee_split": [
                    {"payee_account_id": "maya", "basis_points": 10000},
                ],
                "pool_account_id": "maya",
                "pool_split": [
                    {"payee_account_id": "maya", "basis_points": 10000},
                ],
                "cascade": "NONE",
            },
        )
        old_epoch_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="maya",
            payload_type="royalty_policy",
            payload=sample_royalty,
            operation_id="op-old-epoch",
            policy_epoch=1,
            keyset_commitment=st1.policy_state["keyset_commitment"],
        )

        # Build new keyset at policy_epoch 2 keeping Maya's enrolled keys.
        new_ks = validate(
            "keyset",
            {
                "schema": "wwaa-poc/keyset/1",
                "account_id": "maya",
                "policy_epoch": "2",
                "delegate_key_ids": list(st1.keyset["delegate_key_ids"]),
                "adjudicator_key_ids": list(st1.keyset["adjudicator_key_ids"]),
                "kem_key_id": st1.keyset["kem_key_id"],
                "cold_root_key_id": st1.keyset["cold_root_key_id"],
            },
        )
        new_kset_commit = digest_text(record_digest("keyset", new_ks))
        new_policy_root = digest_text(digest("wwaa-poc/v1/auth.policy_update", b"maya-epoch-2"))

        pol_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": "maya",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "active_policy_root": new_policy_root,
                "predecessor_update_digest": None,
                "keyset_commitment": new_kset_commit,
            },
        )
        cold_sig = sign_cold_policy_update(
            crypto_rig,
            ledger.genesis,
            account_id="maya",
            record_type="auth.policy_update",
            body=pol_body,
            policy_epoch_for_ctx=1,
            keyset_commitment=st1.policy_state["keyset_commitment"],
            approval_code="CODE-LEDGER-POL-001",
        )
        pol_res = client.submit_policy_update(
            PolicyUpdateRequest(
                record_type="auth.policy_update",
                body=pol_body,
                signature=cold_sig,
                new_keyset=new_ks,
                wait_ms=0,
            ),
            idempotency_key="idem-pol-maya-2",
        )
        assert pol_res.status == "FINAL"
        assert pol_res.policy_epoch == "2"
        assert pol_res.policy_state is not None
        assert pol_res.policy_state["policy_epoch"] == "2"

        # Stale CAS (expected_policy_epoch="1" again with new idempotency key) -> HTTP 409 conflict!
        with pytest.raises(LedgerClientError) as cas_err:
            client.submit_policy_update(
                PolicyUpdateRequest(
                    record_type="auth.policy_update",
                    body=pol_body,
                    signature=cold_sig,
                    new_keyset=new_ks,
                    wait_ms=0,
                ),
                idempotency_key="idem-pol-maya-stale",
            )
        assert cas_err.value.status_code == 409
        assert cas_err.value.code == "POLICY_EPOCH_CAS_CONFLICT"
        assert ReasonCode.POLICY_EPOCH_CAS_CONFLICT in cas_err.value.reason_codes

        # Envelope signed under OLD policy epoch 1 is REFUSED with POLICY_EPOCH_SUPERSEDED (S17 full state invariance).
        from tests.protocol.ledger_service.test_recheck1_repro import _snapshot_state

        snap_before_old_epoch = _snapshot_state(ledger)
        rej = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-old-epoch", envelope=old_epoch_env, wait_ms=0),
            idempotency_key="idem-old-epoch",
        )
        assert rej.status == "REJECTED"
        assert ReasonCode.POLICY_EPOCH_SUPERSEDED in rej.reason_codes
        assert _snapshot_state(ledger) == snap_before_old_epoch

        # Advance Maya's isolated signer daemon to epoch 2 using the same cold-root policy update.
        ack_mat = prepare_signed_context(
            suite_id=st1.keys[st1.keyset["delegate_key_ids"][0]]["suite_id"],
            execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
            account_id="maya",
            policy_epoch=2,
            authority_id="maya",
            audience=ledger.genesis.ledger.issuer,
            operation_id="op-maya-ack-2",
            nonce=secrets.token_bytes(16),
            not_before=0,
            expires_at=10_000,
            keyset_commitment=new_kset_commit,
            payload_type="auth.policy_update",
            payload=pol_body,
            purpose=SignPurpose.POLICY_ACK.value,
        )
        ack_res = crypto_rig.signer_for("maya").apply_policy_update(
            account_id="maya",
            m=ack_mat.context,
            policy_update=pol_body,
            cold_root_signature=cold_sig,
            activate_pending_key=False,
        )
        assert ack_res.ok, f"maya-signer refused policy update: {ack_res}"

        # Envelope signed under NEW policy epoch 2 succeeds against ledger attested state!
        new_epoch_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="maya",
            payload_type="royalty_policy",
            payload=sample_royalty,
            operation_id="op-new-epoch",
            policy_epoch=2,
            keyset_commitment=new_kset_commit,
        )
        ok = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-new-epoch", envelope=new_epoch_env, wait_ms=0),
            idempotency_key="idem-new-epoch",
        )
        assert ok.status in {"ACCEPTED", "FINAL"}
        assert ok.reason_codes == []


def test_status_route_builds_real_gate_snapshot_and_evaluates_mandate(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """GET /ledger/v1/status/{account_id} supplies every field required by the real broker gate."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        status = client.get_account_status("sam")

        acct_snapshot = status.to_account_state_snapshot()
        watermark = status.to_policy_watermark()
        terms, term_cid = build_act1_terms(ledger.genesis, golden)

        # Sign a real root mandate for Sam with Sam's cold root via cold_device daemon.
        mandate_body = validate(
            "auth.mandate",
            {
                "schema": "wwaa-poc/auth.mandate/1",
                "mandate_id": "mandate-sam-gate-1",
                "principal_id": "sam",
                "delegate_id": "sam",
                "delegate_key_id": status.keyset["delegate_key_ids"][0],
                "audience": ledger.genesis.ledger.issuer,
                "policy_digest": status.policy_state["active_policy_root"],
                "allowed_actions": [
                    ActionKind.DISCOVER.value,
                    ActionKind.QUOTE_ACCEPT.value,
                    ActionKind.PAY_HOLD.value,
                    ActionKind.OBSERVE.value,
                ],
                "recipient_rules": ["alex"],
                "purpose_rules": ["poc:commerce"],
                "data_scope": ["poc:summary"],
                "procedure_digest": None,
                "runtime_profile_digest": None,
                "tool_bindings": [],
                "per_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "600000000"}],
                "fee_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "20000000"}],
                "budget_window_and_refund_rule": {"window_epochs": "168", "refund_rule_digest": None},
                "budget_authority_id": "budget-sam-1",
                "challenge_policy": None,
                "expires_at": "168",
                "status_reference": status.checkpoint_digest,
                "attenuation": {
                    "parent_mandate_digest": None,
                    "depth_remaining": "1",
                    "issuer_key_id": status.keyset["cold_root_key_id"],
                },
            },
        )
        m_mat = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128S,
            execution_domain_digest=status.execution_domain_digest,
            account_id="sam",
            policy_epoch=status.policy_state["policy_epoch"],
            authority_id="sam",
            audience=ledger.genesis.ledger.issuer,
            operation_id="op-issue-mandate-1",
            nonce=secrets.token_bytes(16),
            not_before=0,
            expires_at=168,
            keyset_commitment=status.policy_state["keyset_commitment"],
            payload_type="auth.mandate",
            payload=mandate_body,
            purpose=SignPurpose.ROOT_MANDATE.value,
        )
        cold_res = crypto_rig.cold.client.sign_root_mandate(
            account_id="sam",
            m=m_mat.context,
            payload=mandate_body,
            approval_code="CODE-GATE-MANDATE-001",
            approval_binding=build_approval_binding(
                approval_code="CODE-GATE-MANDATE-001",
                account_id="sam",
                node_id="node-sam",
                kind="MANDATE_ISSUE",
                payload_digest=str(m_mat.context["payload_digest"]),
            ),
        )
        assert cold_res.ok and cold_res.signature is not None and cold_res.key_id is not None
        mandate_sig = validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": cold_res.key_id,
                "sig": format_hex(cold_res.signature),
                "ctx": m_mat.context,
            },
        )

        draft = validate(
            "draft_intent",
            {
                "schema": "wwaa-poc/draft_intent/1",
                "proposal_id": "prop-gate-1",
                "action_kind": ActionKind.PAY_HOLD.value,
                "purpose": "poc:commerce",
                "data_scope": ["poc:summary"],
                "recipient_authority_id": "alex",
                "proposed_params": {
                    "term_cid": term_cid,
                    "in_reply_to": None,
                    "app_terms": None,
                },
                "expires_at": "100",
                "source_manifest_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"src")),
            },
        )

        gate_snap = GateSnapshot(
            account_state=acct_snapshot,
            ledger_epoch=parse_index(status.observed_epoch),
            watermark=watermark,
            mandate_chain=(SignedMandate(body=mandate_body, signature=mandate_sig),),
            execution_domain_digest=status.execution_domain_digest,
            pinned_terms={
                term_cid: PinnedTermsEntry(
                    terms=terms,
                    carry_amount=golden["act1"]["primary"]["carry"] + golden["act1"]["secondary"]["carry"],
                    payee_account_id="alex",
                )
            },
            operation_id="op-gate-check-1",
            audience=ledger.genesis.ledger.issuer,
            ledger_issuer=ledger.genesis.ledger.issuer,
            proposed_effect=ProposedEffect(
                payload_type="terms",
                payload=terms,
                audience=ledger.genesis.ledger.issuer,
            ),
        )
        result = evaluate(draft, gate_snap)
        assert result.decision is Decision.ALLOW, f"gate rejected: {result.reason_codes}"
        assert result.signed_context_bytes is not None


def test_clock_forward_only_and_hook_absent_without_flag(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Clock hook rejects backwards/zero/float hours, requires bearer token, and is 404 when off."""
    # 1. With demo_hooks=False, hooks app has ZERO routes and returns 404 problem+json.
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        demo_hooks=False,
    ) as ledger_off:
        assert ledger_off.hooks_client is None
        assert live_route_table(ledger_off.hooks_app) == {}
        with httpx.Client(
            base_url="http://ledger-sequencer:7900",
            transport=SyncASGITransport(ledger_off.hooks_app),
        ) as raw:
            r1 = raw.post(
                "/demo/v1/clock/advance",
                headers={"Authorization": "Bearer test-hooks-token", "Idempotency-Key": "k-1"},
                json={"hours": 1},
            )
            r2 = raw.get("/demo/v1/log", headers={"Authorization": "Bearer test-hooks-token"})
            assert r1.status_code == 404
            assert r1.headers["content-type"].startswith("application/problem+json")
            assert r2.status_code == 404

    # 2. With demo_hooks=True: forward-only, auth enforced, audit log populated.
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        demo_hooks=True,
        hooks_token="secret-runner-tok",
    ) as ledger_on:
        assert ledger_on.hooks_client is not None
        # Wrong token -> 401.
        with SequencerHooksClient(
            "http://ledger-sequencer:7900",
            token="wrong-token",
            transport=SyncASGITransport(ledger_on.hooks_app),
        ) as bad_client:
            with pytest.raises(ServiceClientError) as auth_err:
                bad_client.advance_clock(ClockAdvanceRequest(hours=1), idempotency_key="bad-tok")
            assert auth_err.value.status_code == 401

        # Backwards / zero / float / bool hours rejected at schema border with 400 problem+json.
        with httpx.Client(
            base_url="http://ledger-sequencer:7900",
            headers={"Authorization": "Bearer secret-runner-tok", "Idempotency-Key": "bad-hr"},
            transport=SyncASGITransport(ledger_on.hooks_app),
        ) as raw_on:
            for bad_hours in (0, -5, 1.5, True):
                resp = raw_on.post("/demo/v1/clock/advance", json={"hours": bad_hours})
                assert resp.status_code == 400, f"expected 400 for hours={bad_hours!r}"
                assert resp.headers["content-type"].startswith("application/problem+json")

        # Forward advance succeeds and logs entry; replay returns same result.
        adv = ledger_on.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=5, reason="forward check"),
            idempotency_key="idem-clk-5",
        )
        assert adv.previous_epoch == "0"
        assert adv.new_epoch == "5"
        assert adv.hours_advanced == 5
        replay = ledger_on.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=5, reason="forward check"),
            idempotency_key="idem-clk-5",
        )
        assert replay.new_epoch == "5"
        assert ledger_on.client.get_healthz().current_epoch == "5"

        log = ledger_on.hooks_client.get_hooks_log()
        assert len(log.entries) == 1
        assert log.entries[0].hook_kind == "clock_advance"
        assert log.entries[0].hours == 5
        assert log.entries[0].recorded_epoch == "5"


def test_live_route_tables_match_snapshots_and_security_invariants(
    crypto_rig: SessionCryptoRig,
    tmp_path: Path,
) -> None:
    """Live route tables equal committed snapshots; docs off; 0600 keys; keyless sequencer; no wildcard."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F, demo_hooks=True) as ledger:
        # 1. Live route tables equal committed OpenAPI snapshots (boundary rule 12).
        assert live_route_table(ledger.sequencer_app) == _snapshot_route_table(
            "ledger_sequencer.v1.openapi.json"
        )
        assert live_route_table(ledger.hooks_app) == _snapshot_route_table(
            "hooks_sequencer.v1.openapi.json"
        )
        expected_val_routes = _snapshot_route_table("ledger_validator.v1.openapi.json")
        for vapp in ledger.validator_apps.values():
            assert live_route_table(vapp) == expected_val_routes

        # 2. Docs routes are disabled (404 problem+json) on every listener.
        for app in (ledger.sequencer_app, ledger.hooks_app, *ledger.validator_apps.values()):
            with httpx.Client(base_url="http://svc", transport=SyncASGITransport(app)) as raw:
                for forbidden in ("/docs", "/redoc", "/openapi.json"):
                    r = raw.get(forbidden)
                    assert r.status_code == 404
                    assert r.headers["content-type"].startswith("application/problem+json")

        # 3. Validator key files have strict 0600 permissions and pub_dir has only public record.
        for vid, kdir in crypto_rig.val_keys_128f.items():
            key_files = sorted(kdir.glob("*.key.json"))
            assert len(key_files) == 2  # 128s always + 128f test key
            for kf in key_files:
                mode = stat.S_IMODE(kf.stat().st_mode)
                assert mode == 0o600, f"{kf} has mode {oct(mode)}, expected 0o600"
            pub_files = sorted((ledger.base_dir / "pub" / vid).iterdir())
            assert [p.name for p in pub_files] == ["validator_public_key.json"]
            pub_text = pub_files[0].read_text(encoding="utf-8")
            assert "secret_key" not in pub_text

    # 4. Importing sequencer modules in a fresh Python process NEVER loads wwaa_core.crypto_pq.secret.
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "import wwaa_services.ledger_node.config; "
                "import wwaa_services.ledger_node.sequencer.service; "
                "import wwaa_services.ledger_node.__main__; "
                "assert 'wwaa_core.crypto_pq.secret' not in sys.modules, "
                "'sequencer imported crypto_pq.secret!'; "
                "assert 'wwaa_services.ledger_node.validator' not in sys.modules"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, f"keyless sequencer check failed:\n{probe.stderr}"

    # 5. Wildcard bind addresses are refused; manifest WWAA_LISTEN parses cleanly.
    with pytest.raises(ValueError, match="non-wildcard"):
        SequencerConfig(data_dir=tmp_path, genesis_path=tmp_path / "g.json", bind_address="0.0.0.0")
    with pytest.raises(ValueError, match="non-wildcard"):
        ValidatorConfig(
            validator_id="validator-1",
            keys_dir=tmp_path,
            data_dir=tmp_path,
            pub_dir=tmp_path,
            genesis_path=tmp_path / "g.json",
            bind_address="::",
        )

    scfg = sequencer_config_from_env(
        {
            "WWAA_LISTEN": "tcp:10.213.77.6:7200,tcp:10.213.77.19:7900",
            "WWAA_HOOKS_BIND": "10.213.77.19:7900",
            "WWAA_DEMO_HOOKS": "1",
            "WWAA_HOOKS_TOKEN": "tok",
        }
    )
    assert scfg.bind_address == "10.213.77.6"
    assert scfg.port == 7200
    assert scfg.hooks_bind_address == "10.213.77.19"
    assert scfg.hooks_port == 7900
    assert scfg.demo_hooks is True

    vcfg = validator_config_from_env(
        {
            "WWAA_VALIDATOR_ID": "validator-1",
            "WWAA_LISTEN": "tcp:10.213.77.35:7300",
            "WWAA_KEYS_DIR": "/var/lib/wwaa/keys",
            "WWAA_PUB_DIR": "/var/lib/wwaa/pub",
        }
    )
    assert vcfg.validator_id == "validator-1"
    assert vcfg.bind_address == "10.213.77.35"
    assert vcfg.port == 7300
    assert vcfg.signing_profile is SigningProfile.PRODUCTION_128S
