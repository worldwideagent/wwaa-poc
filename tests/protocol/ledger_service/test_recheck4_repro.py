"""Reproduction tests for Round 6 Part A findings (LEDGER-RECHECK-4.md, U2-U10).

Covers U2, U3, U5, U6, and the same-batch validator pre-check scenario for U9
(U7/U8/U9/U10 also update ``test_recheck3_repro.py`` and
``test_property_differential.py``). Every test uses real SLH-DSA cryptography
and real in-process sequencer/validator replicas with zero mocked cryptography
and zero wall-clock assertions.
"""

from __future__ import annotations

import errno
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.canonical import parse_index
from wwaa_core.dst import digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.config import ValidatorConfig
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    PolicyUpdateRequest,
    SyncASGITransport,
    ValidatorClient,
    ValidatorFinalRequest,
    ValidatorProposalRequest,
)
from wwaa_services.ledger_node.sequencer.translation import TranslationRejected
from wwaa_services.ledger_node.validator.service import ValidatorService

from .conftest import (
    SessionCryptoRig,
    register_account_mandate,
    sign_cold_policy_update,
    sign_wwap_envelope,
)
from .test_recheck1_repro import _make_terms, _snapshot_state
from .test_recheck2_repro import _sign_two_party_obs_statement


def _sample_royalty(tag: bytes) -> dict[str, Any]:
    return validate(
        "royalty_policy",
        {
            "schema": "wwaa-poc/royalty_policy/1",
            "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", tag)),
            "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", tag)),
            "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
            "pool_account_id": "maya",
            "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
            "cascade": "NONE",
        },
    )


def test_u2_pending_window_replay_two_sig_obs_new_wrapper_never_409(
    crypto_rig: SessionCryptoRig,
) -> None:
    """U2: Pending-window replay of a two-sig obs under a new wrapper gets 503 or FINAL replay, never 409."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        # Use a real pinned terms subject with declared slot so this stays valid under Ruling 19 as well.
        m_dig = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-u2-sam",
            operation_id="op-u2-m-sam",
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, term_cid = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-u2-1",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            tag="u2-terms",
        )
        open_r = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-u2-open",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-u2-open",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-u2-open",
        )
        assert open_r.status == "FINAL"

        env_obs, _ = _sign_two_party_obs_statement(
            crypto_rig,
            ledger.genesis,
            signer_a="sam",
            signer_b="alex",
            subject_ref=term_cid,
            slot="poc:completion",
            op_id_a="op-u2-obs-s",
            op_id_b="op-u2-obs-a",
        )

        # 1. Stop validators 2 and 3 so the registration block stays pending.
        ledger.stop_validator("validator-2")
        ledger.stop_validator("validator-3")
        with pytest.raises(LedgerClientError) as err1:
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="obs-u2-sam-1", envelope=env_obs, wait_ms=0),
                idempotency_key="idem-u2-1",
            )
        assert err1.value.status_code == 503

        # 2. While pending, replay the EXACT same envelope under a NEW wrapper id & Idempotency-Key:
        #    MUST get 503 (never 409 IDEMPOTENCY_KEY_REUSED!).
        snap_pending = _snapshot_state(ledger, holds=("hold-u2-1",))
        with pytest.raises(LedgerClientError) as err2:
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="obs-u2-alex-1", envelope=env_obs, wait_ms=0),
                idempotency_key="idem-u2-2",
            )
        assert err2.value.status_code == 503
        assert _snapshot_state(ledger, holds=("hold-u2-1",)) == snap_pending

        # 3. Restore validators while block is still pending; replaying under a new wrapper finalises
        #    the pending block and returns FINAL with the caller's wrapper id and replayed=True.
        ledger.start_validator("validator-2")
        ledger.start_validator("validator-3")
        rep_fin = client.submit_ledger_op(
            LedgerOpRequest(operation_id="obs-u2-alex-2", envelope=env_obs, wait_ms=0),
            idempotency_key="idem-u2-3",
        )
        assert rep_fin.status == "FINAL"
        assert rep_fin.operation_id == "obs-u2-alex-2"
        assert rep_fin.replayed is True
        assert rep_fin.checkpoint_seq is not None

        # 4. Subsequent replay after finality also returns FINAL with replayed=True and state unchanged.
        snap_final = _snapshot_state(ledger, holds=("hold-u2-1",))
        rep_post = client.submit_ledger_op(
            LedgerOpRequest(operation_id="obs-u2-alex-3", envelope=env_obs, wait_ms=0),
            idempotency_key="idem-u2-4",
        )
        assert rep_post.status == "FINAL"
        assert rep_post.operation_id == "obs-u2-alex-3"
        assert rep_post.replayed is True
        assert _snapshot_state(ledger, holds=("hold-u2-1",)) == snap_final


def test_u3_validator_final_read_error_does_not_latch_out_of_later_votes(
    crypto_rig: SessionCryptoRig,
) -> None:
    """U3: Transient read error on submit_validator_final never locks a validator without a vote out of later votes."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        v2 = ledger._validators["validator-2"]  # noqa: SLF001
        v2_client = ledger.validator_clients["validator-2"]

        # Scenario 1 (exact LEDGER-RECHECK-4 U3): votes-table transient read error hits both
        # proposal 1 (so v2 stores NO vote) and final 1 (read error in get_vote).
        orig_get_vote = v2._vote_store.get_vote  # noqa: SLF001
        fail_votes = {"active": True, "hits": 0}

        def _flaky_get_vote(seq_n: int) -> Any:
            if fail_votes["active"]:
                fail_votes["hits"] += 1
                raise sqlite3.DatabaseError("transient unreadable page in votes table")
            return orig_get_vote(seq_n)

        v2._vote_store.get_vote = _flaky_get_vote  # type: ignore[method-assign]  # noqa: SLF001
        try:
            clk1 = ledger.hooks_client.advance_clock(
                ClockAdvanceRequest(hours=1, reason="u3 height 1"),
                idempotency_key="clk-u3-1",
            )
            assert clk1.checkpoint_seq == "1"
            assert ledger.wait_for_final_delivery(timeout=15.0)
            assert fail_votes["hits"] >= 2
            assert v2_client.get_healthz().status == "degraded"
        finally:
            fail_votes["active"] = False
            v2._vote_store.get_vote = orig_get_vote  # type: ignore[method-assign]  # noqa: SLF001

        # Fault cleared (NO restart): block 2 triggers catch-up on v2; v2 votes on 1, applies final 1,
        # votes on 2, applies final 2, and recovers health to ok (even if catch-up exceeded the 250 ms
        # third-vote grace window on block 2, v2's stored vote for 2 and head=2 prove it voted & applied).
        clk2 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="u3 height 2"),
            idempotency_key="clk-u3-2",
        )
        assert clk2.checkpoint_seq == "2"
        assert ledger.wait_for_final_delivery(timeout=15.0)
        v2_health = v2_client.get_healthz()
        assert v2_health.status == "ok"
        assert v2_health.head_sequence == "2"
        v2_vote2 = v2._vote_store.get_vote(2)  # noqa: SLF001
        assert v2_vote2 is not None and v2_vote2.vote is not None

        # Scenario 2: transient read error on get_finalized during submit_validator_final on a
        # validator that has NO vote for height 3 must also degrade health without latching out height 4.
        ledger.stop_validator("validator-2")
        clk3 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="u3 height 3"),
            idempotency_key="clk-u3-3",
        )
        assert clk3.checkpoint_seq == "3"
        cp3 = ledger.client.get_checkpoint("3")
        ledger.start_validator("validator-2")

        orig_get_fin = v2._vote_store.get_finalized  # noqa: SLF001
        fin_hit = {"n": 0}

        def _flaky_get_fin(seq_n: int) -> Any:
            if fin_hit["n"] == 0:
                fin_hit["n"] += 1
                raise sqlite3.OperationalError("transient finalized table read error")
            return orig_get_fin(seq_n)

        v2._vote_store.get_finalized = _flaky_get_fin  # type: ignore[method-assign]  # noqa: SLF001
        try:
            fin_err_resp = v2_client.submit_validator_final(
                ValidatorFinalRequest(finalized_checkpoint=cp3),
                idempotency_key="idem-u3-fin3-readerr",
            )
            assert fin_err_resp.applied is False
            assert ReasonCode.VERIFICATION_UNAVAILABLE in fin_err_resp.reason_codes
            assert v2_client.get_healthz().status == "degraded"
        finally:
            v2._vote_store.get_finalized = orig_get_fin  # type: ignore[method-assign]  # noqa: SLF001

        clk4 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="u3 height 4"),
            idempotency_key="clk-u3-4",
        )
        assert clk4.checkpoint_seq == "4"
        assert ledger.wait_for_final_delivery(timeout=15.0)
        assert v2_client.get_healthz().status == "ok"
        assert v2_client.get_healthz().head_sequence == "4"
        v2_vote4 = v2._vote_store.get_vote(4)  # noqa: SLF001
        assert v2_vote4 is not None and v2_vote4.vote is not None

        # Scenario 3: transient write failure in stage_pending_final at height 5 refuses re-voting
        # height 5 ONLY while degraded, and once fault clears, height 6 catches up final 5 and recovers.
        orig_stage = v2._vote_store.stage_pending_final  # noqa: SLF001
        stage_fail = {"active": True}

        def _flaky_stage(**kwargs: Any) -> None:
            if stage_fail["active"]:
                raise sqlite3.OperationalError("transient disk full on stage_pending_final")
            orig_stage(**kwargs)

        v2._vote_store.stage_pending_final = _flaky_stage  # type: ignore[method-assign]  # noqa: SLF001
        try:
            clk5 = ledger.hooks_client.advance_clock(
                ClockAdvanceRequest(hours=1, reason="u3 height 5"),
                idempotency_key="clk-u3-5",
            )
            assert clk5.checkpoint_seq == "5"
            assert ledger.wait_for_final_delivery(timeout=15.0)
            assert v2_client.get_healthz().status == "degraded"
            assert ledger._sequencer is not None  # noqa: SLF001
            prop5 = ValidatorProposalRequest.model_validate(
                ledger._sequencer._store.get_proposal_archive(5)  # noqa: SLF001
            )
            re_vote5 = v2_client.submit_validator_proposal(
                prop5, idempotency_key="idem-u3-revote5"
            )
            assert re_vote5.accepted is False
            assert ReasonCode.VERIFICATION_UNAVAILABLE in re_vote5.reason_codes
        finally:
            stage_fail["active"] = False
            v2._vote_store.stage_pending_final = orig_stage  # type: ignore[method-assign]  # noqa: SLF001

        clk6 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="u3 height 6"),
            idempotency_key="clk-u3-6",
        )
        assert clk6.checkpoint_seq == "6"
        assert ledger.wait_for_final_delivery(timeout=15.0)
        assert v2_client.get_healthz().status == "ok"
        assert v2_client.get_healthz().head_sequence == "6"
        v2_vote6 = v2._vote_store.get_vote(6)  # noqa: SLF001
        assert v2_vote6 is not None and v2_vote6.vote is not None

        # Once caught up at height 6, height 7 votes in parallel with zero catch-up lag -> 3-of-3 signatures.
        clk7 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="u3 height 7"),
            idempotency_key="clk-u3-7",
        )
        assert clk7.checkpoint_seq == "7"
        assert ledger.wait_for_final_delivery(timeout=15.0)
        assert len(ledger.client.get_checkpoint("7").signatures) == 3
        assert v2_client.get_healthz().status == "ok"
        assert v2_client.get_healthz().head_sequence == "7"


def test_u5_late_genesis_stat_error_returns_503_and_degraded_health_and_recovers(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """U5: Transient OSError(EIO) from genesis_path.is_file() answers 503 + degraded health (never 500) and recovers."""
    genesis_path = tmp_path / "genesis" / "genesis.json"
    vcfg = ValidatorConfig(
        validator_id="validator-1",
        keys_dir=crypto_rig.val_keys_128f["validator-1"],
        data_dir=tmp_path / "data" / "validator-1",
        pub_dir=tmp_path / "pub" / "validator-1",
        genesis_path=genesis_path,
        bind_address="127.0.0.10",
        port=7300,
        signing_profile=SigningProfile.TEST_128F,
    )
    svc = ValidatorService(vcfg)
    try:
        app = svc.create_app()
        client = ValidatorClient("http://validator-1:7300", transport=SyncASGITransport(app))
        try:
            with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ref_ledger:
                assert ref_ledger._sequencer is not None  # noqa: SLF001
                prop0 = ValidatorProposalRequest.model_validate(
                    ref_ledger._sequencer._store.get_proposal_archive(0)  # noqa: SLF001
                )

            genesis_path.parent.mkdir(parents=True, exist_ok=True)
            genesis_path.write_bytes(crypto_rig.genesis_128f.canonical_bytes)

            orig_is_file = Path.is_file
            hit = {"n": 0}

            def _flaky_is_file(self_path: Path) -> bool:
                if self_path == genesis_path and hit["n"] == 0:
                    hit["n"] += 1
                    raise OSError(errno.EIO, "transient stat EIO on genesis.json")
                return orig_is_file(self_path)

            with monkeypatch.context() as mp:
                mp.setattr(Path, "is_file", _flaky_is_file)
                with pytest.raises(LedgerClientError) as err:
                    client.submit_validator_proposal(prop0, idempotency_key="idem-u5-fail")
                assert err.value.status_code == 503
                assert ReasonCode.VERIFICATION_UNAVAILABLE in err.value.reason_codes
                assert client.get_healthz().status == "degraded"

                # Next attempt (fault cleared, NO restart): binds cleanly and recovers health to ok.
                ok_resp = client.submit_validator_proposal(prop0, idempotency_key="idem-u5-ok")
                assert ok_resp.accepted is True
                assert client.get_healthz().status == "ok"
        finally:
            client.close()
    finally:
        svc.close()


def test_u6_sequencer_read_routes_and_write_fast_paths_storage_error_503_and_degraded(
    crypto_rig: SessionCryptoRig,
) -> None:
    """U6: Every sequencer read route and write fast path answers 503 + degraded health on storage error, never 500."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F, demo_hooks=True) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        seq = ledger._sequencer  # noqa: SLF001
        assert hooks is not None and seq is not None

        # Seed a real hold, a finalized op, and a clock hook entry so every read route has real data.
        m_dig = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-u6-sam",
            operation_id="op-u6-m-sam",
        )
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-u6-1",
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="u6-terms",
        )
        open_r = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-u6-open",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-u6-open",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-u6-open",
        )
        assert open_r.status == "FINAL"
        assert open_r.tx_digest is not None
        leaf_dig = open_r.tx_digest

        clk1 = hooks.advance_clock(
            ClockAdvanceRequest(hours=1, reason="u6 seed hook"),
            idempotency_key="clk-u6-seed",
        )
        assert parse_index(clk1.new_epoch) == 1

        # Build a valid PolicyUpdateRequest for testing submit_policy_update's fast-path read.
        st_maya = client.get_account_status("maya")
        new_ks = validate(
            "keyset",
            {
                "schema": "wwaa-poc/keyset/1",
                "account_id": "maya",
                "policy_epoch": "2",
                "delegate_key_ids": list(st_maya.keyset["delegate_key_ids"]),
                "adjudicator_key_ids": list(st_maya.keyset["adjudicator_key_ids"]),
                "kem_key_id": st_maya.keyset["kem_key_id"],
                "cold_root_key_id": st_maya.keyset["cold_root_key_id"],
            },
        )
        new_kset_commit = digest_text(record_digest("keyset", new_ks))
        pol_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": "maya",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "active_policy_root": digest_text(
                    digest("wwaa-poc/v1/auth.policy_update", b"u6-pol")
                ),
                "predecessor_update_digest": None,
                "keyset_commitment": new_kset_commit,
            },
        )
        pol_sig = sign_cold_policy_update(
            crypto_rig,
            ledger.genesis,
            account_id="maya",
            record_type="auth.policy_update",
            body=pol_body,
            policy_epoch_for_ctx=1,
            keyset_commitment=st_maya.policy_state["keyset_commitment"],
            approval_code="CODE-U6-POL",
        )
        pol_req = PolicyUpdateRequest(
            record_type="auth.policy_update",
            body=pol_body,
            signature=pol_sig,
            new_keyset=new_ks,
            wait_ms=0,
        )

        def _check_route_fault(
            target_obj: Any,
            attr: str,
            call_fn: Any,
            recover_fn: Any,
            *,
            exc_cls: type[Exception] = LedgerClientError,
        ) -> None:
            orig = getattr(target_obj, attr)

            def _boom(*_a: Any, **_kw: Any) -> Any:
                raise sqlite3.OperationalError(f"transient storage error in {attr}")

            setattr(target_obj, attr, _boom)
            try:
                with pytest.raises(exc_cls) as err:
                    call_fn()
                assert err.value.status_code == 503  # type: ignore[attr-defined]
                assert ReasonCode.VERIFICATION_UNAVAILABLE in err.value.reason_codes  # type: ignore[attr-defined]
            finally:
                setattr(target_obj, attr, orig)

            # Health MUST report degraded right after the transient fault until a read succeeds.
            assert client.get_healthz().status == "degraded"

            # Next successful read of the same kind recovers health to ok (no latch!).
            recover_fn()
            assert client.get_healthz().status == "ok"

        # 1. get_ledger_operation
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "get_pending_proposal",
            lambda: client.get_ledger_operation("op-u6-open", account_id="sam"),
            lambda: client.get_ledger_operation("op-u6-open", account_id="sam"),
        )
        # 2. get_account_status
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "latest_checkpoint",
            lambda: client.get_account_status("sam"),
            lambda: client.get_account_status("sam"),
        )
        # 3. get_latest_checkpoint
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "latest_checkpoint",
            lambda: client.get_latest_checkpoint(),
            lambda: client.get_latest_checkpoint(),
        )
        # 4. get_checkpoint
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "get_checkpoint",
            lambda: client.get_checkpoint("0"),
            lambda: client.get_checkpoint("0"),
        )
        # 5. get_inclusion_proof
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "find_proof_target",
            lambda: client.get_inclusion_proof(leaf_dig),
            lambda: client.get_inclusion_proof(leaf_dig),
        )
        # 6. get_ledger_account
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "latest_checkpoint",
            lambda: client.get_ledger_account("sam"),
            lambda: client.get_ledger_account("sam"),
        )
        # 7. get_ledger_hold
        _check_route_fault(
            seq._journal,  # noqa: SLF001
            "hold",
            lambda: client.get_ledger_hold("hold-u6-1"),
            lambda: client.get_ledger_hold("hold-u6-1"),
        )
        # 8. get_ledger_journal
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "list_journal",
            lambda: client.get_ledger_journal(),
            lambda: client.get_ledger_journal(),
        )
        # 9. get_ledger_stream
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "list_stream",
            lambda: client.get_ledger_stream(),
            lambda: client.get_ledger_stream(),
        )
        # 10. get_hooks_log (hooks surface -> ServiceClientError 503)
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "list_hooks_log",
            lambda: hooks.get_hooks_log(),
            lambda: hooks.get_hooks_log(),
            exc_cls=ServiceClientError,
        )
        # 11. submit_policy_update fast path
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "get_policy_update",
            lambda: client.submit_policy_update(pol_req, idempotency_key="idem-u6-pol-fp"),
            lambda: client.get_latest_checkpoint(),
        )
        # 12. advance_clock fast path (hooks surface -> ServiceClientError 503)
        _check_route_fault(
            seq._store,  # noqa: SLF001
            "get_clock_hook",
            lambda: hooks.advance_clock(
                ClockAdvanceRequest(hours=1, reason="u6 clock fp"),
                idempotency_key="clk-u6-fp",
            ),
            lambda: hooks.get_hooks_log(),
            exc_cls=ServiceClientError,
        )


def test_u9_same_batch_validator_precheck_refuses_second_op_without_halt(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """U9: Two ops in ONE batch that each pass alone and conflict together: _validator_precheck refuses the 2nd without a halt."""
    import wwaa_services.ledger_node.sequencer.service as seq_mod

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None

        rpol_a = _sample_royalty(b"u9-cobatch-a")
        rpol_b = _sample_royalty(b"u9-cobatch-b")
        env_a = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="royalty_policy",
            payload=rpol_a,
            operation_id="op-u9-a",
        )
        env_b = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=rpol_b,
            operation_id="op-u9-b",
        )

        # Confirm each would pass alone if submitted first; conflict ONLY when both run in the same
        # batch (the second envelope reaches _validator_precheck when the first policy is already in meta).
        orig_exec = seq_mod.execute_verified_envelopes
        precheck_state = {"seen_first": False, "refused_second": False}

        def _conflict_second_in_precheck(**kwargs: Any) -> list[dict[str, Any]]:
            envs = kwargs.get("envelopes", ())
            meta_arg = kwargs.get("meta")
            existing_boms = {
                str(p.get("bom_revision_digest", ""))
                for p in getattr(meta_arg, "royalty_policies", {}).values()
            }
            for e in envs:
                if e.get("type") == "royalty_policy":
                    bom = str(e["payload"]["bom_revision_digest"])
                    if bom in {rpol_a["bom_revision_digest"], rpol_b["bom_revision_digest"]}:
                        other = (
                            rpol_b["bom_revision_digest"]
                            if bom == rpol_a["bom_revision_digest"]
                            else rpol_a["bom_revision_digest"]
                        )
                        if other in existing_boms:
                            precheck_state["refused_second"] = True
                            raise TranslationRejected(
                                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                                "injected same-batch conflict in validator pre-check",
                                authenticated=False,
                            )
                        precheck_state["seen_first"] = True
            return orig_exec(**kwargs)

        head_before = parse_index(client.get_latest_checkpoint().body["sequence"])
        results: dict[str, Any] = {}

        def _send(k: str, oid: str, env: dict[str, Any], idk: str) -> None:
            results[k] = client.submit_ledger_op(
                LedgerOpRequest(operation_id=oid, envelope=env, wait_ms=0),
                idempotency_key=idk,
            )

        with monkeypatch.context() as mp:
            mp.setattr(seq_mod, "execute_verified_envelopes", _conflict_second_in_precheck)
            seq.hold_batcher()
            th_a = threading.Thread(target=_send, args=("a", "op-u9-a", env_a, "idem-u9-a"))
            th_b = threading.Thread(target=_send, args=("b", "op-u9-b", env_b, "idem-u9-b"))
            th_a.start()
            th_b.start()
            try:
                seq.wait_for_batch_queue(2)
                assert seq.batch_queue_size() == 2
            finally:
                seq.release_batcher()
                th_a.join()
                th_b.join()

        assert precheck_state["seen_first"] is True
        assert precheck_state["refused_second"] is True
        statuses = sorted([results["a"].status, results["b"].status])
        assert statuses == ["FINAL", "REJECTED"]
        fin_resp = results["a"] if results["a"].status == "FINAL" else results["b"]
        rej_resp = results["a"] if results["a"].status == "REJECTED" else results["b"]
        assert parse_index(fin_resp.checkpoint_seq or "0") == head_before + 1
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in rej_resp.reason_codes
        assert seq.halted_state is None
        assert client.get_healthz().status == "ok"
        cp_next = client.get_checkpoint(str(head_before + 1))
        assert len(cp_next.signatures) == 3
