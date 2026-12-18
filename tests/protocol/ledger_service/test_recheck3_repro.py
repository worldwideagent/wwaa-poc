"""Reproduction tests for Round 5 findings (LEDGER-RECHECK-3.md, Ruling 21).

Covers T1, T2+T9, T3, T4, T5, T6, T7, T8, T10, and T14 (T11, T12, T15 live in
``test_recheck2_repro.py`` and T13 lives in ``test_property_differential.py``).
Every test builds the exact review scenario using real SLH-DSA cryptography and
real in-process/validator replicas with zero mocked cryptography.
"""

from __future__ import annotations

import secrets
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import parse_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode, Stage
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import attach_signature, prepare_signed_context, unsigned_envelope
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.bootstrap.genesis import GenesisError
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.ledger_node.config import ValidatorConfig
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    SyncASGITransport,
    ValidatorClient,
    ValidatorProposalRequest,
)
from wwaa_services.ledger_node.sequencer.translation import TranslationRejected
from wwaa_services.ledger_node.validator.service import ValidatorService

from .conftest import (
    SessionCryptoRig,
    register_account_mandate,
    sign_wwap_envelope,
)
from .test_recheck1_repro import _make_terms, _snapshot_state
from .test_recheck2_repro import _sign_two_party_obs_statement


def _build_signed_mandate_env(
    rig: SessionCryptoRig,
    ledger: Any,
    *,
    account_id: str,
    mandate_id: str,
    mandate_audience: str,
    ctx_audience: str,
    ctx_op_id: str = "op-approval-t",
    max_amount: int = 500_000_000,
) -> tuple[dict[str, Any], str]:
    """Build a real cold-root-signed ``auth.mandate`` envelope with explicit body and ctx audiences."""
    st = ledger.client.get_account_status(account_id)
    mandate_body = validate(
        "auth.mandate",
        {
            "schema": "wwaa-poc/auth.mandate/1",
            "mandate_id": mandate_id,
            "principal_id": account_id,
            "delegate_id": account_id,
            "delegate_key_id": st.keyset["delegate_key_ids"][0],
            "audience": mandate_audience,
            "policy_digest": st.policy_state["active_policy_root"],
            "allowed_actions": [ActionKind.PAY_HOLD.value, ActionKind.OBSERVE.value],
            "recipient_rules": ["alex"],
            "purpose_rules": ["poc:commerce"],
            "data_scope": ["poc:summary"],
            "procedure_digest": None,
            "runtime_profile_digest": None,
            "tool_bindings": [],
            "per_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": str(max_amount)}],
            "fee_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "20000000"}],
            "budget_window_and_refund_rule": {"window_epochs": "168", "refund_rule_digest": None},
            "budget_authority_id": f"budget-{mandate_id}",
            "challenge_policy": None,
            "expires_at": "168",
            "status_reference": st.checkpoint_digest,
            "attenuation": {
                "parent_mandate_digest": None,
                "depth_remaining": "1",
                "issuer_key_id": st.keyset["cold_root_key_id"],
            },
        },
    )
    m_mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128S,
        execution_domain_digest=st.execution_domain_digest,
        account_id=account_id,
        policy_epoch=st.policy_state["policy_epoch"],
        authority_id=account_id,
        audience=ctx_audience,
        operation_id=ctx_op_id,
        nonce=secrets.token_bytes(16),
        not_before=0,
        expires_at=168,
        keyset_commitment=st.policy_state["keyset_commitment"],
        payload_type="auth.mandate",
        payload=mandate_body,
        purpose=SignPurpose.ROOT_MANDATE.value,
    )
    code = f"CODE-{secrets.token_hex(6).upper()}"
    cold_res = rig.cold.client.sign_root_mandate(
        account_id=account_id,
        m=m_mat.context,
        payload=mandate_body,
        approval_code=code,
        approval_binding=build_approval_binding(
            approval_code=code,
            account_id=account_id,
            node_id=f"node-{account_id}",
            kind="MANDATE_ISSUE",
            payload_digest=str(m_mat.context["payload_digest"]),
        ),
    )
    assert cold_res.ok and cold_res.signature is not None and cold_res.key_id is not None
    env = attach_signature(
        unsigned_envelope("auth.mandate", mandate_body),
        m_mat,
        key_id=cold_res.key_id,
        signature=cold_res.signature,
    )
    return env, digest_text(record_digest("auth.mandate", mandate_body))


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


def test_t1_finalized_registrations_return_final_with_checkpoint(
    crypto_rig: SessionCryptoRig,
) -> None:
    """T1: Every operation in a finalised block, registrations included, answers FINAL with its checkpoint."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client

        # 1. Node-shaped auth.mandate registration must return FINAL (so ApprovalManager marks it registered).
        mandate_env, m_t1_dig = _build_signed_mandate_env(
            crypto_rig,
            ledger,
            account_id="sam",
            mandate_id="m-t1-final",
            mandate_audience="alex",
            ctx_audience="alex",
            ctx_op_id="op-t1-mandate-approval",
        )
        m_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="reg-t1-mandate", envelope=mandate_env, wait_ms=0),
            idempotency_key="idem-t1-mandate",
        )
        assert m_res.status == "FINAL"
        assert m_res.checkpoint_seq is not None
        assert m_res.checkpoint_digest is not None
        m_status = client.get_ledger_operation("reg-t1-mandate")
        assert m_status.status == "FINAL"
        assert m_status.stage is Stage.CONFIRMED
        assert m_status.checkpoint_seq == m_res.checkpoint_seq

        # 2. Royalty policy registration must also return FINAL.
        rpol_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=_sample_royalty(b"t1-rpol"),
            operation_id="op-t1-rpol",
        )
        r_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-t1-rpol", envelope=rpol_env, wait_ms=0),
            idempotency_key="idem-t1-rpol",
        )
        assert r_res.status == "FINAL"
        assert r_res.checkpoint_seq is not None

        # 3. Two-signature obs.statement registration (against pinned terms per Ruling 19) must also return FINAL.
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        t_t1, subj = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t1-obs",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            observation_slots=["poc:completion"],
            tag="t1-obs",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-t1-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_t1,
                        operation_id="op-t1-open",
                        mandate_digest=m_t1_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-t1-open",
            ).status
            == "FINAL"
        )
        obs_env, _ = _sign_two_party_obs_statement(
            crypto_rig,
            ledger.genesis,
            signer_a="sam",
            signer_b="alex",
            subject_ref=subj,
            slot="poc:completion",
            op_id_a="op-t1-obs-a",
            op_id_b="op-t1-obs-b",
        )
        o_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-t1-obs-wrap", envelope=obs_env, wait_ms=0),
            idempotency_key="idem-t1-obs-wrap",
        )
        assert o_res.status == "FINAL"
        assert o_res.checkpoint_seq is not None


def test_t2_t9_operation_status_scoped_by_account_and_409_when_unscoped_ambiguous(
    crypto_rig: SessionCryptoRig,
) -> None:
    """T2/T9: Operation status is per account; unscoped lookup returns 409 on multi-account reuse; pending matches store_key."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None

        # 1. Sam submits op "shared-op-t2" (succeeds).
        sam_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="royalty_policy",
            payload=_sample_royalty(b"t2-sam"),
            operation_id="shared-op-t2",
        )
        sam_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="shared-op-t2", envelope=sam_env, wait_ms=0),
            idempotency_key="idem-t2-sam",
        )
        assert sam_res.status == "FINAL"

        # 2. Alex submits a valid schema signed envelope with the SAME operation_id "shared-op-t2"
        # that is refused AFTER authentication (Alex opening a hold against own bond -> PRINCIPAL_MISMATCH,
        # persisted REJECTED under acct:alex).
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        bad_terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t2-bad",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            tag="t2-bad",
        )
        alex_bad_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="terms",
            payload=bad_terms,
            operation_id="shared-op-t2",
        )
        alex_rej = client.submit_ledger_op(
            LedgerOpRequest(operation_id="shared-op-t2", envelope=alex_bad_env, wait_ms=0),
            idempotency_key="idem-t2-alex",
        )
        assert alex_rej.status == "REJECTED"

        # 3. Unscoped GET /wwap/v1/operations/shared-op-t2 MUST return HTTP 409 (NEVER Alex's REJECTED row!).
        with pytest.raises(LedgerClientError) as ambig:
            client.get_ledger_operation("shared-op-t2")
        assert ambig.value.status_code == 409

        # 4. Scoped service lookups return ONLY the requested account's row (and 404 for a third account).
        sam_st = seq.get_ledger_operation("shared-op-t2", account_id="sam")
        assert sam_st.status == "FINAL"
        assert sam_st.stage is Stage.CONFIRMED

        alex_st = seq.get_ledger_operation("shared-op-t2", account_id="alex")
        assert alex_st.status == "REJECTED"
        assert alex_st.stage is Stage.DENIED

        with pytest.raises(Exception) as nf_maya:
            seq.get_ledger_operation("shared-op-t2", account_id="maya")
        assert getattr(nf_maya.value, "status", None) == 404

        # 5. Pending-proposal branch must match store_key, NOT raw operation_id across accounts!
        ledger.stop_validator("validator-2")
        ledger.stop_validator("validator-3")
        alex_pend_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=_sample_royalty(b"t2-pend"),
            operation_id="pending-op-t2",
        )
        with pytest.raises(LedgerClientError) as pend_err:
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="pending-op-t2", envelope=alex_pend_env, wait_ms=0),
                idempotency_key="idem-t2-pend",
            )
        assert pend_err.value.status_code == 503

        # Alex sees UNKNOWN; Sam MUST get 404 (not Alex's pending item!).
        alex_pend_st = seq.get_ledger_operation("pending-op-t2", account_id="alex")
        assert alex_pend_st.status == "UNKNOWN"
        with pytest.raises(Exception) as nf_sam_pend:
            seq.get_ledger_operation("pending-op-t2", account_id="sam")
        assert getattr(nf_sam_pend.value, "status", None) == 404


def test_t3_validator_transient_proposal_clone_failure_recovers_without_restart(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T3: One transient clone error during proposal voting degrades health until next vote succeeds, never locks until restart."""
    import wwaa_services.ledger_node.validator.service as val_mod

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        v2 = ledger._validators["validator-2"]  # noqa: SLF001
        orig_clone = val_mod.clone_journal_in_memory
        injected = {"hit": False}

        def _fail_once_on_v2(src: Any) -> Any:
            if not injected["hit"] and src is v2._journal:  # noqa: SLF001
                injected["hit"] = True
                raise sqlite3.OperationalError("transient EIO on replica clone")
            return orig_clone(src)

        with monkeypatch.context() as mp:
            mp.setattr(val_mod, "clone_journal_in_memory", _fail_once_on_v2)
            # Block 1 finalises with validator-1 and validator-3 while validator-2 hits transient clone failure.
            clk1 = ledger.hooks_client.advance_clock(
                ClockAdvanceRequest(hours=1, reason="t3 block 1"),
                idempotency_key="clk-t3-1",
            )
            assert clk1.checkpoint_seq == "1"
            assert ledger.wait_for_final_delivery(timeout=15.0)
            assert injected["hit"] is True

        # Fault is now cleared (NO restart, NO manual flag reset!).
        # Block 2 MUST catch up validator-2, record its vote & head=2, and return health to ok;
        # once caught up, Block 3 collects ALL 3 signatures in parallel without catch-up lag.
        clk2 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="t3 block 2 recovery"),
            idempotency_key="clk-t3-2",
        )
        assert clk2.checkpoint_seq == "2"
        assert ledger.wait_for_final_delivery(timeout=15.0)
        v2_health2 = ledger.validator_clients["validator-2"].get_healthz()
        assert v2_health2.status == "ok"
        assert v2_health2.head_sequence == "2"
        v2_vote2 = v2._vote_store.get_vote(2)  # noqa: SLF001
        assert v2_vote2 is not None and v2_vote2.vote is not None

        clk3 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="t3 block 3 all-three"),
            idempotency_key="clk-t3-3",
        )
        assert clk3.checkpoint_seq == "3"
        assert ledger.wait_for_final_delivery(timeout=15.0)
        cp3 = ledger.client.get_checkpoint("3")
        assert len(cp3.signatures) == 3
        assert ledger.validator_clients["validator-2"].get_healthz().status == "ok"


def test_t4_sequencer_healthz_read_error_returns_503_never_epoch_zero(
    crypto_rig: SessionCryptoRig,
) -> None:
    """T4: A failed read inside sequencer /healthz answers 503 VERIFICATION_UNAVAILABLE, NEVER 200 with current_epoch 0."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        assert ledger._sequencer is not None  # noqa: SLF001

        clk = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=5, reason="t4 advance to epoch 5"),
            idempotency_key="clk-t4-5",
        )
        assert clk.new_epoch == "5"

        # 1. Transient failure in latest_checkpoint() -> MUST answer HTTP 503 (never 200 with epoch 0).
        orig_latest = ledger._sequencer._store.latest_checkpoint  # noqa: SLF001
        calls = {"n": 0}

        def _flaky_latest() -> Any:
            calls["n"] += 1
            if calls["n"] == 1:
                raise sqlite3.OperationalError("transient busy on latest_checkpoint")
            return orig_latest()

        ledger._sequencer._store.latest_checkpoint = _flaky_latest  # type: ignore[method-assign]  # noqa: SLF001
        try:
            with pytest.raises(LedgerClientError) as err1:
                ledger.client.get_healthz()
            assert err1.value.status_code == 503
            assert ReasonCode.VERIFICATION_UNAVAILABLE in err1.value.reason_codes

            # Next call succeeds with real epoch 5 (no latch!).
            h_ok = ledger.client.get_healthz()
            assert h_ok.status == "ok"
            assert h_ok.current_epoch == "5"
        finally:
            ledger._sequencer._store.latest_checkpoint = orig_latest  # type: ignore[method-assign]  # noqa: SLF001

        # 2. Transient failure in journal.clock() -> MUST answer HTTP 503, then recover.
        orig_clock = ledger._sequencer._journal.clock  # noqa: SLF001
        c_calls = {"n": 0}

        def _flaky_clock() -> int:
            c_calls["n"] += 1
            if c_calls["n"] == 1:
                raise sqlite3.OperationalError("transient busy on journal clock")
            return orig_clock()

        ledger._sequencer._journal.clock = _flaky_clock  # type: ignore[method-assign]  # noqa: SLF001
        try:
            with pytest.raises(LedgerClientError) as err2:
                ledger.client.get_healthz()
            assert err2.value.status_code == 503
            assert ReasonCode.VERIFICATION_UNAVAILABLE in err2.value.reason_codes

            h_ok2 = ledger.client.get_healthz()
            assert h_ok2.status == "ok"
            assert h_ok2.current_epoch == "5"
        finally:
            ledger._sequencer._journal.clock = orig_clock  # type: ignore[method-assign]  # noqa: SLF001


def test_t5_sequencer_commit_clone_failure_returns_503_immediately_and_recovers(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T5: Commit-time journal clone error returns 503 immediately to all co-batched callers and recovers on retry."""
    import wwaa_services.ledger_node.sequencer.service as seq_mod

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None

        m_dig = register_account_mandate(crypto_rig, ledger, account_id="sam", operation_id="op-t5-m")
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        t_a, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t5-a",
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="t5-a",
        )
        t_b, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t5-b",
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="t5-b",
        )
        env_a = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=t_a,
            operation_id="op-t5-a",
            mandate_digest=m_dig,
        )
        env_b = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=t_b,
            operation_id="op-t5-b",
            mandate_digest=m_dig,
        )

        # Fail ONLY the commit-time clone (when pending_proposal is already saved on disk!).
        orig_clone = seq_mod.clone_journal_in_memory
        commit_fail = {"hit": False}

        def _fail_commit_clone(src: Any) -> Any:
            if (
                not commit_fail["hit"]
                and src is seq._journal  # noqa: SLF001
                and seq._store.get_pending_proposal() is not None  # noqa: SLF001
            ):
                commit_fail["hit"] = True
                raise sqlite3.OperationalError("transient EIO during sequencer commit clone")
            return orig_clone(src)

        seq.hold_batcher()
        errors: dict[str, Any] = {}

        def _submit(key: str, op_id: str, env: dict[str, Any], idem: str) -> None:
            try:
                errors[key] = client.submit_ledger_op(
                    LedgerOpRequest(operation_id=op_id, envelope=env, wait_ms=0),
                    idempotency_key=idem,
                )
            except Exception as exc:
                errors[key] = exc

        with monkeypatch.context() as mp:
            mp.setattr(seq_mod, "clone_journal_in_memory", _fail_commit_clone)
            th_a = threading.Thread(target=_submit, args=("a", "op-t5-a", env_a, "idem-t5-a"))
            th_b = threading.Thread(target=_submit, args=("b", "op-t5-b", env_b, "idem-t5-b"))
            th_a.start()
            th_b.start()
            try:
                seq.wait_for_batch_queue(2)
                assert seq.batch_queue_size() == 2
            finally:
                seq.release_batcher()
                th_a.join()
                th_b.join()

        assert commit_fail["hit"] is True
        # BOTH co-batched callers must receive HTTP 503 VERIFICATION_UNAVAILABLE (never HTTP 500, never FINAL).
        for k in ("a", "b"):
            assert isinstance(errors[k], LedgerClientError), f"expected LedgerClientError for {k}, got {errors[k]!r}"
            assert errors[k].status_code == 503
            assert ReasonCode.VERIFICATION_UNAVAILABLE in errors[k].reason_codes
        assert client.get_healthz().status == "degraded"

        # Once fault clears, re-submitting op-t5-a finalises the pending block and health recovers to ok!
        r_retry = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-t5-a", envelope=env_a, wait_ms=0),
            idempotency_key="idem-t5-a",
        )
        assert r_retry.status == "FINAL"
        assert client.get_healthz().status == "ok"


def test_t6_validator_vote_store_read_error_returns_unavailable_degraded_and_recovers(
    crypto_rig: SessionCryptoRig,
) -> None:
    """T6: Transient sqlite3.DatabaseError in validator get_vote returns unavailable + degraded health and recovers."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        assert ledger._sequencer is not None  # noqa: SLF001

        # Advance height 1 with validator-2 stopped so we can submit prop1 directly to validator-2.
        ledger.stop_validator("validator-2")
        clk1 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="t6 height 1"),
            idempotency_key="clk-t6-1",
        )
        assert clk1.checkpoint_seq == "1"
        prop1 = ValidatorProposalRequest.model_validate(
            ledger._sequencer._store.get_proposal_archive(1)  # noqa: SLF001
        )
        ledger.start_validator("validator-2")

        v2 = ledger._validators["validator-2"]  # noqa: SLF001
        orig_get_vote = v2._vote_store.get_vote  # noqa: SLF001
        hit = {"n": 0}

        def _flaky_get_vote(seq_n: int) -> Any:
            hit["n"] += 1
            if hit["n"] == 1:
                raise sqlite3.DatabaseError("corrupt page in votes table")
            return orig_get_vote(seq_n)

        v2._vote_store.get_vote = _flaky_get_vote  # type: ignore[method-assign]  # noqa: SLF001
        try:
            # Must NOT raise HTTP 500; must return accepted=False, VERIFICATION_UNAVAILABLE, and degraded health.
            resp_fail = ledger.validator_clients["validator-2"].submit_validator_proposal(
                prop1, idempotency_key="idem-t6-fail"
            )
            assert resp_fail.accepted is False
            assert ReasonCode.VERIFICATION_UNAVAILABLE in resp_fail.reason_codes
            assert ledger.validator_clients["validator-2"].get_healthz().status == "degraded"

            # Next call succeeds once transient read error clears, and health returns to ok!
            resp_ok = ledger.validator_clients["validator-2"].submit_validator_proposal(
                prop1, idempotency_key="idem-t6-ok"
            )
            assert resp_ok.accepted is True
            assert ledger.validator_clients["validator-2"].get_healthz().status == "ok"
        finally:
            v2._vote_store.get_vote = orig_get_vote  # type: ignore[method-assign]  # noqa: SLF001


def test_t7_late_genesis_transient_read_error_recovers_without_restart(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """T7: Transient read error on genesis.json answers 503 + degraded and recovers on retry without restart."""
    import wwaa_services.ledger_node.validator.service as val_mod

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

            orig_load = val_mod.load_genesis
            calls = {"n": 0}

            def _flaky_load(path: Path) -> Any:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise GenesisError("failed to read genesis.json") from OSError("transient EIO")
                return orig_load(path)

            with monkeypatch.context() as mp:
                mp.setattr(val_mod, "load_genesis", _flaky_load)
                # First attempt: 503 VERIFICATION_UNAVAILABLE + degraded health.
                with pytest.raises(LedgerClientError) as err:
                    client.submit_validator_proposal(prop0, idempotency_key="idem-t7-fail")
                assert err.value.status_code == 503
                assert ReasonCode.VERIFICATION_UNAVAILABLE in err.value.reason_codes
                assert client.get_healthz().status == "degraded"

                # Second attempt (fault cleared, NO restart): MUST succeed and recover health to ok!
                ok_resp = client.submit_validator_proposal(prop0, idempotency_key="idem-t7-ok")
                assert ok_resp.accepted is True
                assert client.get_healthz().status == "ok"
        finally:
            client.close()
    finally:
        svc.close()


def test_t8_two_sig_obs_scoped_to_signer_pair_and_named_by_digest(
    crypto_rig: SessionCryptoRig,
) -> None:
    """T8: Two-sig obs.statement registrations are scoped to the sorted signer pair and named by statement digest."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        # Pin real terms for two distinct payer/payee pairs: (maya, alex) and (sam, alex) per Ruling 19.
        m_sam = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-t8-sam",
            operation_id="op-t8-m-sam",
        )
        rpol = _sample_royalty(b"t8-fund-maya")
        rpol_dig = digest_text(record_digest("royalty_policy", rpol))
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-t8-rpol",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="royalty_policy",
                        payload=rpol,
                        operation_id="op-t8-rpol",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-t8-rpol",
            ).status
            == "FINAL"
        )
        use_rec = validate(
            "rights.use_receipt",
            {
                "schema": "wwaa-poc/rights.use_receipt/1",
                "utilization_event_digest": digest_text(digest("wwaa-poc/v1/rights.use_receipt", b"util-t8-maya")),
                "usage_policy_digest": rpol["license_digest"],
                "result_digest": digest_text(digest("wwaa-poc/v1/rights.use_receipt", b"res-t8-maya")),
                "bom_revision_digest": rpol["bom_revision_digest"],
                "royalty_policy_digest": rpol_dig,
                "quantity": "1",
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-t8-use",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="rights.use_receipt",
                        payload=use_rec,
                        operation_id="op-t8-use",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-t8-use",
            ).status
            == "FINAL"
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        t_fund, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t8-fund-maya",
                    "amount": "20000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "1",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "license_digest": rpol["license_digest"],
                    "royalty_policy_digest": rpol_dig,
                    "bom_revision_digest": rpol["bom_revision_digest"],
                    "fee": "10000000",
                    "payer_account_id": "sam",
                }
            ],
            observation_slots=["poc:completion"],
            tag="t8-fund",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-t8-fund",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_fund,
                        operation_id="op-t8-fund",
                        mandate_digest=m_sam,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-t8-fund",
            ).status
            == "FINAL"
        )
        hooks.advance_clock(ClockAdvanceRequest(hours=1, reason="fund maya"), idempotency_key="clk-t8-1")

        # Now Maya has spendable funds and pins terms with Alex -> Pair 1 = (maya, alex).
        m_maya = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="maya",
            payee_id="alex",
            max_amount=500_000_000,
            mandate_id="m-t8-maya",
            operation_id="op-t8-m-maya",
        )
        t_ma, subj1 = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t8-ma",
                    "amount": "5000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            observation_slots=["poc:completion"],
            tag="t8-pair1",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-t8-open-ma",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="maya",
                        payload_type="terms",
                        payload=t_ma,
                        operation_id="op-t8-open-ma",
                        mandate_digest=m_maya,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-t8-open-ma",
            ).status
            == "FINAL"
        )
        # Sam pins terms with Alex -> Pair 2 = (sam, alex).
        t_sa, subj2 = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t8-sa",
                    "amount": "5000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            observation_slots=["poc:completion"],
            tag="t8-pair2",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-t8-open-sa",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_sa,
                        operation_id="op-t8-open-sa",
                        mandate_digest=m_sam,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-t8-open-sa",
            ).status
            == "FINAL"
        )
        t_sa3, subj3 = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t8-sa3",
                    "amount": "5000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            observation_slots=["poc:completion"],
            tag="t8-pair2-s3",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-t8-open-sa3",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_sa3,
                        operation_id="op-t8-open-sa3",
                        mandate_digest=m_sam,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-t8-open-sa3",
            ).status
            == "FINAL"
        )

        # Pair 1: (maya, alex) co-sign statement S1 with wrapper id "obs-h1" and Idempotency-Key "idem-obs-h1".
        env_ma, _ = _sign_two_party_obs_statement(
            crypto_rig,
            ledger.genesis,
            signer_a="maya",
            signer_b="alex",
            subject_ref=subj1,
            slot="poc:completion",
            op_id_a="op-t8-m1",
            op_id_b="op-t8-a1",
            observed_at=1,
        )
        r1 = client.submit_ledger_op(
            LedgerOpRequest(operation_id="obs-h1", envelope=env_ma, wait_ms=0),
            idempotency_key="idem-obs-h1",
        )
        assert r1.status == "FINAL"

        # Pair 2: (alex, sam) co-sign DIFFERENT statement S2 with the EXACT SAME wrapper id AND Idempotency-Key!
        env_as, _ = _sign_two_party_obs_statement(
            crypto_rig,
            ledger.genesis,
            signer_a="alex",
            signer_b="sam",
            subject_ref=subj2,
            slot="poc:completion",
            op_id_a="op-t8-a2",
            op_id_b="op-t8-s2",
            observed_at=1,
        )
        r2 = client.submit_ledger_op(
            LedgerOpRequest(operation_id="obs-h1", envelope=env_as, wait_ms=0),
            idempotency_key="idem-obs-h1",
        )
        assert r2.status == "FINAL"
        assert r2.replayed is False

        # Replaying S2 under a different wrapper id and Idempotency-Key returns replayed=True, state unchanged.
        snap_after = _snapshot_state(ledger, holds=("hold-t8-ma", "hold-t8-sa", "hold-t8-sa3"))
        r2_rep = client.submit_ledger_op(
            LedgerOpRequest(operation_id="obs-h1-replay", envelope=env_as, wait_ms=0),
            idempotency_key="idem-obs-h1-replay",
        )
        assert r2_rep.status == "FINAL"
        assert r2_rep.replayed is True
        assert _snapshot_state(ledger, holds=("hold-t8-ma", "hold-t8-sa", "hold-t8-sa3")) == snap_after

        # Same pair (alex, sam) reusing "idem-obs-h1" for a third DIFFERENT statement S3 -> 409 conflict!
        env_as3, _ = _sign_two_party_obs_statement(
            crypto_rig,
            ledger.genesis,
            signer_a="alex",
            signer_b="sam",
            subject_ref=subj3,
            slot="poc:completion",
            op_id_a="op-t8-a3",
            op_id_b="op-t8-s3",
            observed_at=1,
        )
        with pytest.raises(LedgerClientError) as conf:
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="obs-h3", envelope=env_as3, wait_ms=0),
                idempotency_key="idem-obs-h1",
            )
        assert conf.value.status_code == 409
        assert _snapshot_state(ledger, holds=("hold-t8-ma", "hold-t8-sa", "hold-t8-sa3")) == snap_after


def test_t10_mandate_registration_refuses_ledger_issuer_audience(
    crypto_rig: SessionCryptoRig,
) -> None:
    """T10 / Ruling 21: auth.mandate signed-context audience must equal mandate.audience and never the ledger issuer."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        before = _snapshot_state(ledger)

        # Case 1: mandate.audience="alex" but ctx.audience=ledger issuer -> REFUSED!
        env_mismatch, _ = _build_signed_mandate_env(
            crypto_rig,
            ledger,
            account_id="sam",
            mandate_id="m-t10-mismatch",
            mandate_audience="alex",
            ctx_audience=ledger.genesis.ledger.issuer,
            ctx_op_id="op-t10-mis",
        )
        r_mis = client.submit_ledger_op(
            LedgerOpRequest(operation_id="reg-t10-mis", envelope=env_mismatch, wait_ms=0),
            idempotency_key="idem-t10-mis",
        )
        assert r_mis.status == "REJECTED"
        assert ReasonCode.RECIPIENT_NOT_ALLOWED in r_mis.reason_codes
        assert _snapshot_state(ledger) == before

        # Case 2: mandate.audience=ledger issuer and ctx.audience=ledger issuer -> REFUSED!
        env_issuer, _ = _build_signed_mandate_env(
            crypto_rig,
            ledger,
            account_id="sam",
            mandate_id="m-t10-issuer",
            mandate_audience=ledger.genesis.ledger.issuer,
            ctx_audience=ledger.genesis.ledger.issuer,
            ctx_op_id="op-t10-iss",
        )
        r_iss = client.submit_ledger_op(
            LedgerOpRequest(operation_id="reg-t10-iss", envelope=env_issuer, wait_ms=0),
            idempotency_key="idem-t10-iss",
        )
        assert r_iss.status == "REJECTED"
        assert ReasonCode.RECIPIENT_NOT_ALLOWED in r_iss.reason_codes
        assert _snapshot_state(ledger) == before

        # Case 3: mandate.audience="alex" and ctx.audience="alex" -> ACCEPTED/FINAL!
        env_ok, _ = _build_signed_mandate_env(
            crypto_rig,
            ledger,
            account_id="sam",
            mandate_id="m-t10-ok",
            mandate_audience="alex",
            ctx_audience="alex",
            ctx_op_id="op-t10-ok",
        )
        r_ok = client.submit_ledger_op(
            LedgerOpRequest(operation_id="reg-t10-ok", envelope=env_ok, wait_ms=0),
            idempotency_key="idem-t10-ok",
        )
        assert r_ok.status == "FINAL"
        assert r_ok.checkpoint_seq is not None


def test_t14_sequencer_precheck_stops_validator_refusal_and_batch_conflict_without_halt(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T14: Part 1 exercises _validator_precheck on a validator-only refusal; Part 2 verifies same-batch staged budget conflict without a halt."""
    import wwaa_services.ledger_node.sequencer.service as seq_mod

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        seq = ledger._sequencer  # noqa: SLF001
        assert hooks is not None and seq is not None

        # Part 1: Direct divergence — envelope passes prefix check AND sequencer verify_and_plan_envelope,
        # but validators' execute_verified_envelopes refuses ONLY this marked envelope!
        marked_rpol = _sample_royalty(b"t14-precheck-marked")
        marked_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="royalty_policy",
            payload=marked_rpol,
            operation_id="op-t14-marked",
        )
        orig_exec = seq_mod.execute_verified_envelopes
        precheck_hit = {"called": False}

        def _refuse_marked(**kwargs: Any) -> list[dict[str, Any]]:
            envs = kwargs.get("envelopes", ())
            for e in envs:
                if e.get("type") == "royalty_policy" and e.get("payload") == marked_rpol:
                    precheck_hit["called"] = True
                    raise TranslationRejected(
                        ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                        "injected validator-only refusal",
                        authenticated=False,
                    )
            return orig_exec(**kwargs)

        snap_before = _snapshot_state(ledger)
        with monkeypatch.context() as mp:
            mp.setattr(seq_mod, "execute_verified_envelopes", _refuse_marked)
            rej = client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-t14-marked", envelope=marked_env, wait_ms=0),
                idempotency_key="idem-t14-marked",
            )
        assert precheck_hit["called"] is True
        assert rej.status == "REJECTED"
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in rej.reason_codes
        assert _snapshot_state(ledger) == snap_before
        assert seq.halted_state is None
        assert client.get_healthz().status == "ok"

        # Part 2: Two individually valid operations co-batched into ONE block that conflict together
        # (two 60M holds under a 100M mandate budget: each passes alone, together second exceeds budget).
        tight_m_dig = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=100_000_000,
            mandate_id="m-t14-tight",
            operation_id="op-t14-m-tight",
        )
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        t1, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t14-b1",
                    "amount": "60000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="t14-b1",
        )
        t2, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-t14-b2",
                    "amount": "60000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="t14-b2",
        )
        e1 = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=t1,
            operation_id="op-t14-b1",
            mandate_digest=tight_m_dig,
        )
        e2 = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=t2,
            operation_id="op-t14-b2",
            mandate_digest=tight_m_dig,
        )
        head_before_batch = parse_index(client.get_latest_checkpoint().body["sequence"])
        seq.hold_batcher()
        results: dict[str, Any] = {}
        errors: dict[str, BaseException] = {}

        def _run_op(k: str, oid: str, env: dict[str, Any], idk: str) -> None:
            try:
                results[k] = client.submit_ledger_op(
                    LedgerOpRequest(operation_id=oid, envelope=env, wait_ms=0),
                    idempotency_key=idk,
                )
            except BaseException as exc:  # pragma: no cover - diagnostic capture
                errors[k] = exc

        th1 = threading.Thread(target=_run_op, args=("1", "op-t14-b1", e1, "idem-t14-b1"))
        th2 = threading.Thread(target=_run_op, args=("2", "op-t14-b2", e2, "idem-t14-b2"))
        th1.start()
        th2.start()
        try:
            seq.wait_for_batch_queue(2)
            assert seq.batch_queue_size() == 2
        finally:
            seq.release_batcher()
            th1.join()
            th2.join()

        assert not errors, f"batch submit threads raised unexpectedly: {errors}"

        statuses = sorted([results["1"].status, results["2"].status])
        assert statuses == ["FINAL", "REJECTED"]
        final_resp = results["1"] if results["1"].status == "FINAL" else results["2"]
        rejected_resp = results["1"] if results["1"].status == "REJECTED" else results["2"]
        assert parse_index(final_resp.checkpoint_seq or "0") == head_before_batch + 1
        assert parse_index(client.get_latest_checkpoint().body["sequence"]) == head_before_batch + 1
        prop_next = seq._store.get_proposal_archive(head_before_batch + 1)  # noqa: SLF001
        assert prop_next is not None and len(prop_next["transactions"]) == 1
        assert ReasonCode.BUDGET_EXCEEDED in rejected_resp.reason_codes
        assert seq.halted_state is None
        assert client.get_healthz().status == "ok"

        # Subsequent block finalises cleanly across all 3 validators.
        clk = hooks.advance_clock(ClockAdvanceRequest(hours=1, reason="t14 continue"), idempotency_key="clk-t14-1")
        assert parse_index(clk.new_epoch) == 1
        assert len(client.get_latest_checkpoint().signatures) == 3
