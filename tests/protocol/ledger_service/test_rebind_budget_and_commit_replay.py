"""Regression tests for Finding 1: sequencer commit replay and post-rebind budget selection."""

from __future__ import annotations

import concurrent.futures
import secrets
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_ID, digest, digest_text, tag_for
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import attach_signature, prepare_signed_context, unsigned_envelope
from wwaa_ledger.handlers.policy import unresolved_effects_digest
from wwaa_ledger.quorum import SigningProfile
from wwaa_ledger.state import substate_digests
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    PolicyUpdateRequest,
)
from wwaa_services.ledger_node.core import InProcessLedger

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    register_account_mandate,
    sign_cold_policy_update,
    sign_wwap_envelope,
)
from tests.protocol.ledger_service.test_review1_state_quorum_repro import _single_hold_terms

pytestmark = pytest.mark.ledger


def _hash(kind: str, body: Any) -> str:
    return digest_text(digest(tag_for(kind), dumps(body)))


def _build_rebind_request(
    crypto_rig: SessionCryptoRig,
    ledger: InProcessLedger,
    *,
    account_id: str = "sam",
    approval_code: str = "REBIND-F1",
) -> PolicyUpdateRequest:
    seq = ledger._sequencer  # noqa: SLF001
    assert seq is not None
    genesis = ledger.genesis
    old = ledger.client.get_account_status(account_id)
    standby = genesis.runtimes["nomad"]
    effects = unresolved_effects_digest(seq._journal)  # noqa: SLF001
    fence = _hash("active_state.summary", [old.checkpoint_digest, effects])
    rebind = validate(
        "client.rebind",
        {
            "schema": "wwaa-poc/client.rebind/1",
            "account_id": account_id,
            "expected_policy_epoch": "1",
            "policy_epoch": "2",
            "predecessor_update_digest": None,
            "writer_fence": fence,
            "new_delegate_key_id": standby.delegate_key_id,
            "target_kem_key_id": standby.kem_key.key_id,
            "unresolved_effects_digest": effects,
        },
    )
    signature = sign_cold_policy_update(
        crypto_rig,
        genesis,
        account_id=account_id,
        record_type="client.rebind",
        body=rebind,
        policy_epoch_for_ctx=1,
        keyset_commitment=old.policy_state["keyset_commitment"],
        approval_code=approval_code,
    )
    return PolicyUpdateRequest(
        record_type="client.rebind",
        body=rebind,
        signature=signature,
        wait_ms=0,
    )


def _signed_mandate_envelope(
    crypto_rig: SessionCryptoRig,
    ledger: InProcessLedger,
    *,
    account_id: str = "sam",
    payee_id: str = "alex",
    mandate_id: str,
    operation_id: str,
    budget_authority_id: str,
    max_amount: int = 600_000_000,
    expires_at: int = 10_000,
) -> dict[str, Any]:
    st = ledger.client.get_account_status(account_id)
    delegate_kid = st.keyset["delegate_key_ids"][0]
    mandate_body = validate(
        "auth.mandate",
        {
            "schema": "wwaa-poc/auth.mandate/1",
            "mandate_id": mandate_id,
            "principal_id": account_id,
            "delegate_id": account_id,
            "delegate_key_id": delegate_kid,
            "audience": payee_id,
            "policy_digest": st.policy_state["active_policy_root"],
            "allowed_actions": [ActionKind.PAY_HOLD.value, ActionKind.OBSERVE.value],
            "recipient_rules": [payee_id],
            "purpose_rules": ["poc:commerce"],
            "data_scope": ["poc:summary"],
            "procedure_digest": None,
            "runtime_profile_digest": None,
            "tool_bindings": [],
            "per_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": str(max_amount)}],
            "fee_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "50000000"}],
            "budget_window_and_refund_rule": {"window_epochs": "168", "refund_rule_digest": None},
            "budget_authority_id": budget_authority_id,
            "challenge_policy": None,
            "expires_at": str(expires_at),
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
        execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
        account_id=account_id,
        policy_epoch=st.policy_state["policy_epoch"],
        authority_id=account_id,
        audience=payee_id,
        operation_id=operation_id,
        nonce=secrets.token_bytes(16),
        not_before=0,
        expires_at=expires_at,
        keyset_commitment=st.policy_state["keyset_commitment"],
        payload_type="auth.mandate",
        payload=mandate_body,
        writer_fence=st.active_writer_fence,
        purpose=SignPurpose.ROOT_MANDATE.value,
    )
    code = f"CODE-{secrets.token_hex(6).upper()}"
    binding = build_approval_binding(
        approval_code=code,
        account_id=account_id,
        node_id=f"node-{account_id}",
        kind="MANDATE_ISSUE",
        payload_digest=str(m_mat.context["payload_digest"]),
    )
    cold_res = crypto_rig.cold.client.sign_root_mandate(
        account_id=account_id,
        m=m_mat.context,
        payload=mandate_body,
        approval_code=code,
        approval_binding=binding,
    )
    assert cold_res.ok and cold_res.signature is not None and cold_res.key_id is not None
    return attach_signature(
        unsigned_envelope("auth.mandate", mandate_body),
        m_mat,
        key_id=cold_res.key_id,
        signature=cold_res.signature,
    )


def test_rebind_after_renewed_mandate_commits_and_reissue_uses_tightest_budget(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Rebinding after two mandates share a budget authority must commit, and a
    post-rebind reissue must bind to the prior row with the smallest remaining budget.
    """
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        m1 = register_account_mandate(
            crypto_rig,
            ledger,
            mandate_id="m-1",
            operation_id="op-reg-m-1",
            budget_authority_id="budget-shared",
            max_amount=600_000_000,
        )
        # Spend part of M1 so sam:M1 has strictly less remaining budget than M2.
        h1_terms, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-m1-prior",
            amount=350_000_000,
            max_hold_epochs=168,
            default_action="release",
        )
        h1_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=h1_terms,
            operation_id="op-open-m1-prior",
            mandate_digest=m1,
        )
        assert (
            ledger.client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-open-m1-prior", envelope=h1_env, wait_ms=0),
                idempotency_key="idem-open-m1-prior",
            ).status
            == "FINAL"
        )

        # Renew mandate before rebind with the same budget_authority_id (creates sam:M2 with 600M free).
        m2 = register_account_mandate(
            crypto_rig,
            ledger,
            mandate_id="m-2",
            operation_id="op-reg-m-2",
            budget_authority_id="budget-shared",
            max_amount=600_000_000,
        )
        assert m2 != m1
        assert seq._journal.budget_for("sam", m1) is not None  # noqa: SLF001
        assert seq._journal.budget_for("sam", m2) is not None  # noqa: SLF001

        # Rebind must commit cleanly without triggering ambiguous prior budget on commit.
        rebind_req = _build_rebind_request(crypto_rig, ledger, approval_code="REBIND-TWO-M")
        resp = ledger.client.submit_policy_update(rebind_req, idempotency_key="idem-rebind-two-m")
        assert resp.status == "FINAL"
        assert resp.policy_epoch == "2"

        # Registering a new mandate M3 after rebind must succeed and bind to sam:M1 (tightest row).
        m3 = register_account_mandate(
            crypto_rig,
            ledger,
            mandate_id="m-3",
            operation_id="op-reg-m-3",
            budget_authority_id="budget-shared",
            max_amount=600_000_000,
        )
        assert seq._journal.budget_for("sam", m3) is None  # noqa: SLF001

        st_new = ledger.client.get_account_status("sam")
        creds = {
            "policy_epoch": 2,
            "keyset_commitment": st_new.policy_state["keyset_commitment"],
            "writer_fence": st_new.active_writer_fence,
        }

        # 300M fits in untouched sam:M2 (600M free) but exceeds sam:M1 (<250M free) -> must be refused.
        over_terms, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-m3-over",
            amount=300_000_000,
            max_hold_epochs=168,
            default_action="release",
        )
        over_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            runtime_id="nomad",
            payload_type="terms",
            payload=over_terms,
            operation_id="op-open-m3-over",
            mandate_digest=m3,
            **creds,
        )
        over_resp = ledger.client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-open-m3-over", envelope=over_env, wait_ms=0),
            idempotency_key="idem-open-m3-over",
        )
        assert over_resp.status == "REJECTED"
        assert over_resp.reason_codes == [ReasonCode.BUDGET_EXCEEDED]

        # 100M fits in sam:M1 -> must succeed and charge sam:M1 while sam:M2 remains unused.
        ok_terms, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-m3-ok",
            amount=100_000_000,
            max_hold_epochs=168,
            default_action="release",
        )
        ok_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            runtime_id="nomad",
            payload_type="terms",
            payload=ok_terms,
            operation_id="op-open-m3-ok",
            mandate_digest=m3,
            **creds,
        )
        ok_resp = ledger.client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-open-m3-ok", envelope=ok_env, wait_ms=0),
            idempotency_key="idem-open-m3-ok",
        )
        assert ok_resp.status == "FINAL"
        assert ledger.wait_for_final_delivery(timeout=15.0)
        b1 = seq._journal.budget_for("sam", m1)  # noqa: SLF001
        b2 = seq._journal.budget_for("sam", m2)  # noqa: SLF001
        assert b1 is not None and b1.in_flight > 450_000_000
        assert b2 is not None and b2.in_flight == 0

        seq_sub = substate_digests(seq._journal)  # noqa: SLF001
        for vid, val in ledger._validators.items():  # noqa: SLF001
            assert substate_digests(val._journal) == seq_sub, f"diverged from {vid}"  # noqa: SLF001


def test_cobatched_mandate_and_rebind_keeps_sequencer_and_validators_in_sync(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Co-batching a second mandate and client.rebind in one block must produce
    identical budgets substate on sequencer and validators so later blocks do not halt.
    """
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None and ledger.hooks_client is not None
        register_account_mandate(
            crypto_rig,
            ledger,
            mandate_id="m-1",
            operation_id="op-reg-m-1",
            budget_authority_id="budget-shared",
            max_amount=600_000_000,
        )
        m2_env = _signed_mandate_envelope(
            crypto_rig,
            ledger,
            mandate_id="m-2",
            operation_id="op-reg-m-2",
            budget_authority_id="budget-shared",
            max_amount=600_000_000,
        )
        rebind_req = _build_rebind_request(crypto_rig, ledger, approval_code="REBIND-COBATCH")

        ledger.hold_batcher()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_m2 = pool.submit(
                ledger.client.submit_ledger_op,
                LedgerOpRequest(operation_id="op-reg-m-2", envelope=m2_env, wait_ms=0),
                idempotency_key="idem-reg-m-2",
            )
            ledger.wait_for_batch_queue(1)
            f_rebind = pool.submit(
                ledger.client.submit_policy_update,
                rebind_req,
                idempotency_key="idem-rebind-cobatch",
            )
            ledger.wait_for_batch_queue(2)
            ledger.release_batcher()
            assert f_m2.result(timeout=15.0).status == "FINAL"
            assert f_rebind.result(timeout=15.0).status == "FINAL"

        assert ledger.wait_for_final_delivery(timeout=15.0)
        seq_budgets = substate_digests(seq._journal)["budgets"]  # noqa: SLF001
        for vid, val in ledger._validators.items():  # noqa: SLF001
            assert substate_digests(val._journal)["budgets"] == seq_budgets, (  # noqa: SLF001
                f"sequencer budgets diverged from {vid}"
            )

        clk = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="post-rebind-tick"),
            idempotency_key="idem-clk-post-rebind",
        )
        assert clk.hours_advanced == 1
        assert seq.halted_state is None
        assert ledger.client.get_healthz().status == "ok"


def test_pending_uncommitted_rebind_block_continues_on_restart(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A ledger holding a finalized-by-validators but uncommitted client.rebind block
    after two same-authority mandates must finish committing on restart and advance.
    """
    import wwaa_services.ledger_node.sequencer.service as seq_mod

    persist_dir = tmp_path / "rebind_pending_restart"
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger:
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        register_account_mandate(
            crypto_rig,
            ledger,
            mandate_id="m-1",
            operation_id="op-reg-m-1",
            budget_authority_id="budget-shared",
            max_amount=600_000_000,
        )
        register_account_mandate(
            crypto_rig,
            ledger,
            mandate_id="m-2",
            operation_id="op-reg-m-2",
            budget_authority_id="budget-shared",
            max_amount=600_000_000,
        )
        rebind_req = _build_rebind_request(crypto_rig, ledger, approval_code="REBIND-RESTART")

        # Interrupt right after validators vote (pending_proposal on disk) and before commit.
        orig_clone = seq_mod.clone_journal_in_memory

        def _fail_commit_clone(src: Any) -> Any:
            if src is seq._journal and seq._store.get_pending_proposal() is not None:  # noqa: SLF001
                raise sqlite3.OperationalError("simulated stop before rebind commit")
            return orig_clone(src)

        with monkeypatch.context() as mp:
            mp.setattr(seq_mod, "clone_journal_in_memory", _fail_commit_clone)
            with pytest.raises(LedgerClientError) as err:
                ledger.client.submit_policy_update(rebind_req, idempotency_key="idem-rebind-restart")
            assert err.value.status_code == 503
        assert seq._store.get_pending_proposal() is not None  # noqa: SLF001

    # Restart on the same data dir: the pending rebind block must commit cleanly and continue.
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger2:
        seq2 = ledger2._sequencer  # noqa: SLF001
        assert seq2 is not None and ledger2.hooks_client is not None
        assert seq2._store.get_pending_proposal() is None  # noqa: SLF001
        assert ledger2.client.get_account_status("sam").policy_state["policy_epoch"] == "2"
        assert ledger2.client.get_healthz().status == "ok"

        clk = ledger2.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="after-rebind-restart"),
            idempotency_key="idem-clk-after-rebind-restart",
        )
        assert clk.hours_advanced == 1
        assert ledger2.wait_for_final_delivery(timeout=15.0)
        assert seq2.halted_state is None
