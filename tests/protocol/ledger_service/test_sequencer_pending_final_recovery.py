"""Regression tests for Finding 2: sequencer two-database commit crash and read consistency."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.canonical import format_index, parse_index
from wwaa_core.errors import ReasonCode
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.ledger_node.config import SequencerConfig
from wwaa_services.ledger_node.contract import LedgerClientError, LedgerOpRequest
from wwaa_services.ledger_node.core import InProcessLedger
from wwaa_services.ledger_node.sequencer.service import SequencerService

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    register_account_mandate,
    sign_wwap_envelope,
)
from tests.protocol.ledger_service.test_review1_state_quorum_repro import _single_hold_terms

pytestmark = pytest.mark.ledger


def test_failed_sequencer_store_commit_refuses_reads_until_healed_then_finishes_block(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When commit_finalized_block fails after sequencer.sqlite3 backup, read routes
    must refuse with 503 VERIFICATION_UNAVAILABLE instead of serving ahead state,
    and once storage recovers, the next read finishes the block cleanly.
    """
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        mandate = register_account_mandate(crypto_rig, ledger, max_amount=600_000_000)
        before_seq = parse_index(ledger.client.get_latest_checkpoint().body["sequence"])
        terms, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-crash-window",
            amount=100_000_000,
            max_hold_epochs=24,
            default_action="release",
        )
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-open-crash-window",
            mandate_digest=mandate,
        )

        orig_commit = seq._store.commit_finalized_block  # noqa: SLF001

        def _fail_commit(*_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("simulated failure before sequencer_meta commit")

        with monkeypatch.context() as mp:
            mp.setattr(seq._store, "commit_finalized_block", _fail_commit)  # noqa: SLF001
            with pytest.raises(LedgerClientError) as op_exc:
                ledger.client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-open-crash-window", envelope=env, wait_ms=0),
                    idempotency_key="idem-open-crash-window",
                )
            assert op_exc.value.status_code == 503

            # While the metadata commit stays broken, no read route may serve ahead journal state.
            for read_call in (
                lambda: ledger.client.get_ledger_hold("hold-crash-window"),
                lambda: ledger.client.get_ledger_account("sam"),
                lambda: ledger.client.get_account_status("sam"),
                lambda: ledger.client.get_latest_checkpoint(),
                lambda: ledger.client.get_healthz(),
            ):
                with pytest.raises(LedgerClientError) as read_exc:
                    read_call()
                assert read_exc.value.status_code == 503
                assert ReasonCode.VERIFICATION_UNAVAILABLE in read_exc.value.reason_codes

        # Storage recovers: the pending_final block finishes automatically on the next read.
        assert seq._store.commit_finalized_block == orig_commit  # noqa: SLF001
        hold = ledger.client.get_ledger_hold("hold-crash-window")
        assert hold.state == "OPEN"
        expected_seq = format_index(before_seq + 1)
        assert ledger.client.get_latest_checkpoint().body["sequence"] == expected_seq
        assert (
            ledger.client.get_ledger_operation("op-open-crash-window", account_id="sam").status
            == "FINAL"
        )
        assert ledger.client.get_healthz().status == "ok"


def test_sequencer_stop_between_backup_and_store_commit_finishes_on_restart_without_validators(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """If the sequencer stops right after sequencer.sqlite3 backup and before
    sequencer_meta.sqlite3 commits, start() must finish the block from pending_final
    even when no validator is reachable.
    """
    persist_dir = tmp_path / "seq_crash_between_dbs"
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger:
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        mandate = register_account_mandate(crypto_rig, ledger, max_amount=600_000_000)
        before_seq = parse_index(ledger.client.get_latest_checkpoint().body["sequence"])
        terms, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-restart-recover",
            amount=100_000_000,
            max_hold_epochs=24,
            default_action="release",
        )
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-open-restart-recover",
            mandate_digest=mandate,
        )

        def _simulate_stop(*_args: Any, **_kwargs: Any) -> Any:
            raise OSError("simulated stop between sequencer.sqlite3 and sequencer_meta.sqlite3")

        with monkeypatch.context() as mp:
            mp.setattr(seq._store, "commit_finalized_block", _simulate_stop)  # noqa: SLF001
            with pytest.raises(LedgerClientError) as exc_info:
                ledger.client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-open-restart-recover", envelope=env, wait_ms=0),
                    idempotency_key="idem-open-restart-recover",
                )
            assert exc_info.value.status_code == 503

    # Restart ONLY the sequencer with zero validators reachable: start() must finish the block.
    seq_cfg = SequencerConfig(
        data_dir=persist_dir / "data" / "ledger-sequencer",
        genesis_path=persist_dir / "genesis" / "genesis.json",
        bind_address="127.0.0.1",
        port=7200,
        hooks_bind_address="127.0.0.1",
        hooks_port=7900,
        demo_hooks=False,
        hooks_token="",
        linger_ms=0,
        quorum_timeout_ms=5000,
    )
    seq2 = SequencerService(seq_cfg, validator_clients={})
    try:
        fin = seq2.start()
        expected_seq = format_index(before_seq + 1)
        assert fin is not None
        assert fin.body["sequence"] == expected_seq
        assert seq2.get_latest_checkpoint().body["sequence"] == expected_seq
        assert seq2.get_ledger_hold("hold-restart-recover").state == "OPEN"
        assert (
            seq2.get_ledger_operation("op-open-restart-recover", account_id="sam").status == "FINAL"
        )
        health = seq2.get_healthz()
        assert health.status == "ok"
        assert health.latest_checkpoint_seq == expected_seq
    finally:
        seq2.close()
