"""Quorum fault-tolerance, anti-equivocation, tampered state digests, and 128s finality tests."""

from __future__ import annotations

import copy
import threading
from typing import Any

import pytest
from wwaa_core.dst import digest, digest_text
from wwaa_core.errors import ReasonCode, Stage
from wwaa_ledger.checkpoint import verify_chain, verify_checkpoint
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    ValidatorProposalRequest,
)

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    build_act1_terms,
    register_account_mandate,
    sign_wwap_envelope,
)


def test_one_validator_stopped_still_finalises_with_two_signatures(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """With one validator stopped, blocks finalise with 2-of-3 valid signatures and say so."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-two-of-three-mandate"
        )
        ledger.stop_validator("validator-3")

        terms, _cid = build_act1_terms(ledger.genesis, golden)
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-two-of-three",
            mandate_digest=mandate_digest,
        )
        res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-two-of-three", envelope=env, wait_ms=0),
            idempotency_key="idem-two-of-three",
        )
        assert res.status == "FINAL"
        assert res.checkpoint_seq == "2"

        cp_view = client.get_checkpoint("2")
        cp = cp_view.to_finalized_checkpoint()
        assert len(cp.signatures) == 2
        v_res = verify_checkpoint(
            cp,
            validator_set=ledger.genesis.validators.validator_set,
            key_records=ledger.genesis.validator_keys_by_id(),
            expected_profile=SigningProfile.TEST_128F,
            expected_execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
        )
        assert v_res.valid
        assert v_res.quorum is not None
        assert v_res.quorum.valid_count == 2

        # When validator-3 returns, it catches up cleanly and participates in block 3!
        ledger.start_validator("validator-3")
        ledger.stop_validator("validator-1")
        assert ledger.hooks_client is not None
        clk = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="catchup check"),
            idempotency_key="clk-catchup-1",
        )
        assert clk.checkpoint_seq == "3"
        assert ledger.wait_for_final_delivery(timeout=15.0)
        assert ledger.validator_clients["validator-3"].get_healthz().head_sequence == "3"


def test_two_validators_stopped_fails_closed_and_same_block_finalises_on_return(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Two stopped: no finality, no receipt, reads unchanged; same block finalises when one returns."""
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        quorum_timeout_ms=60000,
    ) as ledger:
        client = ledger.client
        assert client.get_latest_checkpoint().body["sequence"] == "0"
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-quorum-lost-mandate"
        )
        assert client.get_latest_checkpoint().body["sequence"] == "1"
        ledger.stop_validator("validator-2")
        ledger.stop_validator("validator-3")

        terms, _cid = build_act1_terms(ledger.genesis, golden)
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-quorum-lost",
            mandate_digest=mandate_digest,
        )
        req = LedgerOpRequest(operation_id="op-quorum-lost", envelope=env, wait_ms=0)
        with pytest.raises(LedgerClientError) as exc_info:
            client.submit_ledger_op(req, idempotency_key="idem-quorum-lost")
        assert exc_info.value.status_code == 503
        assert ReasonCode.VERIFICATION_UNAVAILABLE in exc_info.value.reason_codes
        assert exc_info.value.retryable is True

        # No receipt, operation is UNKNOWN, and finalised read routes show NO hold and head still 1!
        op_st = client.get_ledger_operation("op-quorum-lost")
        assert op_st.status == "UNKNOWN"
        assert op_st.stage is Stage.UNKNOWN
        assert op_st.receipt is None
        assert client.get_latest_checkpoint().body["sequence"] == "1"
        with pytest.raises(LedgerClientError) as hold_err:
            client.get_ledger_hold("act1-primary")
        assert hold_err.value.status_code == 404

        # Record the exact body_digest validator-1 voted for at height 2.
        pending = ledger._sequencer._store.get_pending_proposal()  # noqa: SLF001
        assert pending is not None
        assert pending.sequence == 2
        frozen_body_digest = pending.body_digest

        # Bring validator-2 back online and retry the SAME operation: exact same block finalises!
        ledger.start_validator("validator-2")
        final_res = client.submit_ledger_op(req, idempotency_key="idem-quorum-lost")
        assert final_res.status == "FINAL"
        assert final_res.checkpoint_seq == "2"
        assert final_res.checkpoint_digest == frozen_body_digest
        assert final_res.receipt is not None
        assert client.get_ledger_hold("act1-primary").state == "OPEN"
        assert client.get_latest_checkpoint().body_digest == frozen_body_digest


def test_block_scheduled_while_a_delivery_worker_stops_is_delivered(
    crypto_rig: SessionCryptoRig,
) -> None:
    """A block that is final just as a validator's delivery worker stops still reaches that validator."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        hooks = ledger.hooks_client
        seq_svc = ledger._sequencer  # noqa: SLF001
        assert hooks is not None
        assert seq_svc is not None

        def _advance(height: int) -> str | None:
            return hooks.advance_clock(
                ClockAdvanceRequest(hours=1, reason=f"delivery {height}"),
                idempotency_key=f"clk-delivery-{height}",
            ).checkpoint_seq

        # After the delivery of block 1 the worker for validator-3 looks once more for a newer block.
        # Make block 2 final in that same thread, at the moment when it gives the lock back.
        last_look: list[int] = []
        second_seq: list[str | None] = []
        second_done = threading.Event()
        orig_catch_up = seq_svc._catch_up_validator_to  # noqa: SLF001

        def _note_worker(vid: str, vclient: Any, target_seq: int) -> bool:
            delivered = orig_catch_up(vid, vclient, target_seq)
            if vid == "validator-3" and target_seq == 1:
                last_look.append(threading.get_ident())
            return delivered

        class _FinalAfterLastLook(threading.Condition):
            def __exit__(self, *exc_info: Any) -> None:
                super().__exit__(*exc_info)
                if last_look == [threading.get_ident()]:
                    last_look.clear()
                    try:
                        second_seq.append(_advance(2))
                    finally:
                        second_done.set()

        seq_svc._catch_up_validator_to = _note_worker  # type: ignore[method-assign]  # noqa: SLF001
        seq_svc._sync_cond = _FinalAfterLastLook()  # noqa: SLF001

        assert _advance(1) == "1"
        assert second_done.wait(timeout=15.0)
        assert second_seq == ["2"]
        assert ledger.wait_for_final_delivery(timeout=15.0)
        assert ledger.validator_clients["validator-3"].get_healthz().head_sequence == "2"


def test_unexpected_error_in_a_delivery_worker_does_not_block_later_deliveries(
    crypto_rig: SessionCryptoRig,
) -> None:
    """An unexpected error ends only that delivery; the next block brings the validator up to date."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        hooks = ledger.hooks_client
        seq_svc = ledger._sequencer  # noqa: SLF001
        assert hooks is not None
        assert seq_svc is not None
        orig_catch_up = seq_svc._catch_up_validator_to  # noqa: SLF001

        def _fail_block_1(vid: str, vclient: Any, target_seq: int) -> bool:
            if vid == "validator-3" and target_seq == 1:
                raise RuntimeError("unexpected")
            return orig_catch_up(vid, vclient, target_seq)

        seq_svc._catch_up_validator_to = _fail_block_1  # type: ignore[method-assign]  # noqa: SLF001
        for height, head in ((1, "0"), (2, "2")):
            clk = hooks.advance_clock(
                ClockAdvanceRequest(hours=1, reason=f"delivery {height}"),
                idempotency_key=f"clk-delivery-{height}",
            )
            assert clk.checkpoint_seq == str(height)
            assert ledger.wait_for_final_delivery(timeout=15.0)
            assert ledger.validator_clients["validator-3"].get_healthz().head_sequence == head


def test_validator_refuses_second_different_block_at_same_height(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """A validator refuses a conflicting proposal at a height it has already voted for."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-equiv-mandate"
        )
        # Stop v2 and v3 so v1 votes for Block 2 without finalising it yet.
        ledger.stop_validator("validator-2")
        ledger.stop_validator("validator-3")

        terms, _cid = build_act1_terms(ledger.genesis, golden)
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-equiv-1",
            mandate_digest=mandate_digest,
        )
        with pytest.raises(LedgerClientError):
            ledger.client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-equiv-1", envelope=env, wait_ms=0),
                idempotency_key="idem-equiv-1",
            )

        pending = ledger._sequencer._store.get_pending_proposal()  # noqa: SLF001
        assert pending is not None
        original_prop = ValidatorProposalRequest.model_validate(pending.bundle["proposal"])

        # Same proposal at height 1 replays the stored vote idempotently.
        v1 = ledger.validator_clients["validator-1"]
        replay_vote = v1.submit_validator_proposal(original_prop, idempotency_key="v1-replay")
        assert replay_vote.accepted is True
        assert replay_vote.vote is not None

        # A DIFFERENT proposal at the SAME height 1 is REFUSED with COORDINATE_ALREADY_SIGNED!
        conflicting = copy.deepcopy(pending.bundle["proposal"])
        conflicting["body_digest"] = digest_text(digest("wwaa-poc/v1/ledger.checkpoint", b"fork-1"))
        conflicting_req = ValidatorProposalRequest.model_validate(conflicting)
        refused = v1.submit_validator_proposal(conflicting_req, idempotency_key="v1-conflict")
        assert refused.accepted is False
        assert refused.vote is None
        assert ReasonCode.COORDINATE_ALREADY_SIGNED in refused.reason_codes


def test_tampered_state_digest_refused_by_all_three_validators(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """A proposal whose sub-state digest / omniroot is wrong is refused by all three validators."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-tamper-mandate"
        )
        terms, _cid = build_act1_terms(ledger.genesis, golden)
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-tamper-base",
            mandate_digest=mandate_digest,
        )
        res = ledger.client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-tamper-base", envelope=env, wait_ms=0),
            idempotency_key="idem-tamper-base",
        )
        assert res.status == "FINAL"
        assert res.checkpoint_seq == "2"

        # A FINAL answer needs a quorum of votes, not that every validator has applied block 2. One
        # that has not would refuse the height of the next proposal and never compare its digests.
        assert ledger.wait_for_final_delivery(timeout=15.0)

        # Take the real proposal for block 3 while no validator can vote on it, and change one digest.
        assert ledger.hooks_client is not None
        for vid in ledger.validator_clients:
            ledger.stop_validator(vid)
        with pytest.raises(ServiceClientError):
            ledger.hooks_client.advance_clock(
                ClockAdvanceRequest(hours=1, reason="tampered digest"),
                idempotency_key="clk-tamper-3",
            )
        for vid in ledger.validator_clients:
            ledger.start_validator(vid)
        pending = ledger._sequencer._store.get_pending_proposal()  # noqa: SLF001
        assert pending is not None
        assert pending.sequence == 3
        honest_req = ValidatorProposalRequest.model_validate(pending.bundle["proposal"])
        tampered = copy.deepcopy(pending.bundle["proposal"])
        tampered["compartment_manifest"]["compartments"][0]["revision_root"] = digest_text(
            digest("wwaa-poc/v1/ledger.checkpoint", b"tampered-substate")
        )
        tampered_req = ValidatorProposalRequest.model_validate(tampered)

        for vid, vclient in ledger.validator_clients.items():
            reply = vclient.submit_validator_proposal(
                tampered_req, idempotency_key=f"tamper-{vid}"
            )
            assert reply.accepted is False, f"{vid} accepted a tampered state digest!"
            assert reply.vote is None
            assert reply.reason_codes == [ReasonCode.PAYLOAD_DIGEST_MISMATCH]
            # Other checks refuse with the same code, so the detail must name the digests.
            assert reply.detail == "sub-state digests do not match validator re-execution"

            # Without the changed digest the same validator accepts the same proposal.
            honest = vclient.submit_validator_proposal(honest_req, idempotency_key=f"honest-{vid}")
            assert honest.accepted is True, (vid, honest.detail)


@pytest.mark.slow
def test_production_128s_block_finality_and_profile_separation(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Finalise real blocks with production SLH-DSA-SHAKE-128s (7,856-byte) validator signatures."""
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.PRODUCTION_128S,
        quorum_timeout_ms=30_000,
    ) as ledger:
        client = ledger.client
        mandate_digest = register_account_mandate(
            crypto_rig,
            ledger,
            operation_id="op-prod-128s-mandate",
            wait_ms=0,
        )
        terms, _cid = build_act1_terms(ledger.genesis, golden)
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-prod-128s",
            mandate_digest=mandate_digest,
        )
        res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-prod-128s", envelope=env, wait_ms=0),
            idempotency_key="idem-prod-128s",
        )
        assert res.status == "FINAL"
        assert res.checkpoint_seq == "2"

        blocks = [
            client.get_checkpoint("0").to_finalized_checkpoint(),
            client.get_checkpoint("1").to_finalized_checkpoint(),
            client.get_checkpoint("2").to_finalized_checkpoint(),
        ]
        # Every validator signature is real SLH-DSA-SHAKE-128s (7,856 bytes = 15,712 hex chars).
        for blk in blocks:
            assert blk.signing_profile is SigningProfile.PRODUCTION_128S
            assert len(blk.signatures) >= 2
            for vote in blk.signatures:
                assert vote["signature"]["alg"] == "slh-dsa-shake-128s"
                assert len(bytes.fromhex(vote["signature"]["sig"])) == 7856

        # Verifies under PRODUCTION_128S and FAILS under TEST_128F!
        ok_res = verify_chain(
            blocks,
            validator_set=ledger.genesis.validators.validator_set,
            key_records=ledger.genesis.validator_keys_by_id(),
            expected_profile=SigningProfile.PRODUCTION_128S,
            expected_execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
        )
        assert ok_res.valid
        assert ok_res.verified_blocks == 3

        wrong_profile = verify_chain(
            blocks,
            validator_set=ledger.genesis.validators.validator_set,
            key_records=ledger.genesis.validator_keys_by_id(),
            expected_profile=SigningProfile.TEST_128F,
            expected_execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
        )
        assert not wrong_profile.valid
