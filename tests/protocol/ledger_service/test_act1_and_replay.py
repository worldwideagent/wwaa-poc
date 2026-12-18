"""Act 1 money flow, chain verification from genesis, idempotency replay, and linger batching.

Every interaction with the ledger service goes strictly through ``SequencerClient``
and ``SequencerHooksClient`` using real SLH-DSA signatures from the session's
isolated signer daemons.
"""

from __future__ import annotations

import concurrent.futures
import time
from typing import Any

import pytest
from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.demurrage_q64 import Account, decay_at
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode, Stage
from wwaa_core.merkle import verify_inclusion
from wwaa_core.types import validate
from wwaa_ledger.checkpoint import canonical_leaf_bytes, verify_chain
from wwaa_ledger.quorum import SigningProfile
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
)

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    build_act1_terms,
    build_cosigned_observation_envelope,
    register_account_mandate,
    sign_wwap_envelope,
)
from tests.protocol.ledger_service.test_recheck1_repro import _snapshot_state


def _acct_row(accounts_resp: Any, ref: str) -> Any:
    for row in accounts_resp.accounts:
        if row.account_ref == ref:
            return row
    raise AssertionError(f"missing account row {ref!r}")


def test_act1_money_flow_golden_numbers_and_chain_verification(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Act 1 end-to-end: two holds in one block, +72h settle, +96h release, all blocks verify."""
    act1 = golden["act1"]
    primary = act1["primary"]
    secondary = act1["secondary"]

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        # Genesis block 0 is finalised on start.
        health = client.get_healthz()
        assert health.status == "ok"
        assert health.latest_checkpoint_seq == "0"
        assert health.current_epoch == "0"

        sam_before = client.get_ledger_account("sam")
        assert parse_amount(_acct_row(sam_before, "spendable:sam").booked) == 2_000_000_000
        alex_before = client.get_ledger_account("alex")
        assert parse_amount(_acct_row(alex_before, "bond_free:alex").booked) == 150_000_000

        # 0b. Sam registers a cold-root mandate authorizing PAY_HOLD to Alex (Ruling 18 R5).
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-act1-mandate"
        )

        # 1. Sam dispatches ONE PAY_HOLD (terms envelope) opening BOTH holds in ONE block (Ruling 9).
        terms, term_cid = build_act1_terms(ledger.genesis, golden)
        open_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-act1-pay",
            mandate_digest=mandate_digest,
        )
        open_resp = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-act1-pay", envelope=open_env),
            idempotency_key="idem-act1-pay",
        )
        assert open_resp.status == "FINAL"
        assert open_resp.replayed is False
        assert open_resp.checkpoint_seq == "2"
        assert open_resp.receipt is not None
        assert open_resp.receipt["accepted_contract_digest"] == term_cid
        assert open_resp.receipt["finality_basis"] == open_resp.checkpoint_digest
        assert open_resp.inclusion_proof is not None

        # Verify both holds opened with exact golden locked & carry amounts.
        h_pri = client.get_ledger_hold("act1-primary")
        h_sec = client.get_ledger_hold("act1-secondary")
        assert h_pri.state == "OPEN"
        assert h_sec.state == "OPEN"
        assert parse_amount(h_pri.principal_amount) == primary["principal"]
        assert parse_amount(h_pri.carry_amount) == primary["carry"]
        assert parse_amount(h_pri.locked_amount) == primary["locked"]
        assert parse_amount(h_sec.principal_amount) == secondary["principal"]
        assert parse_amount(h_sec.carry_amount) == secondary["carry"]
        assert parse_amount(h_sec.locked_amount) == secondary["locked"]
        assert parse_amount(h_pri.locked_amount) + parse_amount(h_sec.locked_amount) == act1["locked_total"]

        # Verify Alex's bond liens equal golden liens_total.
        alex_after_open = client.get_ledger_account("alex")
        assert parse_amount(_acct_row(alex_after_open, "bond_free:alex").booked) == (
            150_000_000 - act1["liens_total"]
        )

        # 2. Advance logical clock +72h in ONE block (72 CLOCK_ADVANCE txs; Ruling 9).
        clk_72 = hooks.advance_clock(
            ClockAdvanceRequest(hours=primary["terminal_epoch"], reason="act1 settle"),
            idempotency_key="clk-act1-72",
        )
        assert clk_72.previous_epoch == "0"
        assert clk_72.new_epoch == "72"
        assert clk_72.hours_advanced == 72
        assert clk_72.checkpoint_seq == "3"

        # Live hold amounts at +72h match golden numbers (read does not mutate hold).
        h_pri_72 = client.get_ledger_hold("act1-primary")
        assert parse_amount(h_pri_72.live_amount) == primary["hold_live"]
        assert parse_amount(h_pri_72.booked) == primary["locked"]

        # 3. Settlement without co-signed observation is REFUSED (nothing pays out on one party's word).
        fake_basis = digest_text(digest("wwaa-poc/v1/obs.cosigned", b"unverified"))
        bad_settle_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-primary",
                "op": "HOLD_SETTLE",
                "amount": str(primary["principal"]),
                "basis_digest": fake_basis,
            },
        )
        bad_settle_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="vouch.instruction",
            payload=bad_settle_payload,
            operation_id="op-act1-settle-nocosign",
        )
        snap_before_nocosign = _snapshot_state(ledger, holds=("act1-primary", "act1-secondary"))
        bad_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-act1-settle-nocosign", envelope=bad_settle_env),
            idempotency_key="idem-settle-nocosign",
        )
        assert bad_res.status == "REJECTED"
        assert ReasonCode.COSIGN_MISSING in bad_res.reason_codes
        assert _snapshot_state(ledger, holds=("act1-primary", "act1-secondary")) == snap_before_nocosign

        # Register real co-signed observation signed by BOTH Sam and Alex.
        cosign_env, cosign_digest = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=term_cid,
            slot="poc:completion",
            observed_at=72,
            operation_id="op-act1-cosign",
        )
        cosign_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-act1-cosign",
                envelope=cosign_env,
                await_finality=False,
            ),
            idempotency_key="idem-act1-cosign",
        )
        assert cosign_res.status == "ACCEPTED"

        # Payer (Sam) attempting to instruct HOLD_SETTLE is REFUSED (only payee may instruct).
        sam_settle_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-primary",
                "op": "HOLD_SETTLE",
                "amount": str(primary["principal"]),
                "basis_digest": cosign_digest,
            },
        )
        sam_settle_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="vouch.instruction",
            payload=sam_settle_payload,
            operation_id="op-act1-settle-wrongparty",
        )
        snap_before_wrong_party = _snapshot_state(ledger, holds=("act1-primary", "act1-secondary"))
        wrong_party_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-act1-settle-wrongparty", envelope=sam_settle_env),
            idempotency_key="idem-settle-wrongparty",
        )
        assert wrong_party_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in wrong_party_res.reason_codes
        assert _snapshot_state(ledger, holds=("act1-primary", "act1-secondary")) == snap_before_wrong_party

        # Alex (pinned payee) instructs HOLD_SETTLE with verified co-signed observation digest.
        alex_settle_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="vouch.instruction",
            payload=sam_settle_payload,
            operation_id="op-act1-settle",
        )
        settle_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-act1-settle", envelope=alex_settle_env),
            idempotency_key="idem-act1-settle",
        )
        assert settle_res.status == "FINAL"
        assert settle_res.receipt is not None
        assert settle_res.tx_digest is not None
        assert client.get_ledger_hold("act1-primary").state == "SETTLED"

        alex_after_settle = client.get_ledger_account("alex")
        assert parse_amount(_acct_row(alex_after_settle, "spendable:alex").booked) == primary["payee_amount"]

        # 4. Advance logical clock +24h (to +96h) and release secondary hold.
        clk_96 = hooks.advance_clock(
            ClockAdvanceRequest(
                hours=secondary["terminal_epoch"] - primary["terminal_epoch"],
                reason="act1 release",
            ),
            idempotency_key="clk-act1-96",
        )
        assert clk_96.new_epoch == "96"

        h_sec_96 = client.get_ledger_hold("act1-secondary")
        assert parse_amount(h_sec_96.live_amount) == secondary["hold_live"]

        release_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-secondary",
                "op": "HOLD_RELEASE",
                "amount": str(secondary["payer_returned"]),
                "basis_digest": cosign_digest,
            },
        )
        release_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="vouch.instruction",
            payload=release_payload,
            operation_id="op-act1-release",
        )
        rel_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-act1-release", envelope=release_env),
            idempotency_key="idem-act1-release",
        )
        assert rel_res.status == "FINAL"
        assert client.get_ledger_hold("act1-secondary").state == "RELEASED"

        # 5. Verify exact golden numbers on final account balances.
        sam_final = client.get_ledger_account("sam")
        alex_final = client.get_ledger_account("alex")
        commons_final = client.get_ledger_account("commons:collector")

        # Sam's spendable balance accounts for idle decay on untouched 1,499.608402 KNC + rebate.
        assert parse_amount(_acct_row(alex_final, "spendable:alex").booked) == primary["payee_amount"]
        # Alex's bond_free holds original 150 KNC minus liens plus bond releases (and idle decay when touched).
        assert parse_amount(_acct_row(alex_final, "bond_free:alex").booked) > 149_000_000
        # Commons collector collected all hold & lien decay plus idle decay on spendable/bond balances.
        expected_min_decay = (
            primary["hold_decay"]
            + primary["lien_decay"]
            + secondary["hold_decay"]
            + secondary["lien_decay"]
        )
        assert parse_amount(_acct_row(commons_final, "commons:collector").booked) >= expected_min_decay
        # Also verify exact golden idle decay helper matches Sam's spendable balance delta.
        sam_spendable_after_open = 2_000_000_000 - act1["locked_total"]
        sam_idle_0_72 = decay_at(Account(sam_spendable_after_open, 0), 72)
        sam_at_72 = sam_spendable_after_open - sam_idle_0_72 + primary["payer_rebate"]
        sam_idle_72_96 = decay_at(Account(sam_at_72, 72), 96)
        expected_sam_final = sam_at_72 - sam_idle_72_96 + secondary["payer_returned"]
        assert parse_amount(_acct_row(sam_final, "spendable:sam").booked) == expected_sam_final

        # 6. Verify EVERY block from genesis (seq 0..latest) with real SLH-DSA verification!
        latest_cp = client.get_latest_checkpoint()
        latest_seq = parse_index(latest_cp.body["sequence"])
        assert latest_seq <= 9  # within story budget
        blocks = [client.get_checkpoint(str(i)).to_finalized_checkpoint() for i in range(latest_seq + 1)]
        chain_res = verify_chain(
            blocks,
            validator_set=ledger.genesis.validators.validator_set,
            key_records=ledger.genesis.validator_keys_by_id(),
            expected_profile=SigningProfile.TEST_128F,
            expected_execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
        )
        assert chain_res.valid, f"chain verification failed: {chain_res}"
        assert chain_res.verified_blocks == latest_seq + 1

        # 7. Verify Merkle inclusion proof returned by /proofs/{tx_digest} against history_root.
        proof_resp = client.get_inclusion_proof(settle_res.tx_digest)
        journal_page = client.get_ledger_journal(limit=200, op=LedgerOp.HOLD_SETTLE)
        assert journal_page.sum_zero_verified is True
        assert len(journal_page.entries) == 1
        settle_tx = journal_page.entries[0].transaction
        assert verify_inclusion(
            canonical_leaf_bytes(settle_tx),
            proof_resp.proof.to_merkle_proof(),
            proof_resp.history_root,
        )

        # 8. Operation status and ordered event stream reflect finalised state.
        op_status = client.get_ledger_operation("op-act1-settle")
        assert op_status.status == "FINAL"
        assert op_status.stage is Stage.CONFIRMED
        assert op_status.receipt == settle_res.receipt

        stream = client.get_ledger_stream(limit=200)
        assert len(stream.events) >= latest_seq + 1
        assert any(ev.event_type == "ledger.checkpoint.final" for ev in stream.events)


def test_idempotency_replay_posts_nothing_and_conflict_is_409(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Replay of an operation id returns stored result and posts nothing; altered body gets 409."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-replay-mandate"
        )
        terms, _cid = build_act1_terms(ledger.genesis, golden)
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-replay-1",
            mandate_digest=mandate_digest,
        )
        req = LedgerOpRequest(operation_id="op-replay-1", envelope=env)
        first = client.submit_ledger_op(req, idempotency_key="idem-replay-1")
        assert first.status == "FINAL"
        assert first.replayed is False

        head_before = client.get_latest_checkpoint().body["sequence"]
        journal_before = len(client.get_ledger_journal(limit=200).entries)

        # Exact replay returns stored result with replayed=True and posts zero new rows/blocks.
        second = client.submit_ledger_op(req, idempotency_key="idem-replay-1")
        assert second.status == "FINAL"
        assert second.replayed is True
        assert second.tx_id == first.tx_id
        assert second.tx_digest == first.tx_digest
        assert second.checkpoint_seq == first.checkpoint_seq
        assert second.checkpoint_digest == first.checkpoint_digest
        assert second.receipt == first.receipt
        assert client.get_latest_checkpoint().body["sequence"] == head_before
        assert len(client.get_ledger_journal(limit=200).entries) == journal_before

        # Same operation_id with a DIFFERENT envelope body raises 409 IDEMPOTENCY_KEY_REUSED.
        other_terms = dict(terms)
        other_terms["price"] = "401000000"
        other_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=other_terms,
            operation_id="op-replay-1",
            mandate_digest=mandate_digest,
        )
        with pytest.raises(LedgerClientError) as exc_info:
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-replay-1", envelope=other_env),
                idempotency_key="idem-replay-1",
            )
        assert exc_info.value.status_code == 409
        assert exc_info.value.code == "IDEMPOTENCY_KEY_REUSED"
        assert client.get_latest_checkpoint().body["sequence"] == head_before


def test_configurable_linger_coalesces_concurrent_ops_into_one_block(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Two operations queued before the batcher releases coalesce deterministically into ONE block."""
    del golden
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F, linger_ms=200) as ledger:
        client = ledger.client
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-linger-mandate"
        )
        bond_ref = next(iter(ledger.genesis.initial_bond_terms.keys()))
        app_cid = digest_text(digest("wwaa-poc/v1/app_schema", b'{"type":"object"}'))
        rule = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))

        def _make_single_hold_env(op_id: str, hold_id: str) -> dict[str, Any]:
            t = {
                "schema": "wwaa-poc/terms/1",
                "hash_suite": "shake256-512",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "price": "10000000",
                "fees": [],
                "holds": [
                    {
                        "hold_id": hold_id,
                        "amount": "10000000",
                        "release_rule_digest": rule,
                        "max_hold_epochs": "24",
                    }
                ],
                "completion_predicate_digest": digest_text(digest("wwaa-poc/v1/terms", b"p")),
                "dispute_policy_digest": digest_text(digest("wwaa-poc/v1/terms", b"d")),
                "rights_dependencies": [],
                "observation_slots": [],
                "bond_ref": bond_ref,
                "app_terms": {
                    "schema": "wwaa-poc/app_terms/1",
                    "app_schema_cid": app_cid,
                    "body": {"k": hold_id},
                },
            }
            return sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="sam",
                payload_type="terms",
                payload=t,
                operation_id=op_id,
                mandate_digest=mandate_digest,
            )

        env_a = _make_single_hold_env("op-linger-a", "linger-hold-a")
        env_b = _make_single_hold_env("op-linger-b", "linger-hold-b")

        # Part C: hold the batcher via the test-only assembly gate so both operations enqueue
        # before the batch is cut — deterministic even under heavy CPU load (no wall-clock race).
        ledger.hold_batcher()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(
                client.submit_ledger_op,
                LedgerOpRequest(operation_id="op-linger-a", envelope=env_a),
                idempotency_key="idem-linger-a",
            )
            fb = pool.submit(
                client.submit_ledger_op,
                LedgerOpRequest(operation_id="op-linger-b", envelope=env_b),
                idempotency_key="idem-linger-b",
            )
            try:
                for _ in range(400):
                    if ledger.batch_queue_size() >= 2:
                        break
                    time.sleep(0.005)
                assert ledger.batch_queue_size() == 2
            finally:
                ledger.release_batcher()
            ra = fa.result()
            rb = fb.result()

        assert ra.status == "FINAL"
        assert rb.status == "FINAL"
        # Both operations coalesced into the exact same checkpoint block!
        assert ra.checkpoint_seq == rb.checkpoint_seq == "2"
        assert ra.checkpoint_digest == rb.checkpoint_digest
