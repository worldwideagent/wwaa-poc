"""Reproduction tests for LEDGER-REVIEW-1 state, clock, quorum, restart, and custody findings.

Covers findings: [4, 5], [6], [7, 12, 14], [9, 13], [16, 17, 22], [18], [21], [23], [24], [25], [26].
All cryptography is real SLH-DSA via the session's isolated signers, cold device, and validators.
"""

from __future__ import annotations

import concurrent.futures
import os
import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.canonical import dumps, format_hex, parse_amount, parse_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import pin, prepare_signed_context
from wwaa_ledger.quorum import SigningProfile, build_checkpoint_signed_context
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.bootstrap import build_genesis, load_peers, load_seed, read_public_directories
from wwaa_services.ledger_node.config import ValidatorConfig, parse_address_port, reject_wildcard_bind
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
)
from wwaa_services.ledger_node.core import DEFAULT_VALIDATOR_IDS, InProcessLedger
from wwaa_services.ledger_node.validator.keystore import ValidatorKeystore
from wwaa_services.ledger_node.validator.service import ValidatorService

from tests.protocol.ledger_service.conftest import (
    PEERS_PATH,
    SEED_PATH,
    SIGNER_NAMES,
    SessionCryptoRig,
    build_act1_terms,
    build_cosigned_observation_envelope,
    sign_wwap_envelope,
)


def _acct_booked(accounts_resp: Any, ref: str) -> int:
    for row in accounts_resp.accounts:
        if row.account_ref == ref:
            return parse_amount(row.booked)
    raise AssertionError(f"missing account row {ref!r}")


def _single_hold_terms(
    genesis: Any,
    *,
    hold_id: str,
    amount: int,
    max_hold_epochs: int,
    default_action: str,
    claim_window_epochs: int | None = None,
    observation_slots: list[str] | None = None,
    rights_dependencies: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    bond_ref = next(iter(genesis.initial_bond_terms.keys()))
    rule = digest_text(digest("wwaa-poc/v1/terms", f"default:{default_action}".encode("ascii")))
    hold_line: dict[str, Any] = {
        "hold_id": hold_id,
        "amount": str(amount),
        "release_rule_digest": rule,
        "max_hold_epochs": str(max_hold_epochs),
        "default_action": default_action,
    }
    if claim_window_epochs is not None:
        hold_line["claim_window_epochs"] = str(claim_window_epochs)
    pinned = pin(
        {
            "hash_suite": "shake256-512",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "price": str(amount),
            "fees": [],
            "holds": [hold_line],
            "completion_predicate_digest": digest_text(digest("wwaa-poc/v1/terms", b"pred")),
            "dispute_policy_digest": digest_text(digest("wwaa-poc/v1/terms", b"disp")),
            "rights_dependencies": rights_dependencies or [],
            "observation_slots": observation_slots if observation_slots is not None else ["poc:completion"],
            "bond_ref": bond_ref,
        },
        {
            "schema": "wwaa-poc/app_terms/1",
            "app_schema_cid": digest_text(digest("wwaa-poc/v1/app_schema", b"{}")),
            "body": {"k": hold_id},
        },
    )
    return pinned.terms, pinned.term_cid


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 findings [4, 5]: sequencer and validators crash on restart over existing data",
)
def test_finding_4_5_restart_sequencer_and_validators_on_existing_data(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Stopping and restarting the entire cluster on the same directories continues the chain."""
    persist_dir = tmp_path / "cluster_persist"
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger1:
        terms, _cid = build_act1_terms(ledger1.genesis, golden)
        assert (
            ledger1.client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-restart-1",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger1.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-restart-1",
                    ),
                ),
                idempotency_key="idem-restart-1",
            ).status
            == "FINAL"
        )
        assert ledger1.hooks_client is not None
        ledger1.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=2, reason="before restart"),
            idempotency_key="clk-before-restart",
        )
        head_before = ledger1.client.get_latest_checkpoint().body_digest

    # Warm restart on the exact same persist_dir (all existing SQLite databases preserved).
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger2:
        assert ledger2.client.get_latest_checkpoint().body["sequence"] == "2"
        assert ledger2.client.get_latest_checkpoint().body_digest == head_before
        assert ledger2.client.get_ledger_hold("act1-primary").state == "OPEN"
        assert ledger2.hooks_client is not None
        clk_after = ledger2.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="after restart"),
            idempotency_key="clk-after-restart",
        )
        assert clk_after.checkpoint_seq == "3"
        assert clk_after.new_epoch == "3"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [6]: co-batched duplicate op replays into block and halts commit",
)
def test_finding_6_cobatched_duplicate_op_does_not_halt_chain(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Two co-batched requests sharing one operation_id never add duplicate txs or halt the chain."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F, linger_ms=250) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        terms, _cid = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-f6-dup",
            amount=10_000_000,
            max_hold_epochs=24,
            default_action="release",
        )
        env1 = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-f6-dup",
        )
        env2 = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-f6-dup",
        )

        def _send(env: dict[str, Any]) -> Any:
            try:
                return client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-f6-dup", envelope=env),
                    idempotency_key="idem-f6-dup",
                )
            except LedgerClientError as exc:
                return exc

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_send, env1)
            f2 = pool.submit(_send, env2)
            r1 = f1.result()
            r2 = f2.result()

        finals = [r for r in (r1, r2) if not isinstance(r, LedgerClientError) and r.status == "FINAL"]
        conflicts = [r for r in (r1, r2) if isinstance(r, LedgerClientError) and r.status_code == 409]
        assert len(finals) == 1
        assert len(conflicts) == 1

        # The chain MUST continue committing subsequent blocks cleanly!
        clk = hooks.advance_clock(
            ClockAdvanceRequest(hours=1, reason="after f6"),
            idempotency_key="clk-after-f6",
        )
        assert clk.checkpoint_seq == "2"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 findings [7, 12, 14]: registrations never reach validators; Act 2 settle halts chain",
)
def test_finding_7_12_14_rights_settle_act2_and_archive_replay(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Act 2 settlement with rights_dependencies finalises on all three validators with golden numbers."""
    act2 = golden["act2"]
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        bom_digest = digest_text(digest("wwaa-poc/v1/spine.bom", b"act2-bom"))
        lic_digest = digest_text(digest("wwaa-poc/v1/rights.grant", b"act2-license"))
        royalty = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": bom_digest,
                "license_digest": lic_digest,
                "fee_split": [
                    {"payee_account_id": "maya", "basis_points": 7000},
                    {"payee_account_id": "spendable:pool-act2", "basis_points": 2800},
                    {"payee_account_id": "commons:reserve", "basis_points": 200},
                ],
                "pool_account_id": "spendable:pool-act2",
                "pool_split": [
                    {"payee_account_id": "acoustic-lab", "basis_points": 6000},
                    {"payee_account_id": "hvac-coop", "basis_points": 4000},
                ],
                "cascade": "NONE",
            },
        )
        rpol_digest = digest_text(record_digest("royalty_policy", royalty))
        use_receipt = validate(
            "rights.use_receipt",
            {
                "schema": "wwaa-poc/rights.use_receipt/1",
                "utilization_event_digest": digest_text(digest("wwaa-poc/v1/rights.use_receipt", b"u-1")),
                "usage_policy_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"up-1")),
                "result_digest": digest_text(digest("wwaa-poc/v1/spine.revision", b"res-1")),
                "bom_revision_digest": bom_digest,
                "royalty_policy_digest": rpol_digest,
                "quantity": "1",
            },
        )

        # Register royalty_policy and rights.use_receipt in blocks.
        rp_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-act2-rpol",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="royalty_policy",
                    payload=royalty,
                    operation_id="op-act2-rpol",
                ),
            ),
            idempotency_key="idem-act2-rpol",
        )
        assert rp_res.checkpoint_seq is not None

        ur_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-act2-urec",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="rights.use_receipt",
                    payload=use_receipt,
                    operation_id="op-act2-urec",
                ),
            ),
            idempotency_key="idem-act2-urec",
        )
        assert ur_res.checkpoint_seq is not None

        terms, term_cid = _single_hold_terms(
            ledger.genesis,
            hold_id="act2-hold",
            amount=act2["principal"],
            max_hold_epochs=act2["time_limit"],
            default_action="settle",
            rights_dependencies=[
                {
                    "license_digest": lic_digest,
                    "royalty_policy_digest": rpol_digest,
                    "bom_revision_digest": bom_digest,
                    "fee": str(act2["fee"]),
                    "payer_account_id": "sam",
                }
            ],
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-act2-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-act2-open",
                    ),
                ),
                idempotency_key="idem-act2-open",
            ).status
            == "FINAL"
        )

        hooks.advance_clock(
            ClockAdvanceRequest(hours=act2["terminal_epoch"], reason="act2 +72h"),
            idempotency_key="clk-act2-72",
        )

        obs_env, obs_digest = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=term_cid,
            slot="poc:completion",
            observed_at=72,
            operation_id="op-act2-obs",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-act2-obs", envelope=obs_env),
                idempotency_key="idem-act2-obs",
            ).checkpoint_seq
            is not None
        )

        settle_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act2-hold",
                "op": "HOLD_SETTLE",
                "amount": str(act2["principal"]),
                "basis_digest": obs_digest,
            },
        )
        settle_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-act2-settle",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=settle_payload,
                    operation_id="op-act2-settle",
                ),
            ),
            idempotency_key="idem-act2-settle",
        )
        assert settle_res.status == "FINAL"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == act2["base_payee_amount"]
        assert _acct_booked(client.get_ledger_account("maya"), "spendable:maya") == act2["publisher_amount"]
        assert _acct_booked(client.get_ledger_account("acoustic-lab"), "spendable:acoustic-lab") == act2["upstream_first"]
        assert _acct_booked(client.get_ledger_account("hvac-coop"), "spendable:hvac-coop") == act2["upstream_second"]
        assert _acct_booked(client.get_ledger_account("commons:reserve"), "commons:reserve") == act2["commons_net"]


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 findings [9, 13]: time limits block clock, payer claim-window release and HOLD_DISPOSE missing",
)
def test_finding_9_13_time_limit_defaults_claim_window_and_dispose(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Time limits execute pinned defaults automatically, payer releases after claim window, and HOLD_DISPOSE works."""
    # Part A & B: settle-default and release-default holds close automatically across a multi-hour advance.
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        t_settle, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-auto-settle",
            amount=50_000_000,
            max_hold_epochs=2,
            default_action="settle",
        )
        t_release, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-auto-release",
            amount=30_000_000,
            max_hold_epochs=4,
            default_action="release",
            claim_window_epochs=1,
        )
        for op_id, t_body in (("op-auto-1", t_settle), ("op-auto-2", t_release)):
            assert (
                client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=op_id,
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="sam",
                            payload_type="terms",
                            payload=t_body,
                            operation_id=op_id,
                        ),
                    ),
                    idempotency_key=f"idem-{op_id}",
                ).status
                == "FINAL"
            )

        # Multi-hour advance crossing BOTH limits (2 and 4) in ONE block with NO co-signature!
        clk = hooks.advance_clock(
            ClockAdvanceRequest(hours=5, reason="cross both limits"),
            idempotency_key="clk-cross-limits",
        )
        assert clk.new_epoch == "5"
        assert client.get_ledger_hold("hold-auto-settle").state == "SETTLED"
        assert client.get_ledger_hold("hold-auto-release").state == "RELEASED"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == 50_000_000

    # Part C: Payer release after claim window + Part D: Act 3 freeze/settle-around/HOLD_DISPOSE.
    act3 = golden["act3"]
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        # Payer release after claim window (claim_window_epochs=2, limit=24).
        t_cw, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-claim-win",
            amount=10_000_000,
            max_hold_epochs=24,
            default_action="release",
            claim_window_epochs=2,
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-cw-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_cw,
                        operation_id="op-cw-open",
                    ),
                ),
                idempotency_key="idem-cw-open",
            ).status
            == "FINAL"
        )
        hooks.advance_clock(ClockAdvanceRequest(hours=2, reason="claim window passed"), idempotency_key="clk-cw-2")
        rel_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-claim-win",
                "op": "HOLD_RELEASE",
                "amount": "10000000",
                "basis_digest": digest_text(digest("wwaa-poc/v1/ledger.payload.hold_release", b"cw-passed")),
            },
        )
        rel_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-cw-payer-rel",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="vouch.instruction",
                    payload=rel_payload,
                    operation_id="op-cw-payer-rel",
                ),
            ),
            idempotency_key="idem-cw-payer-rel",
        )
        assert rel_res.status == "FINAL"
        assert client.get_ledger_hold("hold-claim-win").state == "RELEASED"

        # Bilateral dispute.disposition -> HOLD_DISPOSE.
        t_disp, cid_disp = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-act3",
            amount=act3["principal"],
            max_hold_epochs=act3["time_limit"],
            default_action="settle",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-disp-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_disp,
                        operation_id="op-disp-open",
                    ),
                ),
                idempotency_key="idem-disp-open",
            ).status
            == "FINAL"
        )
        case_intent = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "case_id": "case-act3",
                "term_cid": cid_disp,
                "hold_id": "hold-act3",
                "held_amount": str(act3["frozen_slice"]),
                "alleged_rule": "poc:rule",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"ev")),
                "opened_at": "2",
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-disp-freeze",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="dispute.case_intent",
                        payload=case_intent,
                        operation_id="op-disp-freeze",
                    ),
                ),
                idempotency_key="idem-disp-freeze",
            ).status
            == "FINAL"
        )
        obs_env, obs_digest = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=cid_disp,
            slot="poc:completion",
            observed_at=2,
            operation_id="op-disp-obs",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-disp-obs", envelope=obs_env),
            idempotency_key="idem-disp-obs",
        )
        settle_around = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-act3",
                "op": "HOLD_SETTLE",
                "amount": str(act3["principal"] - act3["frozen_slice"]),
                "basis_digest": obs_digest,
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-disp-settle",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="vouch.instruction",
                        payload=settle_around,
                        operation_id="op-disp-settle",
                    ),
                ),
                idempotency_key="idem-disp-settle",
            ).status
            == "FINAL"
        )
        disp_body = validate(
            "dispute.disposition",
            {
                "schema": "wwaa-poc/dispute.disposition/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "case_id": "case-act3",
                "term_cid": cid_disp,
                "hold_id": "hold-act3",
                "held_amount": str(act3["frozen_slice"]),
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "awards": [{"payee_account_id": "sam", "amount": str(act3["frozen_slice"])}],
                "case_cost": "0",
                "release_amount": "0",
                "basis_digest": digest_text(digest("wwaa-poc/v1/dispute.disposition", b"agree")),
            },
        )
        sig_blocks = []
        for party in ("sam", "alex"):
            acct = ledger.genesis.account(party)
            assert acct.keyset_commitment is not None
            mat = prepare_signed_context(
                suite_id=SUITE_SLH_DSA_128F,
                execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
                account_id=party,
                policy_epoch=1,
                authority_id=party,
                audience=ledger.genesis.ledger.issuer,
                operation_id=f"op-disp-final-{party}",
                nonce=secrets.token_bytes(16),
                not_before=0,
                expires_at=10_000,
                keyset_commitment=acct.keyset_commitment,
                payload_type="dispute.disposition",
                payload=disp_body,
                purpose=SignPurpose.WWAP_ENVELOPE.value,
            )
            sres = crypto_rig.signer_for(party).sign_wwap_envelope(
                account_id=party,
                m=mat.canonical_bytes,
                payload_type="dispute.disposition",
                payload=disp_body,
            )
            assert sres.ok and sres.signature is not None and sres.key_id is not None
            sig_blocks.append(
                validate(
                    "signature.block",
                    {
                        "schema": "wwaa-poc/signature.block/1",
                        "alg": SUITE_SLH_DSA_128F,
                        "key_id": sres.key_id,
                        "sig": format_hex(sres.signature),
                        "ctx": mat.context,
                    },
                )
            )
        disp_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "dispute.disposition",
                "payload": disp_body,
                "att": sig_blocks,
            },
        )
        disp_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-disp-final", envelope=disp_env),
            idempotency_key="idem-disp-final",
        )
        assert disp_res.status == "FINAL"
        assert client.get_ledger_hold("hold-act3").state == "DISPOSED"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 findings [16, 17, 22]: validator two-file final non-atomic; stranded replica reports ok",
)
def test_finding_16_17_22_validator_crash_between_writes_recovers_and_healthz_honest(
    crypto_rig: SessionCryptoRig,
    tmp_path: Path,
) -> None:
    """Simulated failure between replica backup and vote-store commit recovers and never masks degraded health."""
    persist_dir = tmp_path / "val_crash"
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger:
        assert ledger.hooks_client is not None
        # Inject a one-shot crash on validator-2 right when committing vote-store final for Block 1.
        v2 = ledger._validators["validator-2"]  # noqa: SLF001
        orig_record = v2._vote_store.record_finalized  # noqa: SLF001
        tripped = {"done": False}

        def _fail_once(*args: Any, **kwargs: Any) -> Any:
            if not tripped["done"]:
                tripped["done"] = True
                raise OSError("simulated power loss between replica.sqlite3 and vote_store")
            return orig_record(*args, **kwargs)

        v2._vote_store.record_finalized = _fail_once  # type: ignore[method-assign]  # noqa: SLF001
        clk1 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="block 1"),
            idempotency_key="clk-crash-1",
        )
        assert clk1.checkpoint_seq == "1"

        # Immediately after the interrupted write, validator-2 either recovered or is NOT falsely ok.
        h2 = ledger.validator_clients["validator-2"].get_healthz()
        if h2.head_sequence != "1":
            assert h2.status == "degraded"

        # Restore write capability and advance to Block 2: validator-2 must recover and reach head 2!
        v2._vote_store.record_finalized = orig_record  # type: ignore[method-assign]  # noqa: SLF001
        clk2 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="block 2"),
            idempotency_key="clk-crash-2",
        )
        assert clk2.checkpoint_seq == "2"
        h2_after = ledger.validator_clients["validator-2"].get_healthz()
        assert h2_after.status == "ok"
        assert h2_after.head_sequence == "2"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [18]: await_finality=false parks in memory and returns 404 on status",
)
def test_finding_18_await_finality_false_is_durable_immediately(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Nothing is acknowledged ACCEPTED unless durably recorded; await_finality=False finalises durably."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        terms, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-f18",
            amount=10_000_000,
            max_hold_epochs=24,
            default_action="release",
        )
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-f18",
        )
        resp = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-f18", envelope=env, await_finality=False),
            idempotency_key="idem-f18",
        )
        assert resp.status == "FINAL"
        op_st = client.get_ledger_operation("op-f18")
        assert op_st.status == "FINAL"
        assert client.get_ledger_hold("hold-f18").state == "OPEN"


class _FaultyValidatorTransport(httpx.BaseTransport):
    """Wraps a real validator transport to inject malformed 200 or wrong-slot vote responses."""

    def __init__(self, inner: httpx.BaseTransport, mode: str, wrong_vote_fn: Any = None) -> None:
        self._inner = inner
        self.mode = mode
        self._wrong_vote_fn = wrong_vote_fn

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/validator/v1/proposals":
            if self.mode == "malformed_200":
                return httpx.Response(200, json={}, request=request)
            if self.mode == "wrong_slot" and self._wrong_vote_fn is not None:
                return httpx.Response(200, json=self._wrong_vote_fn(request), request=request)
        return self._inner.handle_request(request)


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [21]: malformed 200 reply or wrong-slot vote aborts quorum collection",
)
def test_finding_21_bad_validator_reply_and_wrong_slot_vote_do_not_abort_quorum(
    crypto_rig: SessionCryptoRig,
) -> None:
    """A single validator returning malformed 200 or a wrong-slot vote never aborts 2-of-3 quorum."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        # Variant A: validator-3 returns HTTP 200 {}.
        v3_client = ledger._sequencer._validators["validator-3"]  # noqa: SLF001
        orig_transport = v3_client._client._transport  # noqa: SLF001
        v3_client._client._transport = _FaultyValidatorTransport(orig_transport, "malformed_200")  # noqa: SLF001

        clk1 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="f21 malformed 200"),
            idempotency_key="clk-f21-malformed",
        )
        assert clk1.checkpoint_seq == "1"

        # Variant B: validator-3 returns a validly signed vote bound to the WRONG sequence slot!
        v3_svc = ledger._validators["validator-3"]  # noqa: SLF001

        def _make_wrong_slot_reply(req: httpx.Request) -> dict[str, Any]:
            import json

            prop = json.loads(req.content.decode("utf-8"))
            ctx = build_checkpoint_signed_context(
                prop["body"],
                validator_id="validator-3",
                execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
                signing_profile=SigningProfile.TEST_128F,
            )
            ctx["operation_id"] = "checkpoint:ledger:main:999"
            ctx = validate("signed.context", ctx)
            sig_bytes = v3_svc.keystore.sign_fn(SUITE_SLH_DSA_128F, dumps(ctx))
            bad_vote = validate(
                "validator.signature",
                {
                    "schema": "wwaa-poc/validator.signature/1",
                    "signing_profile": "test-128f",
                    "body_digest": prop["body_digest"],
                    "signature": {
                        "schema": "wwaa-poc/signature.block/1",
                        "alg": SUITE_SLH_DSA_128F,
                        "key_id": v3_svc.keystore.key_id,
                        "sig": format_hex(sig_bytes),
                        "ctx": ctx,
                    },
                },
            )
            return {
                "validator_id": "validator-3",
                "sequence": prop["body"]["sequence"],
                "body_digest": prop["body_digest"],
                "signing_profile": "test-128f",
                "accepted": True,
                "vote": bad_vote,
                "reason_codes": [],
                "detail": None,
            }

        v3_client._client._transport = _FaultyValidatorTransport(  # noqa: SLF001
            orig_transport, "wrong_slot", wrong_vote_fn=_make_wrong_slot_reply
        )
        clk2 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="f21 wrong slot"),
            idempotency_key="clk-f21-wrong-slot",
        )
        assert clk2.checkpoint_seq == "2"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [23]: validator does not bind its key or vote history to genesis",
)
def test_finding_23_validator_refuses_mismatched_genesis(
    crypto_rig: SessionCryptoRig,
    tmp_path: Path,
) -> None:
    """Once genesis names a validator's key or a vote store binds a genesis, mismatch is refused at start."""
    # Generate a brand-new validator-1 key and build a second genesis with a different key for validator-1.
    alt_keys = tmp_path / "alt_val1_keys"
    alt_pub = tmp_path / "alt_val1_pub"
    ValidatorKeystore(
        validator_id="validator-1",
        keys_dir=alt_keys,
        pub_dir=alt_pub,
        signing_profile=SigningProfile.TEST_128F,
    )
    seed = load_seed(SEED_PATH)
    peers = load_peers(PEERS_PATH)
    common_pubs = [h.pub_dir for h in crypto_rig.signers.values()] + [crypto_rig.cold.pub_dir]
    alt_bundle = read_public_directories(
        common_pubs + [alt_pub, crypto_rig.val_pubs_128f["validator-2"], crypto_rig.val_pubs_128f["validator-3"]],
        expected_signers=SIGNER_NAMES,
        expected_validators=DEFAULT_VALIDATOR_IDS,
        signing_profile=SigningProfile.TEST_128F,
    )
    alt_genesis = build_genesis(
        seed,
        alt_bundle,
        peers,
        demo_hooks=True,
        signing_profile=SigningProfile.TEST_128F,
    )
    alt_genesis_path = tmp_path / "alt_genesis.json"
    alt_genesis_path.write_bytes(alt_genesis.canonical_bytes)

    # Trying to start validator-1 with its ORIGINAL key against alt_genesis MUST be refused!
    vcfg = ValidatorConfig(
        validator_id="validator-1",
        keys_dir=crypto_rig.val_keys_128f["validator-1"],
        data_dir=tmp_path / "val1_data",
        pub_dir=tmp_path / "val1_pub_out",
        genesis_path=alt_genesis_path,
        bind_address="127.0.0.10",
        port=7300,
        signing_profile=SigningProfile.TEST_128F,
    )
    with pytest.raises(ValueError, match="genesis|key"):
        ValidatorService(vcfg)


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [24]: keystore repairs loose permissions and silently mints new key",
)
def test_finding_24_keystore_refuses_loose_mode_and_silent_remint(
    tmp_path: Path,
) -> None:
    """Keystore refuses non-0600 key files and refuses to silently mint a key when pub record exists."""
    keys_dir = tmp_path / "keys"
    pub_dir = tmp_path / "pub"
    ValidatorKeystore(
        validator_id="validator-1",
        keys_dir=keys_dir,
        pub_dir=pub_dir,
        signing_profile=SigningProfile.TEST_128F,
    )
    kf_128f = keys_dir / "validator_128f.key.json"
    assert kf_128f.exists()

    # 1. Loose permissions (0644) MUST be refused, never silently chmodded.
    os.chmod(kf_128f, 0o644)
    with pytest.raises(PermissionError):
        ValidatorKeystore(
            validator_id="validator-1",
            keys_dir=keys_dir,
            pub_dir=pub_dir,
            signing_profile=SigningProfile.TEST_128F,
        )

    # 2. Deleting secret key while pub_dir/validator_public_key.json exists MUST NOT silently remint.
    kf_128f.unlink()
    with pytest.raises(FileNotFoundError):
        ValidatorKeystore(
            validator_id="validator-1",
            keys_dir=keys_dir,
            pub_dir=pub_dir,
            signing_profile=SigningProfile.TEST_128F,
        )


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [25]: wildcard refusal uses five-string denylist; equivalents pass",
)
def test_finding_25_wildcard_bind_equivalent_spellings_refused() -> None:
    """Equivalent unspecified/wildcard spellings (0, 0.0.0, ::0, ::ffff:0.0.0.0) are all refused."""
    for bad in ("0", "0.0.0", "00.0.0.0", "::0", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0", "localhost"):
        with pytest.raises(ValueError, match="address|unspecified|wildcard"):
            reject_wildcard_bind(bad)
    with pytest.raises(ValueError):
        parse_address_port("tcp:0:7200", default_port=7200)


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [26]: quorum collection breaks at threshold=2, never recording 3-of-3",
)
def test_finding_26_healthy_cluster_records_three_signatures(
    crypto_rig: SessionCryptoRig,
) -> None:
    """When all three validators are healthy, a finalised block carries 3-of-3 valid signatures."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        clk = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="3-of-3 check"),
            idempotency_key="clk-f26-three-sigs",
        )
        assert clk.checkpoint_seq == "1"
        cp = ledger.client.get_checkpoint("1").to_finalized_checkpoint()
        assert len(cp.signatures) == 3
        assert parse_index(cp.body["sequence"]) == 1
