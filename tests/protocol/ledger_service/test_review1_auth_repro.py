"""Reproduction tests for LEDGER-REVIEW-1 authorisation, evidence, rebind, and budget findings.

Covers findings: [1, 2], [3], [8, 10], [11], [15], [19], [20].
All cryptography is real SLH-DSA via the session's isolated signers and cold device.
"""

from __future__ import annotations

import concurrent.futures
import secrets
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import format_hex, parse_amount
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.vouch.holds import carry_buffer
from wwaa_core.wwap import attach_signature, pin, prepare_signed_context, unsigned_envelope
from wwaa_ledger.evidence import build_equivocation_evidence
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    PolicyUpdateRequest,
)

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    build_act1_terms,
    build_cosigned_observation_envelope,
    register_account_mandate,
    sign_cold_policy_update,
    sign_wwap_envelope,
)


def _snapshot_state(ledger: Any) -> dict[str, Any]:
    """Full ledger state snapshot for R15 invariance assertions on refused operations."""
    client = ledger.client
    cp = client.get_latest_checkpoint()
    j_count = 0
    cursor_seq: str | None = None
    while True:
        page = client.get_ledger_journal(after_seq=cursor_seq, limit=200)
        j_count += len(page.entries)
        if not page.has_more or not page.entries:
            break
        cursor_seq = page.next_after_seq
    balances: dict[str, dict[str, int]] = {}
    for acct_id in ("sam", "alex", "maya", "nomad", "commons:collector", "commons:reserve"):
        try:
            acct = client.get_ledger_account(acct_id)
            balances[acct_id] = {r.account_ref: parse_amount(r.booked) for r in acct.accounts}
        except LedgerClientError:
            pass
    holds = {
        h.hold_id: (h.status, h.principal, h.booked, h.frozen_slice)
        for h in ledger._sequencer._journal.holds()  # noqa: SLF001
    }
    bonds = {
        b.bond_account: (b.free_booked, b.frozen_booked, b.slashed_findings, b.freeze_decision)
        for b in ledger._sequencer._journal.bonds()  # noqa: SLF001
    }
    return {
        "checkpoint_seq": cp.body["sequence"],
        "checkpoint_digest": cp.body_digest,
        "registry_root": ledger._sequencer._meta.state_digest(),  # noqa: SLF001
        "journal_count": j_count,
        "balances": balances,
        "holds": holds,
        "bonds": bonds,
    }


def _acct_booked(accounts_resp: Any, ref: str) -> int:
    for row in accounts_resp.accounts:
        if row.account_ref == ref:
            return parse_amount(row.booked)
    raise AssertionError(f"missing account row {ref!r}")


def _sign_obs_statement(
    rig: SessionCryptoRig,
    genesis: Any,
    *,
    account_id: str,
    subject_ref: str,
    slot: str,
    kind: str,
    measurement_tag: bytes,
    operation_id: str,
    observed_at: int = 0,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Sign a single ``obs.statement`` and return ``(statement, sig_block, wwap_envelope)``."""
    acct = genesis.account(account_id)
    assert acct.keyset_commitment is not None
    stmt = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": subject_ref,
            "role": "poc:observer",
            "kind": kind,
            "observed_at": str(observed_at),
            "measurements_digest": digest_text(digest("wwaa-poc/v1/obs.statement", measurement_tag)),
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128F,
        execution_domain_digest=genesis.ledger.execution_domain_digest,
        account_id=account_id,
        policy_epoch=1,
        authority_id=account_id,
        audience=genesis.ledger.issuer,
        operation_id=operation_id,
        nonce=secrets.token_bytes(16),
        not_before=0,
        expires_at=10_000,
        keyset_commitment=acct.keyset_commitment,
        payload_type="obs.statement",
        payload=stmt,
        purpose=SignPurpose.WWAP_ENVELOPE.value,
    )
    key_id, signature = rig.sign_delegate_bytes(account_id, mat.canonical_bytes)
    sig_block = validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128F,
            "key_id": key_id,
            "sig": format_hex(signature),
            "ctx": mat.context,
        },
    )
    env = attach_signature(
        unsigned_envelope("obs.statement", stmt),
        mat,
        key_id=key_id,
        signature=signature,
    )
    return stmt, sig_block, env


def test_finding_1_2_direct_bond_release_and_unfreeze_refused(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Sam cannot release Alex's bond; accounts cannot send ledger-only payloads; owners can release free cover and sweep own spendable."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None
        bond_terms_digest = next(iter(ledger.genesis.initial_bond_terms.keys()))
        alex_bond_before = _acct_booked(client.get_ledger_account("alex"), "bond_free:alex")

        # Attack 1: Sam tries to release Alex's bond into spendable:sam.
        snap_before_attacks = _snapshot_state(ledger)
        steal_payload = validate(
            "ledger.payload.bond_release",
            {
                "schema": "wwaa-poc/ledger.payload.bond_release/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "bond_terms_digest": bond_terms_digest,
                "bond_account": "bond_free:alex",
                "payee_account": "spendable:sam",
                "amount": "149000000",
            },
        )
        steal_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="ledger.payload.bond_release",
            payload=steal_payload,
            operation_id="op-steal-alex-bond",
        )
        steal_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-steal-alex-bond", envelope=steal_env, wait_ms=0),
            idempotency_key="idem-steal-alex-bond",
        )
        assert steal_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in steal_res.reason_codes
        assert _acct_booked(client.get_ledger_account("alex"), "bond_free:alex") == alex_bond_before
        assert _snapshot_state(ledger) == snap_before_attacks

        # Attack 2: Account tries to send ledger-only direct payloads (unfreeze, slash, freeze, post, decision, issue_fixture).
        ledger_only_cases: list[tuple[str, dict[str, Any]]] = [
            (
                "ledger.payload.bond_unfreeze",
                validate(
                    "ledger.payload.bond_unfreeze",
                    {
                        "schema": "wwaa-poc/ledger.payload.bond_unfreeze/1",
                        "asset_id": FIXTURE_ASSET_ID,
                        "exponent": FIXTURE_ASSET_EXPONENT,
                        "frozen_account": "bond_frozen:alex",
                        "bond_account": "bond_free:alex",
                        "amount": "1000000",
                        "decision_digest": digest_text(digest("wwaa-poc/v1/decision.record", b"fake")),
                    },
                ),
            ),
            (
                "ledger.payload.bond_freeze",
                validate(
                    "ledger.payload.bond_freeze",
                    {
                        "schema": "wwaa-poc/ledger.payload.bond_freeze/1",
                        "asset_id": FIXTURE_ASSET_ID,
                        "exponent": FIXTURE_ASSET_EXPONENT,
                        "bond_account": "bond_free:alex",
                        "frozen_account": "bond_frozen:alex",
                        "amount": "1000000",
                        "decision_digest": digest_text(digest("wwaa-poc/v1/decision.record", b"fake-f")),
                    },
                ),
            ),
            (
                "ledger.payload.bond_slash",
                validate(
                    "ledger.payload.bond_slash",
                    {
                        "schema": "wwaa-poc/ledger.payload.bond_slash/1",
                        "asset_id": FIXTURE_ASSET_ID,
                        "exponent": FIXTURE_ASSET_EXPONENT,
                        "frozen_account": "bond_frozen:alex",
                        "payee_account": "commons:reserve",
                        "amount": "1000000",
                        "decision_digest": digest_text(digest("wwaa-poc/v1/decision.record", b"fake-s")),
                    },
                ),
            ),
            (
                "ledger.payload.bond_post",
                validate(
                    "ledger.payload.bond_post",
                    {
                        "schema": "wwaa-poc/ledger.payload.bond_post/1",
                        "asset_id": FIXTURE_ASSET_ID,
                        "exponent": FIXTURE_ASSET_EXPONENT,
                        "bond_terms_digest": bond_terms_digest,
                        "payer_account": "spendable:alex",
                        "bond_account": "bond_free:alex",
                        "amount": "1000000",
                    },
                ),
            ),
            (
                "ledger.payload.decision_record",
                validate(
                    "ledger.payload.decision_record",
                    {
                        "schema": "wwaa-poc/ledger.payload.decision_record/1",
                        "decision_record_digest": digest_text(digest("wwaa-poc/v1/decision.record", b"fake-d")),
                    },
                ),
            ),
            (
                "ledger.payload.issue_fixture",
                validate(
                    "ledger.payload.issue_fixture",
                    {
                        "schema": "wwaa-poc/ledger.payload.issue_fixture/1",
                        "asset_id": FIXTURE_ASSET_ID,
                        "exponent": FIXTURE_ASSET_EXPONENT,
                        "beneficiary_account": "spendable:alex",
                        "amount": "1000000",
                    },
                ),
            ),
        ]
        for idx, (ptype, body) in enumerate(ledger_only_cases):
            op_id = f"op-direct-refuse-{idx}"
            env = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="alex",
                payload_type=ptype,
                payload=body,
                operation_id=op_id,
            )
            res = client.submit_ledger_op(
                LedgerOpRequest(operation_id=op_id, envelope=env, wait_ms=0),
                idempotency_key=f"idem-direct-refuse-{idx}",
            )
            assert res.status == "REJECTED", ptype
            assert ReasonCode.GRANT_RESTRICTED in res.reason_codes, ptype
        assert _snapshot_state(ledger) == snap_before_attacks

        # Attack 3: Sam tries to sweep Alex's spendable account.
        sweep_policy_digest = digest_text(digest("wwaa-poc/v1/ledger.payload.demurrage_sweep", b"pol"))
        bad_sweep = validate(
            "ledger.payload.demurrage_sweep",
            {
                "schema": "wwaa-poc/ledger.payload.demurrage_sweep/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "source_account": "spendable:alex",
                "collector_account": "commons:collector",
                "amount": "1",
                "policy_digest": sweep_policy_digest,
                "interval_epochs": "1",
                "balance_version": "1",
                "accrual_key": "accrual-bad-1",
            },
        )
        bad_sweep_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-bad-sweep",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="ledger.payload.demurrage_sweep",
                    payload=bad_sweep,
                    operation_id="op-bad-sweep",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-bad-sweep",
        )
        assert bad_sweep_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in bad_sweep_res.reason_codes
        assert _snapshot_state(ledger) == snap_before_attacks

        # Authorised owner BOND_RELEASE (Alex releases part of own unlocked free bond with no open holds).
        own_rel = validate(
            "ledger.payload.bond_release",
            {
                "schema": "wwaa-poc/ledger.payload.bond_release/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "bond_terms_digest": bond_terms_digest,
                "bond_account": "bond_free:alex",
                "payee_account": "spendable:alex",
                "amount": "1000000",
            },
        )
        own_rel_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-alex-own-bond-rel",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="ledger.payload.bond_release",
                    payload=own_rel,
                    operation_id="op-alex-own-bond-rel",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-alex-own-bond-rel",
        )
        assert own_rel_res.status == "FINAL"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == 1_000_000

        # Authorised owner DEMURRAGE_SWEEP (Sam sweeps own spendable account after +1h).
        hooks.advance_clock(ClockAdvanceRequest(hours=1, reason="accrue decay"), idempotency_key="clk-f1-1h")
        sam_acct_1h = client.get_ledger_account("sam")
        sam_row_1h = next(r for r in sam_acct_1h.accounts if r.account_ref == "spendable:sam")
        accrued_sam = parse_amount(sam_row_1h.booked) - parse_amount(sam_row_1h.live)
        assert accrued_sam > 0
        own_sweep = validate(
            "ledger.payload.demurrage_sweep",
            {
                "schema": "wwaa-poc/ledger.payload.demurrage_sweep/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "source_account": "spendable:sam",
                "collector_account": "commons:collector",
                "amount": str(accrued_sam),
                "policy_digest": sweep_policy_digest,
                "interval_epochs": "1",
                "balance_version": "1",
                "accrual_key": "accrual-sam-1",
            },
        )
        own_sweep_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-sam-own-sweep",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="ledger.payload.demurrage_sweep",
                    payload=own_sweep,
                    operation_id="op-sam-own-sweep",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-sam-own-sweep",
        )
        assert own_sweep_res.status == "FINAL"


def test_finding_3_observation_bound_to_hold_slot_and_consumed_once(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Completion observation settles only act1-primary; reusing it or another observation on act1-secondary is refused, and Act 1 reaches golden numbers."""
    act1 = golden["act1"]
    primary = act1["primary"]
    secondary = act1["secondary"]

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-f3-mandate"
        )
        terms, term_cid = build_act1_terms(ledger.genesis, golden)

        # Unauthorised HOLD_OPEN: bond obligor (Alex) cannot open a hold against own bond.
        snap_before_self_open = _snapshot_state(ledger)
        self_open = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f3-alex-self-open",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-f3-alex-self-open",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f3-alex-self-open",
        )
        assert self_open.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in self_open.reason_codes
        assert _snapshot_state(ledger) == snap_before_self_open

        open_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-f3-open",
            mandate_digest=mandate_digest,
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-f3-open", envelope=open_env, wait_ms=0),
                idempotency_key="idem-f3-open",
            ).status
            == "FINAL"
        )

        hooks.advance_clock(
            ClockAdvanceRequest(hours=primary["terminal_epoch"], reason="f3 +72h"),
            idempotency_key="clk-f3-72",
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
            operation_id="op-f3-obs1",
        )
        obs_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-f3-obs1", envelope=obs_env, wait_ms=0),
            idempotency_key="idem-f3-obs1",
        )
        assert obs_res.status in {"ACCEPTED", "FINAL"}
        assert obs_res.checkpoint_seq is not None

        # Unauthorised HOLD_SETTLE: payer (Sam) cannot instruct HOLD_SETTLE.
        snap_before_sam_settle = _snapshot_state(ledger)
        sam_settle = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-primary",
                "op": "HOLD_SETTLE",
                "amount": str(primary["principal"]),
                "basis_digest": obs_digest,
            },
        )
        sam_settle_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f3-sam-settle",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="vouch.instruction",
                    payload=sam_settle,
                    operation_id="op-f3-sam-settle",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f3-sam-settle",
        )
        assert sam_settle_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in sam_settle_res.reason_codes
        assert _snapshot_state(ledger) == snap_before_sam_settle

        # Legitimate settlement of act1-primary succeeds.
        settle_pri = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-primary",
                "op": "HOLD_SETTLE",
                "amount": str(primary["principal"]),
                "basis_digest": obs_digest,
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-f3-settle-pri",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="vouch.instruction",
                        payload=settle_pri,
                        operation_id="op-f3-settle-pri",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-f3-settle-pri",
            ).status
            == "FINAL"
        )

        # Attack A: Alex tries to reuse obs_digest to settle act1-secondary (deposit hold!).
        snap_before_steal_a = _snapshot_state(ledger)
        steal_sec = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-secondary",
                "op": "HOLD_SETTLE",
                "amount": str(secondary["principal"]),
                "basis_digest": obs_digest,
            },
        )
        steal_sec_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f3-steal-sec-reuse",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=steal_sec,
                    operation_id="op-f3-steal-sec-reuse",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f3-steal-sec-reuse",
        )
        assert steal_sec_res.status == "REJECTED"
        assert client.get_ledger_hold("act1-secondary").state == "OPEN"
        assert _snapshot_state(ledger) == snap_before_steal_a

        # Attack B: Even with a brand-new co-signed observation, release-default act1-secondary cannot be settled.
        obs2_env, obs2_digest = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=term_cid,
            slot="poc:completion",
            observed_at=72,
            operation_id="op-f3-obs2",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-f3-obs2", envelope=obs2_env, wait_ms=0),
            idempotency_key="idem-f3-obs2",
        )
        snap_before_steal_b = _snapshot_state(ledger)
        steal_sec2 = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-secondary",
                "op": "HOLD_SETTLE",
                "amount": str(secondary["principal"]),
                "basis_digest": obs2_digest,
            },
        )
        steal_sec2_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f3-steal-sec-fresh",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=steal_sec2,
                    operation_id="op-f3-steal-sec-fresh",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f3-steal-sec-fresh",
        )
        assert steal_sec2_res.status == "REJECTED"
        assert client.get_ledger_hold("act1-secondary").state == "OPEN"
        assert _snapshot_state(ledger) == snap_before_steal_b

        # Act 1 regression (Ruling 23): advance +24h to +96h, payer (Sam) is refused even after
        # claim_window_epochs, and payee (Alex) releases act1-secondary with exact Act 1 golden numbers.
        hooks.advance_clock(
            ClockAdvanceRequest(
                hours=secondary["terminal_epoch"] - primary["terminal_epoch"],
                reason="f3 +96h",
            ),
            idempotency_key="clk-f3-96",
        )
        rel_sec = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-secondary",
                "op": "HOLD_RELEASE",
                "amount": str(secondary["principal"]),
                "basis_digest": digest_text(digest("wwaa-poc/v1/ledger.payload.hold_release", b"act1-cw-96")),
            },
        )
        sam_rel_sec_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f3-rel-sec-sam",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="vouch.instruction",
                    payload=rel_sec,
                    operation_id="op-f3-rel-sec-sam",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f3-rel-sec-sam",
        )
        assert sam_rel_sec_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in sam_rel_sec_res.reason_codes
        rel_sec_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f3-rel-sec",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=rel_sec,
                    operation_id="op-f3-rel-sec",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f3-rel-sec",
        )
        assert rel_sec_res.status == "FINAL"
        assert client.get_ledger_hold("act1-secondary").state == "RELEASED"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == primary["payee_amount"]
        expected_min_decay = (
            primary["hold_decay"]
            + primary["lien_decay"]
            + secondary["hold_decay"]
            + secondary["lien_decay"]
        )
        assert _acct_booked(client.get_ledger_account("commons:collector"), "commons:collector") >= expected_min_decay


def test_finding_8_10_breach_refund_refuses_unrelated_decision(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """An equivocation decision on a bond must NOT authorise Sam to breach-refund; payee admission DOES."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client

        # 1. Produce a real DECISION_RECORD from Alex equivocating on an observation slot.
        subj = digest_text(digest("wwaa-poc/v1/terms", b"unrelated-subj"))
        stmt_a, sig_a, env_a = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:equiv",
            kind="poc:equiv",
            measurement_tag=b"m-a",
            operation_id="op-reg-eq-a",
        )
        stmt_b, sig_b, env_b = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:equiv",
            kind="poc:equiv",
            measurement_tag=b"m-b",
            operation_id="op-reg-eq-b",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-reg-eq-a", envelope=env_a, wait_ms=0),
            idempotency_key="idem-reg-eq-a",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-reg-eq-b", envelope=env_b, wait_ms=0),
            idempotency_key="idem-reg-eq-b",
        )
        alex_key_rec = ledger.genesis.all_keys_for_account("alex")[sig_a["key_id"]]
        ev = build_equivocation_evidence(
            stmt_a,
            sig_a,
            stmt_b,
            sig_b,
            alex_key_rec,
            signing_profile=SigningProfile.TEST_128F,
        )
        ev_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-submit-equiv-f8",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="equivocation.evidence",
                    payload=ev,
                    operation_id="op-submit-equiv-f8",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-submit-equiv-f8",
        )
        assert ev_res.status == "FINAL"
        journal_page = client.get_ledger_journal(limit=100)
        dec_tx = next(e.transaction for e in journal_page.entries if e.transaction["op"] == "DECISION_RECORD")
        unrelated_decision = dec_tx["decision_ref"]
        assert unrelated_decision is not None

        # 2. Sam opens a hold with Alex and tries to breach-refund citing the unrelated decision.
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-f8-mandate"
        )
        terms, _cid = build_act1_terms(ledger.genesis, golden)
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-f8-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-f8-open",
                        mandate_digest=mandate_digest,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-f8-open",
            ).status
            == "FINAL"
        )
        snap_before_bad_ref = _snapshot_state(ledger)
        bad_refund = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-primary",
                "op": "HOLD_REFUND_BREACH",
                "amount": str(golden["act1"]["primary"]["principal"]),
                "basis_digest": unrelated_decision,
            },
        )
        ref_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f8-bad-refund",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="vouch.instruction",
                    payload=bad_refund,
                    operation_id="op-f8-bad-refund",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f8-bad-refund",
        )
        assert ref_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in ref_res.reason_codes
        assert client.get_ledger_hold("act1-primary").state == "OPEN"
        assert _snapshot_state(ledger) == snap_before_bad_ref

        # 3. Authorised HOLD_REFUND_BREACH: payee (Alex) admits breach and refunds Sam.
        good_refund = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-primary",
                "op": "HOLD_REFUND_BREACH",
                "amount": str(golden["act1"]["primary"]["principal"]),
                "basis_digest": digest_text(digest("wwaa-poc/v1/ledger.payload.hold_refund_breach", b"admit")),
            },
        )
        good_ref_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f8-good-refund",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=good_refund,
                    operation_id="op-f8-good-refund",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f8-good-refund",
        )
        assert good_ref_res.status == "FINAL"
        assert client.get_ledger_hold("act1-primary").state == "RELEASED"


def test_finding_11_equivocation_requires_bodies_and_deduplicates(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Equivocation requires both bodies, matches by declared slot across op ids, rejects replays, and auto-slashes after response window."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None
        subj = digest_text(digest("wwaa-poc/v1/terms", b"f11-subj"))

        # 1. Submitting equivocation.evidence WITHOUT registering the two bodies MUST be refused.
        stmt_nb1, sig_nb1, _env_nb1 = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:nobody",
            kind="poc:nobody",
            measurement_tag=b"nb-1",
            operation_id="op-nb-same-id",
        )
        stmt_nb2, sig_nb2, _env_nb2 = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:nobody",
            kind="poc:nobody",
            measurement_tag=b"nb-2",
            operation_id="op-nb-same-id",
        )
        alex_key = ledger.genesis.all_keys_for_account("alex")[sig_nb1["key_id"]]
        snap_before_nb = _snapshot_state(ledger)
        ev_no_bodies = dict(
            build_equivocation_evidence(
                stmt_nb1,
                sig_nb1,
                stmt_nb2,
                sig_nb2,
                alex_key,
                signing_profile=SigningProfile.TEST_128F,
            )
        )
        ev_no_bodies.pop("first_statement", None)
        ev_no_bodies.pop("second_statement", None)
        res_no_bodies = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f11-no-bodies",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="equivocation.evidence",
                    payload=ev_no_bodies,
                    operation_id="op-f11-no-bodies",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f11-no-bodies",
        )
        assert res_no_bodies.status == "REJECTED"
        assert ReasonCode.NOT_MECHANICAL in res_no_bodies.reason_codes
        assert _snapshot_state(ledger) == snap_before_nb

        # 2. Register two contradictory obs.statement bodies under DIFFERENT operation_ids at the same slot.
        stmt_1, sig_1, env_1 = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:real-slot",
            kind="poc:real-slot",
            measurement_tag=b"val-1",
            operation_id="op-f11-reg-1",
        )
        stmt_2, sig_2, env_2 = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:real-slot",
            kind="poc:real-slot",
            measurement_tag=b"val-2",
            operation_id="op-f11-reg-2",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-f11-reg-1", envelope=env_1, wait_ms=0),
                idempotency_key="idem-f11-reg-1",
            ).status
            in {"ACCEPTED", "FINAL"}
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-f11-reg-2", envelope=env_2, wait_ms=0),
                idempotency_key="idem-f11-reg-2",
            ).status
            in {"ACCEPTED", "FINAL"}
        )

        ev_real = build_equivocation_evidence(
            stmt_1,
            sig_1,
            stmt_2,
            sig_2,
            alex_key,
            signing_profile=SigningProfile.TEST_128F,
        )
        res_real = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f11-real",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="equivocation.evidence",
                    payload=ev_real,
                    operation_id="op-f11-real",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f11-real",
        )
        assert res_real.status == "FINAL"
        bond_terms = next(iter(ledger.genesis.initial_bond_terms.values()))
        resp_win = int(bond_terms["response_window_epochs"])
        claim = parse_amount(bond_terms["base_amount"])
        reserved = _acct_booked(client.get_ledger_account("alex"), "bond_frozen:alex")
        assert reserved == claim + carry_buffer(claim, 0, resp_win)

        # 3. Swapping (second, first) for the same key + body pair MUST be rejected as duplicate.
        snap_before_swap = _snapshot_state(ledger)
        ev_swapped = build_equivocation_evidence(
            stmt_2,
            sig_2,
            stmt_1,
            sig_1,
            alex_key,
            signing_profile=SigningProfile.TEST_128F,
        )
        res_swapped = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f11-swapped",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="equivocation.evidence",
                    payload=ev_swapped,
                    operation_id="op-f11-swapped",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f11-swapped",
        )
        assert res_swapped.status == "REJECTED"
        assert ReasonCode.COORDINATE_ALREADY_SIGNED in res_swapped.reason_codes
        assert _snapshot_state(ledger) == snap_before_swap

        # 4. Advancing clock past response_window_epochs automatically executes ledger-principal BOND_SLASH.
        hooks.advance_clock(
            ClockAdvanceRequest(hours=resp_win + 1, reason="response window elapsed"),
            idempotency_key="clk-f11-slash",
        )
        assert _acct_booked(client.get_ledger_account("alex"), "bond_frozen:alex") == 0
        assert _acct_booked(client.get_ledger_account("commons:reserve"), "commons:reserve") == claim


def test_finding_15_two_policy_updates_including_rebind_in_one_block(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Co-batched auth.policy_update (with new_keyset) + client.rebind (no new_keyset) both finalise."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F, linger_ms=250) as ledger:
        client = ledger.client
        st_maya = client.get_account_status("maya")
        st_alex = client.get_account_status("alex")

        # 1. Policy update for maya carrying new_keyset.
        maya_ks = validate(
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
        maya_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": "maya",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "active_policy_root": digest_text(digest("wwaa-poc/v1/auth.policy_update", b"f15-maya")),
                "predecessor_update_digest": None,
                "keyset_commitment": digest_text(record_digest("keyset", maya_ks)),
            },
        )
        maya_sig = sign_cold_policy_update(
            crypto_rig,
            ledger.genesis,
            account_id="maya",
            record_type="auth.policy_update",
            body=maya_body,
            policy_epoch_for_ctx=1,
            keyset_commitment=st_maya.policy_state["keyset_commitment"],
            approval_code="CODE-F15-MAYA",
        )
        maya_req = PolicyUpdateRequest(
            record_type="auth.policy_update",
            body=maya_body,
            signature=maya_sig,
            new_keyset=maya_ks,
            wait_ms=0,
        )

        # 2. client.rebind for alex (no new_keyset; rebinds to nomad runtime delegate key in genesis).
        nomad_del_kid = ledger.genesis.runtimes["nomad"].delegate_key.key_id
        alex_rebind = validate(
            "client.rebind",
            {
                "schema": "wwaa-poc/client.rebind/1",
                "account_id": "alex",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "new_delegate_key_id": nomad_del_kid,
                "writer_fence": digest_text(digest("wwaa-poc/v1/client.rebind", b"f15-fence")),
                "predecessor_update_digest": None,
            },
        )
        alex_sig = sign_cold_policy_update(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            record_type="client.rebind",
            body=alex_rebind,
            policy_epoch_for_ctx=1,
            keyset_commitment=st_alex.policy_state["keyset_commitment"],
            approval_code="CODE-F15-ALEX",
        )
        alex_req = PolicyUpdateRequest(
            record_type="client.rebind",
            body=alex_rebind,
            signature=alex_sig,
            new_keyset=None,
            wait_ms=0,
        )

        ledger.hold_batcher()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(client.submit_policy_update, maya_req, idempotency_key="idem-f15-maya")
            f2 = pool.submit(client.submit_policy_update, alex_req, idempotency_key="idem-f15-alex")
            try:
                ledger.wait_for_batch_queue(2)
                assert ledger.batch_queue_size() == 2
            finally:
                ledger.release_batcher()
            r1 = f1.result()
            r2 = f2.result()

        assert r1.status == "FINAL"
        assert r2.status == "FINAL"
        assert r1.checkpoint_seq == r2.checkpoint_seq == "1"


def test_finding_19_rebind_refuses_unsigned_new_keyset(
    crypto_rig: SessionCryptoRig,
) -> None:
    """client.rebind must refuse an unsigned caller new_keyset that attempts to replace cold_root."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        st_sam = client.get_account_status("sam")
        st_alex = client.get_account_status("alex")
        nomad_del_kid = ledger.genesis.runtimes["nomad"].delegate_key.key_id

        rebind_body = validate(
            "client.rebind",
            {
                "schema": "wwaa-poc/client.rebind/1",
                "account_id": "sam",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "new_delegate_key_id": nomad_del_kid,
                "writer_fence": digest_text(digest("wwaa-poc/v1/client.rebind", b"f19-fence")),
                "predecessor_update_digest": None,
            },
        )
        cold_sig = sign_cold_policy_update(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            record_type="client.rebind",
            body=rebind_body,
            policy_epoch_for_ctx=1,
            keyset_commitment=st_sam.policy_state["keyset_commitment"],
            approval_code="CODE-F19-REBIND",
        )
        # Attacker substitutes Alex's cold root inside unsigned new_keyset.
        alex_cold_kid = st_alex.keyset["cold_root_key_id"]
        forged_ks = validate(
            "keyset",
            {
                "schema": "wwaa-poc/keyset/1",
                "account_id": "sam",
                "policy_epoch": "2",
                "delegate_key_ids": [nomad_del_kid],
                "adjudicator_key_ids": list(st_sam.keyset["adjudicator_key_ids"]),
                "kem_key_id": st_sam.keyset["kem_key_id"],
                "cold_root_key_id": alex_cold_kid,
            },
        )
        snap_before_f19 = _snapshot_state(ledger)
        with pytest.raises(LedgerClientError) as err:
            client.submit_policy_update(
                PolicyUpdateRequest(
                    record_type="client.rebind",
                    body=rebind_body,
                    signature=cold_sig,
                    new_keyset=forged_ks,
                    new_keys={alex_cold_kid: st_alex.keys[alex_cold_kid]},
                    wait_ms=0,
                ),
                idempotency_key="idem-f19-forged",
            )
        assert err.value.status_code in (400, 403, 422)
        assert client.get_account_status("sam").keyset["cold_root_key_id"] == st_sam.keyset["cold_root_key_id"]
        assert _snapshot_state(ledger) == snap_before_f19

        # Unauthorised POLICY_UPDATE: delegate key signing auth.policy_update is refused (POLICY_UPDATE_NOT_COLD_ROOT).
        pol_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": "sam",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "active_policy_root": digest_text(digest("wwaa-poc/v1/auth.policy_update", b"del-bad")),
                "predecessor_update_digest": None,
                "keyset_commitment": st_sam.policy_state["keyset_commitment"],
            },
        )
        del_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="auth.policy_update",
            payload=pol_body,
            operation_id="op-del-pol-bad",
        )
        with pytest.raises(LedgerClientError) as del_pol_err:
            client.submit_policy_update(
                PolicyUpdateRequest(
                    record_type="auth.policy_update",
                    body=pol_body,
                    signature=del_env["att"][0],
                    wait_ms=0,
                ),
                idempotency_key="idem-del-pol-bad",
            )
        assert ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT in del_pol_err.value.reason_codes
        assert _snapshot_state(ledger) == snap_before_f19


def test_finding_20_mandate_registration_enforces_ledger_budget(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Registering a 600 KNC cold-signed mandate allows <=600 KNC and refuses 1,900 KNC with BUDGET_EXCEEDED."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        st_sam = client.get_account_status("sam")

        mandate_body = validate(
            "auth.mandate",
            {
                "schema": "wwaa-poc/auth.mandate/1",
                "mandate_id": "mandate-sam-f20",
                "principal_id": "sam",
                "delegate_id": "sam",
                "delegate_key_id": st_sam.keyset["delegate_key_ids"][0],
                "audience": "alex",
                "policy_digest": st_sam.policy_state["active_policy_root"],
                "allowed_actions": [ActionKind.PAY_HOLD.value, ActionKind.OBSERVE.value],
                "recipient_rules": ["alex"],
                "purpose_rules": ["poc:commerce"],
                "data_scope": ["poc:summary"],
                "procedure_digest": None,
                "runtime_profile_digest": None,
                "tool_bindings": [],
                "per_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "600000000"}],
                "fee_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "20000000"}],
                "budget_window_and_refund_rule": {"window_epochs": "168", "refund_rule_digest": None},
                "budget_authority_id": "budget-sam-f20",
                "challenge_policy": None,
                "expires_at": "168",
                "status_reference": st_sam.checkpoint_digest,
                "attenuation": {
                    "parent_mandate_digest": None,
                    "depth_remaining": "1",
                    "issuer_key_id": st_sam.keyset["cold_root_key_id"],
                },
            },
        )
        mandate_digest = digest_text(record_digest("auth.mandate", mandate_body))
        # Unauthorised: delegate key cannot register auth.mandate (cold root required).
        snap_before_del_m = _snapshot_state(ledger)
        del_mandate_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="auth.mandate",
            payload=mandate_body,
            operation_id="op-reg-mandate-del-bad",
        )
        del_m_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-reg-mandate-del-bad", envelope=del_mandate_env, wait_ms=0),
            idempotency_key="idem-reg-mandate-del-bad",
        )
        assert del_m_res.status == "REJECTED"
        assert ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT in del_m_res.reason_codes
        assert _snapshot_state(ledger) == snap_before_del_m

        m_mat = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128S,
            execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
            account_id="sam",
            policy_epoch=1,
            authority_id="sam",
            audience="alex",
            operation_id="op-reg-mandate-f20",
            nonce=secrets.token_bytes(16),
            not_before=0,
            expires_at=168,
            keyset_commitment=st_sam.policy_state["keyset_commitment"],
            payload_type="auth.mandate",
            payload=mandate_body,
            purpose=SignPurpose.ROOT_MANDATE.value,
        )
        cold_res = crypto_rig.cold.client.sign_root_mandate(
            account_id="sam",
            m=m_mat.context,
            payload=mandate_body,
            approval_code="CODE-F20-MANDATE",
            approval_binding=build_approval_binding(
                approval_code="CODE-F20-MANDATE",
                account_id="sam",
                node_id="node-sam",
                kind="MANDATE_ISSUE",
                payload_digest=str(m_mat.context["payload_digest"]),
            ),
        )
        assert cold_res.ok and cold_res.signature is not None and cold_res.key_id is not None
        mandate_env = attach_signature(
            unsigned_envelope("auth.mandate", mandate_body),
            m_mat,
            key_id=cold_res.key_id,
            signature=cold_res.signature,
        )
        reg_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-reg-mandate-f20", envelope=mandate_env, wait_ms=0),
            idempotency_key="idem-reg-mandate-f20",
        )
        assert reg_res.status in {"ACCEPTED", "FINAL"}
        assert reg_res.checkpoint_seq is not None

        # Delegate key tries to open a 1,900 KNC hold exceeding the 600 KNC cap.
        bond_ref = next(iter(ledger.genesis.initial_bond_terms.keys()))
        big_terms = pin(
            {
                "hash_suite": "shake256-512",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "price": "1900000000",
                "fees": [],
                "holds": [
                    {
                        "hold_id": "hold-overspend-f20",
                        "amount": "1900000000",
                        "release_rule_digest": digest_text(digest("wwaa-poc/v1/terms", b"r")),
                        "max_hold_epochs": "24",
                        "default_action": "release",
                    }
                ],
                "completion_predicate_digest": digest_text(digest("wwaa-poc/v1/terms", b"p")),
                "dispute_policy_digest": digest_text(digest("wwaa-poc/v1/terms", b"d")),
                "rights_dependencies": [],
                "observation_slots": [],
                "bond_ref": bond_ref,
            },
            {
                "schema": "wwaa-poc/app_terms/1",
                "app_schema_cid": digest_text(digest("wwaa-poc/v1/app_schema", b"{}")),
                "body": {"k": "overspend"},
            },
        ).terms
        snap_before_big = _snapshot_state(ledger)
        big_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f20-overspend",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=big_terms,
                    operation_id="op-f20-overspend",
                    mandate_digest=mandate_digest,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f20-overspend",
        )
        assert big_res.status == "REJECTED"
        assert ReasonCode.BUDGET_EXCEEDED in big_res.reason_codes
        assert _snapshot_state(ledger) == snap_before_big

        # A 400 KNC hold within the 600 KNC cap succeeds!
        ok_terms = pin(
            {
                "hash_suite": "shake256-512",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "price": "400000000",
                "fees": [],
                "holds": [
                    {
                        "hold_id": "hold-within-f20",
                        "amount": "400000000",
                        "release_rule_digest": digest_text(digest("wwaa-poc/v1/terms", b"r2")),
                        "max_hold_epochs": "24",
                        "default_action": "release",
                    }
                ],
                "completion_predicate_digest": digest_text(digest("wwaa-poc/v1/terms", b"p2")),
                "dispute_policy_digest": digest_text(digest("wwaa-poc/v1/terms", b"d2")),
                "rights_dependencies": [],
                "observation_slots": [],
                "bond_ref": bond_ref,
            },
            {
                "schema": "wwaa-poc/app_terms/1",
                "app_schema_cid": digest_text(digest("wwaa-poc/v1/app_schema", b"{}")),
                "body": {"k": "within"},
            },
        ).terms
        ok_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-f20-within",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=ok_terms,
                    operation_id="op-f20-within",
                    mandate_digest=mandate_digest,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-f20-within",
        )
        assert ok_res.status == "FINAL"
