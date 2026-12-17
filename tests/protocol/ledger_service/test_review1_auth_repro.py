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
from wwaa_core.wwap import attach_signature, pin, prepare_signed_context, unsigned_envelope
from wwaa_ledger.evidence import build_equivocation_evidence
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    PolicyUpdateRequest,
)

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    build_act1_terms,
    build_cosigned_observation_envelope,
    sign_cold_policy_update,
    sign_wwap_envelope,
)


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
    res = rig.signer_for(account_id).sign_wwap_envelope(
        account_id=account_id,
        m=mat.canonical_bytes,
        payload_type="obs.statement",
        payload=stmt,
    )
    assert res.ok and res.signature is not None and res.key_id is not None
    sig_block = validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128F,
            "key_id": res.key_id,
            "sig": format_hex(res.signature),
            "ctx": mat.context,
        },
    )
    env = attach_signature(
        unsigned_envelope("obs.statement", stmt),
        mat,
        key_id=res.key_id,
        signature=res.signature,
    )
    return stmt, sig_block, env


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 findings [1, 2]: direct bond_release/unfreeze admitted without ownership check",
)
def test_finding_1_2_direct_bond_release_and_unfreeze_refused(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Sam cannot release Alex's bond; accounts cannot send bond_unfreeze or bond_slash directly."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        bond_terms_digest = next(iter(ledger.genesis.initial_bond_terms.keys()))
        alex_bond_before = _acct_booked(client.get_ledger_account("alex"), "bond_free:alex")

        # Attack 1: Sam tries to release Alex's bond into spendable:sam.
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
            LedgerOpRequest(operation_id="op-steal-alex-bond", envelope=steal_env),
            idempotency_key="idem-steal-alex-bond",
        )
        assert steal_res.status == "REJECTED"
        assert _acct_booked(client.get_ledger_account("alex"), "bond_free:alex") == alex_bond_before

        # Attack 2: Account tries to send bond_unfreeze directly.
        unfreeze_payload = validate(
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
        )
        unfreeze_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="ledger.payload.bond_unfreeze",
            payload=unfreeze_payload,
            operation_id="op-direct-unfreeze",
        )
        unf_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-direct-unfreeze", envelope=unfreeze_env),
            idempotency_key="idem-direct-unfreeze",
        )
        assert unf_res.status == "REJECTED"
        assert ReasonCode.GRANT_RESTRICTED in unf_res.reason_codes


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [3]: co-signed observation not bound to hold/slot and reusable",
)
def test_finding_3_observation_bound_to_hold_slot_and_consumed_once(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Completion observation settles only act1-primary; reusing it on act1-secondary or T2 is refused."""
    act1 = golden["act1"]
    primary = act1["primary"]
    secondary = act1["secondary"]

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        terms, term_cid = build_act1_terms(ledger.genesis, golden)
        open_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-f3-open",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-f3-open", envelope=open_env),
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
            LedgerOpRequest(operation_id="op-f3-obs1", envelope=obs_env),
            idempotency_key="idem-f3-obs1",
        )
        assert obs_res.status in {"ACCEPTED", "FINAL"}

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
                ),
                idempotency_key="idem-f3-settle-pri",
            ).status
            == "FINAL"
        )

        # Attack A: Alex tries to reuse obs_digest to settle act1-secondary (deposit hold!).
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
            ),
            idempotency_key="idem-f3-steal-sec-reuse",
        )
        assert steal_sec_res.status == "REJECTED"
        assert client.get_ledger_hold("act1-secondary").state == "OPEN"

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
            LedgerOpRequest(operation_id="op-f3-obs2", envelope=obs2_env),
            idempotency_key="idem-f3-obs2",
        )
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
            ),
            idempotency_key="idem-f3-steal-sec-fresh",
        )
        assert steal_sec2_res.status == "REJECTED"
        assert client.get_ledger_hold("act1-secondary").state == "OPEN"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 findings [8, 10]: HOLD_REFUND_BREACH accepts any unrelated decision digest",
)
def test_finding_8_10_breach_refund_refuses_unrelated_decision(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """An equivocation decision on a bond must NOT authorise Sam to breach-refund an open hold."""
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
            operation_id="op-equiv-shared-id",
        )
        stmt_b, sig_b, env_b = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:equiv",
            kind="poc:equiv",
            measurement_tag=b"m-b",
            operation_id="op-equiv-shared-id",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-reg-eq-a", envelope=env_a),
            idempotency_key="idem-reg-eq-a",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-reg-eq-b", envelope=env_b),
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
            ),
            idempotency_key="idem-submit-equiv-f8",
        )
        assert ev_res.status == "FINAL"
        journal_page = client.get_ledger_journal(limit=100)
        dec_tx = next(e.transaction for e in journal_page.entries if e.op == "DECISION_RECORD")
        unrelated_decision = dec_tx["decision_ref"]
        assert unrelated_decision is not None

        # 2. Sam opens a hold with Alex and tries to breach-refund citing the unrelated decision.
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
                    ),
                ),
                idempotency_key="idem-f8-open",
            ).status
            == "FINAL"
        )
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
            ),
            idempotency_key="idem-f8-bad-refund",
        )
        assert ref_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in ref_res.reason_codes
        assert client.get_ledger_hold("act1-primary").state == "OPEN"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [11]: equivocation verified without bodies and replayable when swapped",
)
def test_finding_11_equivocation_requires_bodies_and_deduplicates(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Equivocation requires both bodies, matches by declared slot across op ids, and rejects replays."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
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
        ev_no_bodies = build_equivocation_evidence(
            stmt_nb1,
            sig_nb1,
            stmt_nb2,
            sig_nb2,
            alex_key,
            signing_profile=SigningProfile.TEST_128F,
        )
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
            ),
            idempotency_key="idem-f11-no-bodies",
        )
        assert res_no_bodies.status == "REJECTED"
        assert ReasonCode.NOT_MECHANICAL in res_no_bodies.reason_codes

        # 2. Register two contradictory obs.statement bodies under DIFFERENT operation_ids at the same slot.
        stmt_1, sig_1, env_1 = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:real-slot",
            kind="poc:real-slot",
            measurement_tag=b"val-1",
            operation_id="op-f11-diff-1",
        )
        stmt_2, sig_2, env_2 = _sign_obs_statement(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            subject_ref=subj,
            slot="poc:real-slot",
            kind="poc:real-slot",
            measurement_tag=b"val-2",
            operation_id="op-f11-diff-2",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-f11-reg-1", envelope=env_1),
                idempotency_key="idem-f11-reg-1",
            ).status
            in {"ACCEPTED", "FINAL"}
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-f11-reg-2", envelope=env_2),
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
            ),
            idempotency_key="idem-f11-real",
        )
        assert res_real.status == "FINAL"

        # 3. Swapping (second, first) for the same key + body pair MUST be rejected as duplicate.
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
            ),
            idempotency_key="idem-f11-swapped",
        )
        assert res_swapped.status == "REJECTED"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [15]: validator re-execution of client.rebind picks first keyset in block",
)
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
        )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(client.submit_policy_update, maya_req, idempotency_key="idem-f15-maya")
            f2 = pool.submit(client.submit_policy_update, alex_req, idempotency_key="idem-f15-alex")
            r1 = f1.result()
            r2 = f2.result()

        assert r1.status == "FINAL"
        assert r2.status == "FINAL"
        assert r1.checkpoint_seq == r2.checkpoint_seq == "1"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [19]: client.rebind accepts unsigned new_keyset replacing cold root",
)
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
        with pytest.raises(LedgerClientError) as err:
            client.submit_policy_update(
                PolicyUpdateRequest(
                    record_type="client.rebind",
                    body=rebind_body,
                    signature=cold_sig,
                    new_keyset=forged_ks,
                    new_keys={alex_cold_kid: st_alex.keys[alex_cold_kid]},
                ),
                idempotency_key="idem-f19-forged",
            )
        assert err.value.status_code in (400, 403, 422)
        assert client.get_account_status("sam").keyset["cold_root_key_id"] == st_sam.keyset["cold_root_key_id"]


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-REVIEW-1 finding [20]: ledger enforces no mandate registration or budget cap on HOLD_OPEN",
)
def test_finding_20_mandate_registration_enforces_ledger_budget(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Registering a 600 KNC cold-signed mandate causes a 1,900 KNC terms hold to fail BUDGET_EXCEEDED."""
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
        m_mat = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128S,
            execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
            account_id="sam",
            policy_epoch=1,
            authority_id="sam",
            audience=ledger.genesis.ledger.issuer,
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
        )
        assert cold_res.ok and cold_res.signature is not None and cold_res.key_id is not None
        mandate_env = attach_signature(
            unsigned_envelope("auth.mandate", mandate_body),
            m_mat,
            key_id=cold_res.key_id,
            signature=cold_res.signature,
        )
        reg_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-reg-mandate-f20", envelope=mandate_env),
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
                ),
            ),
            idempotency_key="idem-f20-overspend",
        )
        assert big_res.status == "REJECTED"
        assert ReasonCode.BUDGET_EXCEEDED in big_res.reason_codes
