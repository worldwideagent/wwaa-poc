"""Round 9 reproduction and regression tests (NLSEC-01, NLSEC-02, TMO-06, TMO-07, CR-LEDGER-R12-01)."""

from __future__ import annotations

import concurrent.futures
import json
import threading
from typing import Any

import httpx
from wwaa_core.canonical import format_amount, format_hex, parse_amount, parse_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import prepare_signed_context, unsigned_envelope
from wwaa_core.wwap.terms import pin
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import LedgerEvidenceItem, LedgerOpRequest

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    register_account_mandate,
    sign_wwap_envelope,
)


def _hold_terms(
    genesis: Any,
    *,
    hold_id: str,
    amount: int,
    max_hold_epochs: int,
    default_action: str = "release",
    claim_window_epochs: int | None = None,
    settle_slot: str | None = None,
) -> tuple[dict[str, Any], str]:
    bond_ref = next(iter(genesis.initial_bond_terms.keys()))
    hold_line: dict[str, Any] = {
        "hold_id": hold_id,
        "amount": format_amount(amount),
        "release_rule_digest": digest_text(
            digest("wwaa-poc/v1/terms", f"default:{default_action}".encode("ascii"))
        ),
        "max_hold_epochs": str(max_hold_epochs),
        "default_action": default_action,
    }
    if claim_window_epochs is not None:
        hold_line["claim_window_epochs"] = str(claim_window_epochs)
    slots = [settle_slot] if settle_slot is not None else ["poc:completion"]
    if settle_slot is not None:
        hold_line["settle_slot"] = settle_slot
    pinned = pin(
        {
            "hash_suite": "shake256-512",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "price": format_amount(amount),
            "fees": [],
            "holds": [hold_line],
            "completion_predicate_digest": digest_text(digest("wwaa-poc/v1/terms", b"pred")),
            "dispute_policy_digest": digest_text(digest("wwaa-poc/v1/terms", b"disp")),
            "rights_dependencies": [],
            "observation_slots": slots,
            "bond_ref": bond_ref,
        },
        {
            "schema": "wwaa-poc/app_terms/1",
            "app_schema_cid": digest_text(digest("wwaa-poc/v1/app_schema", b"{}")),
            "body": {"k": hold_id},
        },
    )
    return pinned.terms, pinned.term_cid


def test_nlsec01_payer_cannot_release_hold_after_claim_window_before_limit(
    crypto_rig: SessionCryptoRig,
) -> None:
    """NLSEC-01 / Ruling 23: before limit_epoch only the payee may release, whatever claim_window_epochs."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-nlsec01-mandate"
        )

        # Act 1 damage-deposit shape: h2 with claim_window_epochs="24", max_hold_epochs="168".
        terms_h2, _ = _hold_terms(
            ledger.genesis,
            hold_id="nlsec01-h2",
            amount=100_000_000,
            max_hold_epochs=168,
            default_action="release",
            claim_window_epochs=24,
        )
        open_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-nlsec01-open-h2",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms_h2,
                    operation_id="op-nlsec01-open-h2",
                    mandate_digest=mandate_digest,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-nlsec01-open-h2",
        )
        assert open_res.status == "FINAL"

        # Second hold to verify the ledger's pinned default still executes at limit_epoch.
        terms_h2_lim, _ = _hold_terms(
            ledger.genesis,
            hold_id="nlsec01-h2-lim",
            amount=10_000_000,
            max_hold_epochs=48,
            default_action="release",
            claim_window_epochs=24,
        )
        open_lim = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-nlsec01-open-lim",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms_h2_lim,
                    operation_id="op-nlsec01-open-lim",
                    mandate_digest=mandate_digest,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-nlsec01-open-lim",
        )
        assert open_lim.status == "FINAL"

        # Advance to hour 24 (= opened_epoch + claim_window_epochs, 48 h before checkout at 72).
        hooks.advance_clock(
            ClockAdvanceRequest(hours=24, reason="nlsec01 hour 24"),
            idempotency_key="clk-nlsec01-24",
        )

        # Payer (Sam) attempts HOLD_RELEASE on h2 at opened_epoch + cw: MUST BE REFUSED!
        sam_rel_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "nlsec01-h2",
                "op": "HOLD_RELEASE",
                "amount": "100000000",
                "basis_digest": digest_text(
                    digest("wwaa-poc/v1/ledger.payload.hold_release", b"sam-early-grab")
                ),
            },
        )
        sam_rel_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-nlsec01-sam-rel",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="vouch.instruction",
                    payload=sam_rel_payload,
                    operation_id="op-nlsec01-sam-rel",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-nlsec01-sam-rel",
        )
        assert sam_rel_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in sam_rel_res.reason_codes
        assert client.get_ledger_hold("nlsec01-h2").state == "OPEN"

        # Advance to hour 48: ledger executes pinned default release on nlsec01-h2-lim automatically,
        # while nlsec01-h2 (limit 168) remains OPEN.
        hooks.advance_clock(
            ClockAdvanceRequest(hours=24, reason="nlsec01 hour 48"),
            idempotency_key="clk-nlsec01-48",
        )
        assert client.get_ledger_hold("nlsec01-h2-lim").state == "RELEASED"
        assert client.get_ledger_hold("nlsec01-h2").state == "OPEN"

        # Payee (Alex) releases nlsec01-h2 at hour 96 (after checkout + 24): MUST SUCCEED.
        hooks.advance_clock(
            ClockAdvanceRequest(hours=48, reason="nlsec01 hour 96"),
            idempotency_key="clk-nlsec01-96",
        )
        h2_live = parse_amount(client.get_ledger_hold("nlsec01-h2").live_amount)
        alex_rel_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "nlsec01-h2",
                "op": "HOLD_RELEASE",
                "amount": format_amount(h2_live),
                "basis_digest": digest_text(
                    digest("wwaa-poc/v1/ledger.payload.hold_release", b"alex-post-checkout")
                ),
            },
        )
        alex_rel_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-nlsec01-alex-rel",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=alex_rel_payload,
                    operation_id="op-nlsec01-alex-rel",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-nlsec01-alex-rel",
        )
        assert alex_rel_res.status == "FINAL"
        assert client.get_ledger_hold("nlsec01-h2").state == "RELEASED"


def _sign_obs_block(
    rig: SessionCryptoRig,
    ledger: Any,
    *,
    account_id: str,
    statement: dict[str, Any],
    operation_id: str,
    nonce: bytes,
) -> dict[str, Any]:
    st = ledger.client.get_account_status(account_id)
    mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128F,
        execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
        account_id=account_id,
        policy_epoch=st.policy_state["policy_epoch"],
        authority_id=account_id,
        audience=ledger.genesis.ledger.issuer,
        operation_id=operation_id,
        nonce=nonce,
        not_before=0,
        expires_at=10_000,
        keyset_commitment=st.policy_state["keyset_commitment"],
        payload_type="obs.statement",
        payload=statement,
        purpose=SignPurpose.WWAP_ENVELOPE.value,
        writer_fence=st.active_writer_fence,
    )
    kid, sig = rig.sign_delegate_bytes(account_id, mat.canonical_bytes)
    return validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128F,
            "key_id": kid,
            "sig": format_hex(sig),
            "ctx": mat.context,
        },
    )


def test_nlsec02_evidence_hold_settle_cannot_poison_scope_or_409_equivalent_replay(
    crypto_rig: SessionCryptoRig,
) -> None:
    """NLSEC-02: bad asset/exponent on unsigned evidence HOLD_SETTLE must not poison op_id/idem; equivalent evidence replays without 409."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-nlsec02-mandate"
        )
        terms_h1, term_cid = _hold_terms(
            ledger.genesis,
            hold_id="nlsec02-h1",
            amount=50_000_000,
            max_hold_epochs=168,
            default_action="release",
            settle_slot="poc:completion",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-nlsec02-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms_h1,
                        operation_id="op-nlsec02-open",
                        mandate_digest=mandate_digest,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-nlsec02-open",
            ).status
            == "FINAL"
        )

        # Alex and Sam co-sign the checkout observation.
        stmt = validate(
            "obs.statement",
            {
                "schema": "wwaa-poc/obs.statement/1",
                "subject_ref": term_cid,
                "role": "poc:observer",
                "kind": "poc:completion",
                "observed_at": "0",
                "measurements_digest": digest_text(digest("wwaa-poc/v1/obs.statement", b"nlsec02")),
                "previous_digest": None,
                "observation_slot": "poc:completion",
            },
        )
        blk_alex = _sign_obs_block(
            crypto_rig,
            ledger,
            account_id="alex",
            statement=stmt,
            operation_id="op-nlsec02-obs-alex",
            nonce=b"nlsec02-alex-001",
        )
        blk_sam = _sign_obs_block(
            crypto_rig,
            ledger,
            account_id="sam",
            statement=stmt,
            operation_id="op-nlsec02-obs-sam",
            nonce=b"nlsec02-sam-0001",
        )
        cosigned_ab = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [blk_alex, blk_sam]},
        )
        cosigned_ba = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [blk_sam, blk_alex]},
        )
        stmt_digest = digest_text(record_digest("obs.statement", stmt))

        # 1. Poison attempt: Sam submits unsigned HOLD_SETTLE with wrong exponent=7 under
        # Alex's predictable op_id and Idempotency-Key.
        bad_exp_inst = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": 7,
                "hold_id": "nlsec02-h1",
                "op": "HOLD_SETTLE",
                "amount": "50000000",
                "basis_digest": stmt_digest,
            },
        )
        bad_exp_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-nlsec02-h1",
                envelope=unsigned_envelope("vouch.instruction", bad_exp_inst),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned_ab)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-nlsec02-h1",
        )
        assert bad_exp_res.status == "REJECTED"
        assert ReasonCode.UNTYPED_PROPOSAL in bad_exp_res.reason_codes
        assert client.get_ledger_hold("nlsec02-h1").state == "OPEN"

        # 2. Poison attempt with wrong asset_id under the same predictable op_id / idem key.
        bad_asset_inst = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": "fake:usd",
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "nlsec02-h1",
                "op": "HOLD_SETTLE",
                "amount": "50000000",
                "basis_digest": stmt_digest,
            },
        )
        bad_asset_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-nlsec02-h1",
                envelope=unsigned_envelope("vouch.instruction", bad_asset_inst),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned_ab)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-nlsec02-h1",
        )
        assert bad_asset_res.status == "REJECTED"
        assert ReasonCode.UNTYPED_PROPOSAL in bad_asset_res.reason_codes
        assert client.get_ledger_hold("nlsec02-h1").state == "OPEN"

        # 3. Alex's legitimate settlement using the exact same op_id and Idempotency-Key MUST succeed (no 409!).
        good_inst = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "nlsec02-h1",
                "op": "HOLD_SETTLE",
                "amount": "50000000",
                "basis_digest": stmt_digest,
            },
        )
        good_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-nlsec02-h1",
                envelope=unsigned_envelope("vouch.instruction", good_inst),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned_ab)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-nlsec02-h1",
        )
        assert good_res.status == "FINAL"
        assert client.get_ledger_hold("nlsec02-h1").state == "SETTLED"

        # 4. Equivalent replay with reversed att order using the SAME op_id and Idempotency-Key
        # MUST resolve via by_rec/env_digest equivalence as FINAL (replayed=True), NOT 409!
        eq_replay = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-nlsec02-h1",
                envelope=unsigned_envelope("vouch.instruction", good_inst),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned_ba)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-nlsec02-h1",
        )
        assert eq_replay.status == "FINAL"
        assert eq_replay.replayed is True
        assert eq_replay.tx_id == good_res.tx_id


def test_tmo06_final_delivery_after_commit_outside_cut_lock_and_nonblocking_catchup(
    crypto_rig: SessionCryptoRig,
) -> None:
    """TMO-06: slow 3rd validator signing or catching up must not hold _cut_lock or delay commit/next block."""
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        quorum_timeout_ms=5000,
    ) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None
        seq_svc = ledger._sequencer  # noqa: SLF001
        assert seq_svc is not None
        v3 = ledger._validators["validator-3"]  # noqa: SLF001

        # Gate validator-3 inside sign_fn on its very next signature (block 1), holding v3._lock
        # exactly like a 6.5 s SLH-DSA-128s signature on the real stack.
        sign_entered = threading.Event()
        sign_release = threading.Event()
        sign_finished = threading.Event()
        orig_sign_fn = v3.keystore.sign_fn
        gate_armed = {"active": True}

        def _gated_sign_fn(suite_id: str, canonical_ctx_bytes: bytes) -> bytes:
            if gate_armed["active"]:
                gate_armed["active"] = False
                sign_entered.set()
                sign_release.wait()
                try:
                    return orig_sign_fn(suite_id, canonical_ctx_bytes)
                finally:
                    sign_finished.set()
            return orig_sign_fn(suite_id, canonical_ctx_bytes)

        # Observe when POST /validator/v1/finals for block 1 reaches validator-3's transport:
        # at that instant, block 1 must ALREADY be committed on sequencer and _cut_lock must be free.
        final1_seen = threading.Event()
        final1_observed: dict[str, Any] = {}
        v3_client_on_seq = seq_svc._validators["validator-3"]  # noqa: SLF001
        orig_v3_transport = v3_client_on_seq._http._transport  # noqa: SLF001

        class _ObservingTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                if request.url.path == "/validator/v1/finals":
                    payload = json.loads(request.content.decode("utf-8"))
                    fseq = parse_index(payload["finalized_checkpoint"]["body"]["sequence"])
                    if fseq == 1 and not final1_seen.is_set():
                        final1_observed["cut_lock_held"] = seq_svc._cut_lock.locked()  # noqa: SLF001
                        final1_observed["committed_seq"] = client.get_latest_checkpoint().body["sequence"]
                        final1_seen.set()
                return orig_v3_transport.handle_request(request)

        # Track concurrent _catch_up_validator_to calls per validator to prove single-flight (TMO-06).
        orig_catchup = seq_svc._catch_up_validator_to  # noqa: SLF001
        cu_lock = threading.Lock()
        active_cu: dict[str, int] = {}
        max_cu: dict[str, int] = {}

        def _tracked_catchup(vid: str, vclient: Any, target_seq: int) -> bool:
            with cu_lock:
                cur = active_cu.get(vid, 0) + 1
                active_cu[vid] = cur
                max_cu[vid] = max(max_cu.get(vid, 0), cur)
            try:
                return orig_catchup(vid, vclient, target_seq)
            finally:
                with cu_lock:
                    active_cu[vid] -= 1

        seq_svc._catch_up_validator_to = _tracked_catchup  # type: ignore[method-assign]  # noqa: SLF001
        v3.keystore.sign_fn = _gated_sign_fn  # type: ignore[method-assign]
        v3_client_on_seq._http._transport = _ObservingTransport()  # noqa: SLF001
        try:
            # Submit block 1 while validator-3 is held inside sign_fn.
            clk1 = hooks.advance_clock(
                ClockAdvanceRequest(hours=1, reason="tmo06 block 1"),
                idempotency_key="clk-tmo06-1",
            )
            assert clk1.checkpoint_seq == "1"
            assert sign_entered.is_set(), "validator-3 should have started signing block 1"
            assert not sign_finished.is_set(), (
                "block 1 must commit without waiting for the slow 3rd validator to finish signing"
            )

            # Final delivery to v3 must have started AFTER commit and OUTSIDE _cut_lock.
            assert final1_seen.wait(timeout=5.0)
            assert final1_observed["committed_seq"] == "1"
            assert final1_observed["cut_lock_held"] is False

            # Submit block 2 while validator-3 is STILL held inside block 1's sign_fn!
            clk2 = hooks.advance_clock(
                ClockAdvanceRequest(hours=1, reason="tmo06 block 2"),
                idempotency_key="clk-tmo06-2",
            )
            assert clk2.checkpoint_seq == "2"
            assert not sign_finished.is_set()
        finally:
            sign_release.set()
            v3.keystore.sign_fn = orig_sign_fn  # type: ignore[method-assign]
            v3_client_on_seq._http._transport = orig_v3_transport  # noqa: SLF001

        # Wait for background delivery/catch-up to bring validator-3 up to height 2.
        assert seq_svc.wait_for_final_delivery(timeout=15.0)
        seq_svc._catch_up_validator_to = orig_catchup  # type: ignore[method-assign]  # noqa: SLF001
        assert max_cu.get("validator-3", 0) == 1
        h3 = ledger.validator_clients["validator-3"].get_healthz()
        assert h3.status == "ok"
        assert h3.head_sequence == "2"
