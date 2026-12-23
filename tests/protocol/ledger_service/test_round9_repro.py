"""Round 9 reproduction and regression tests (NLSEC-01, NLSEC-02, TMO-06, TMO-07, CR-LEDGER-R12-01)."""

from __future__ import annotations

import asyncio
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
from wwaa_core.vouch.holds import open_hold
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

        # Carry and lien last through the window.
        opened = open_hold(100_000_000, 0, 168, claim_window=24)
        view = client.get_ledger_hold("nlsec01-h2")
        assert (view.carry_amount, view.locked_amount) == (str(opened.hold.carry), str(opened.payer_lock))
        assert ledger._sequencer._journal.hold("nlsec01-h2").lien_booked == opened.seller_lien  # noqa: SLF001

        # No hold is opened for longer than the ledger funds.
        too_long, _ = _hold_terms(
            ledger.genesis, hold_id="nlsec01-long", amount=1_000_000, max_hold_epochs=8737, claim_window_epochs=24
        )
        refused = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-nlsec01-long",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=too_long,
                    operation_id="op-nlsec01-long",
                    mandate_digest=mandate_digest,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-nlsec01-long",
        )
        assert (refused.status, refused.reason_codes) == ("REJECTED", [ReasonCode.UNTYPED_PROPOSAL])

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
        quorum_timeout_ms=60000,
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


def test_tmo07_async_event_loop_serves_reads_and_batches_during_inflight_block(
    crypto_rig: SessionCryptoRig,
) -> None:
    """TMO-07: sequencer, hooks, and validator ASGI apps must not block the event loop during quorum/signing."""
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        quorum_timeout_ms=25000,
    ) as ledger:
        seq_svc = ledger._sequencer  # noqa: SLF001
        assert seq_svc is not None

        # --- Part A: Sequencer + Hooks shared event loop serves reads while block 1 is gated ---
        prop1_reached = threading.Event()
        prop1_release = threading.Event()
        orig_transports: dict[str, httpx.BaseTransport] = {}

        class _Block1GateTransport(httpx.BaseTransport):
            def __init__(self, inner: httpx.BaseTransport) -> None:
                self._inner = inner

            def handle_request(self, request: httpx.Request) -> httpx.Response:
                if request.url.path == "/validator/v1/proposals":
                    payload = json.loads(request.content.decode("utf-8"))
                    if parse_index(payload["body"]["sequence"]) == 1:
                        prop1_reached.set()
                        prop1_release.wait()
                return self._inner.handle_request(request)

        for vid, vclient in seq_svc._validators.items():  # noqa: SLF001
            orig = vclient._http._transport  # noqa: SLF001
            orig_transports[vid] = orig
            vclient._http._transport = _Block1GateTransport(orig)  # noqa: SLF001

        reads_done = threading.Event()
        watchdog_tripped = threading.Event()

        def _watchdog() -> None:
            if not reads_done.wait(timeout=30.0):
                watchdog_tripped.set()
                prop1_release.set()

        wd = threading.Thread(target=_watchdog, daemon=True)
        wd.start()

        async def _run_sequencer_loop_check() -> None:
            async with (
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=ledger.sequencer_app),
                    base_url="http://ledger-sequencer:7200",
                ) as seq_async,
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=ledger.hooks_app),
                    base_url="http://ledger-sequencer:7900",
                    headers={"Authorization": f"Bearer {ledger.hooks_token}"},
                ) as hooks_async,
            ):
                clk_task = asyncio.create_task(
                    hooks_async.post(
                        "/demo/v1/clock/advance",
                        json={"hours": 1, "reason": "tmo07 block 1"},
                        headers={"Idempotency-Key": "clk-tmo07-1"},
                    )
                )
                # Wait deterministically until clk_task has reached validator proposal gating;
                # on buggy code clk_task freezes the event loop so to_thread cannot even start.
                assert await asyncio.to_thread(prop1_reached.wait, 30.0)

                # All reads on the SAME event loop MUST succeed while block 1 is still gated!
                r_health, r_cp, r_status, r_log = await asyncio.gather(
                    seq_async.get("/healthz"),
                    seq_async.get("/ledger/v1/checkpoints/latest"),
                    seq_async.get("/ledger/v1/status/sam"),
                    hooks_async.get("/demo/v1/log"),
                )
                reads_done.set()
                assert not watchdog_tripped.is_set(), (
                    "event loop was blocked by in-flight write until watchdog released validator gate"
                )
                assert not clk_task.done(), "reads must complete BEFORE block 1 is released"
                assert r_health.status_code == 200
                assert r_cp.status_code == 200
                assert r_cp.json()["body"]["sequence"] == "0"
                assert r_status.status_code == 200
                assert r_log.status_code == 200

                prop1_release.set()
                clk_resp = await clk_task
                assert clk_resp.status_code == 200
                assert clk_resp.json()["checkpoint_seq"] == "1"

        try:
            asyncio.run(_run_sequencer_loop_check())
        finally:
            prop1_release.set()
            reads_done.set()
            wd.join(timeout=2.0)
            for vid, orig in orig_transports.items():
                seq_svc._validators[vid]._http._transport = orig  # noqa: SLF001

        assert ledger.wait_for_final_delivery(timeout=15.0)

        # --- Part B: Validator event loop serves /healthz while mid-signature ---
        v1 = ledger._validators["validator-1"]  # noqa: SLF001
        v1_sign_entered = threading.Event()
        v1_sign_release = threading.Event()
        v1_orig_sign = v1.keystore.sign_fn
        v1_armed = {"active": True}

        def _v1_gated_sign(suite_id: str, canonical_ctx_bytes: bytes) -> bytes:
            if v1_armed["active"]:
                v1_armed["active"] = False
                v1_sign_entered.set()
                v1_sign_release.wait()
            return v1_orig_sign(suite_id, canonical_ctx_bytes)

        v1.keystore.sign_fn = _v1_gated_sign  # type: ignore[method-assign]
        v1_health_done = threading.Event()
        v1_watchdog_tripped = threading.Event()

        def _v1_watchdog() -> None:
            if not v1_health_done.wait(timeout=30.0):
                v1_watchdog_tripped.set()
                v1_sign_release.set()

        v1_wd = threading.Thread(target=_v1_watchdog, daemon=True)
        v1_wd.start()

        # Build a valid proposal for height 2 by advancing clock? Better: capture real proposal 1?
        # Even simpler: submit proposal 2 via sequencer in a background thread? No, test validator's
        # own ASGI event loop directly by posting a real proposal on the same event loop as /healthz!
        # We can reuse archived proposal 0? No, proposal 0 already has a cached vote.
        # Instead, trigger block 2 through the sequencer while validator-1's transport runs on our
        # event loop, OR check validator-1's /healthz on its own ASGI app while v1 is signing block 2!
        # Let's submit block 2 in a thread so v1 enters sign_fn, AND verify /healthz via v1's ASGI app
        # does not block on v1._lock!
        v1_prop_thread_result: dict[str, Any] = {}

        def _run_block2() -> None:
            assert ledger.hooks_client is not None
            v1_prop_thread_result["clk2"] = ledger.hooks_client.advance_clock(
                ClockAdvanceRequest(hours=1, reason="tmo07 block 2 v1 health"),
                idempotency_key="clk-tmo07-2",
            )

        async def _run_validator_health_check() -> None:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=ledger.validator_apps["validator-1"]),
                base_url="http://validator-1:7300",
            ) as val_async:
                t2 = threading.Thread(target=_run_block2, daemon=True)
                t2.start()
                assert await asyncio.to_thread(v1_sign_entered.wait, 15.0)
                vh = await val_async.get("/healthz")
                v1_health_done.set()
                assert not v1_watchdog_tripped.is_set(), (
                    "validator /healthz blocked on _lock while validator-1 was signing"
                )
                assert vh.status_code == 200
                assert vh.json()["validator_id"] == "validator-1"
                v1_sign_release.set()
                await asyncio.to_thread(t2.join, 15.0)

        try:
            asyncio.run(_run_validator_health_check())
        finally:
            v1_sign_release.set()
            v1_health_done.set()
            v1.keystore.sign_fn = v1_orig_sign  # type: ignore[method-assign]
            v1_wd.join(timeout=2.0)

        assert v1_prop_thread_result["clk2"].checkpoint_seq == "2"

        # --- Part C: Concurrent POSTs on one event loop co-batch cleanly when batcher holds ---
        ledger.hold_batcher()

        async def _run_cobatch_on_single_loop() -> tuple[httpx.Response, httpx.Response]:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=ledger.hooks_app),
                base_url="http://ledger-sequencer:7900",
                headers={"Authorization": f"Bearer {ledger.hooks_token}"},
            ) as hooks_async:
                t_a = asyncio.create_task(
                    hooks_async.post(
                        "/demo/v1/clock/advance",
                        json={"hours": 1, "reason": "tmo07 batch a"},
                        headers={"Idempotency-Key": "clk-tmo07-batch-a"},
                    )
                )
                t_b = asyncio.create_task(
                    hooks_async.post(
                        "/demo/v1/clock/advance",
                        json={"hours": 1, "reason": "tmo07 batch b"},
                        headers={"Idempotency-Key": "clk-tmo07-batch-b"},
                    )
                )
                # Both requests must enqueue concurrently on the single loop before we release!
                await asyncio.to_thread(ledger.wait_for_batch_queue, 2)
                ledger.release_batcher()
                return await asyncio.gather(t_a, t_b)

        try:
            resp_a, resp_b = asyncio.run(_run_cobatch_on_single_loop())
        finally:
            ledger.release_batcher()

        assert resp_a.status_code == 200
        assert resp_b.status_code == 200
        assert resp_a.json()["checkpoint_seq"] == resp_b.json()["checkpoint_seq"]


def test_cr_ledger_r12_01_hold_records_bond_lien_released_on_terminal_close(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """CR-LEDGER-R12-01: terminal HOLD_SETTLE, HOLD_RELEASE, and limit default persist bond_lien_released."""
    act1 = golden["act1"]
    primary = act1["primary"]
    secondary = act1["secondary"]

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None
        seq_svc = ledger._sequencer  # noqa: SLF001
        assert seq_svc is not None

        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-cr12-mandate"
        )

        # Open 3 holds: one settled by co-signed observation, one released by payee, one closed at limit.
        t_settle, cid_settle = _hold_terms(
            ledger.genesis,
            hold_id="cr12-settle",
            amount=primary["principal"],
            max_hold_epochs=primary["time_limit"],
            default_action="settle",
            settle_slot="poc:completion",
        )
        t_release, _ = _hold_terms(
            ledger.genesis,
            hold_id="cr12-release",
            amount=secondary["principal"],
            max_hold_epochs=secondary["time_limit"],
            claim_window_epochs=secondary["claim_window"],
            default_action="release",
        )
        t_limit, _ = _hold_terms(
            ledger.genesis,
            hold_id="cr12-limit",
            amount=10_000_000,
            max_hold_epochs=72,
            default_action="release",
        )
        for idx, (terms_obj, op_id) in enumerate(
            [(t_settle, "op-cr12-open-1"), (t_release, "op-cr12-open-2"), (t_limit, "op-cr12-open-3")]
        ):
            assert (
                client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=op_id,
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="sam",
                            payload_type="terms",
                            payload=terms_obj,
                            operation_id=op_id,
                            mandate_digest=mandate_digest,
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-cr12-open-{idx}",
                ).status
                == "FINAL"
            )

        # Open holds must report bond_lien_released = None.
        for hid in ("cr12-settle", "cr12-release", "cr12-limit"):
            row = seq_svc._journal.hold(hid)  # noqa: SLF001
            assert row is not None
            assert row.bond_lien_released is None

        # Advance to epoch 72: cr12-limit closes by limit default; cr12-settle settles via observation.
        hooks.advance_clock(
            ClockAdvanceRequest(hours=72, reason="cr12 epoch 72"),
            idempotency_key="clk-cr12-72",
        )
        lim_row = seq_svc._journal.hold("cr12-limit")  # noqa: SLF001
        assert lim_row is not None
        assert lim_row.status == "released"
        assert lim_row.bond_lien_released is not None and lim_row.bond_lien_released > 0

        stmt = validate(
            "obs.statement",
            {
                "schema": "wwaa-poc/obs.statement/1",
                "subject_ref": cid_settle,
                "role": "poc:observer",
                "kind": "poc:completion",
                "observed_at": "72",
                "measurements_digest": digest_text(digest("wwaa-poc/v1/obs.statement", b"cr12")),
                "previous_digest": None,
                "observation_slot": "poc:completion",
            },
        )
        blk_alex = _sign_obs_block(
            crypto_rig, ledger, account_id="alex", statement=stmt,
            operation_id="op-cr12-obs-a", nonce=b"cr12-alex-000001",
        )
        blk_sam = _sign_obs_block(
            crypto_rig, ledger, account_id="sam", statement=stmt,
            operation_id="op-cr12-obs-s", nonce=b"cr12-sam-0000001",
        )
        cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [blk_alex, blk_sam]},
        )
        settle_inst = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "cr12-settle",
                "op": "HOLD_SETTLE",
                "amount": str(primary["principal"]),
                "basis_digest": digest_text(record_digest("obs.statement", stmt)),
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-cr12-settle",
                    envelope=unsigned_envelope("vouch.instruction", settle_inst),
                    evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned)],
                    wait_ms=0,
                ),
                idempotency_key="idem-cr12-settle",
            ).status
            == "FINAL"
        )
        settle_row = seq_svc._journal.hold("cr12-settle")  # noqa: SLF001
        assert settle_row is not None
        assert settle_row.status == "settled"
        assert settle_row.bond_lien_released == primary["bond_release"]

        # Advance to epoch 96 and have payee (Alex) release cr12-release.
        hooks.advance_clock(
            ClockAdvanceRequest(hours=24, reason="cr12 epoch 96"),
            idempotency_key="clk-cr12-96",
        )
        rel_inst = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "cr12-release",
                "op": "HOLD_RELEASE",
                "amount": str(secondary["payer_returned"]),
                "basis_digest": digest_text(digest("wwaa-poc/v1/ledger.payload.hold_release", b"cr12")),
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-cr12-release",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="vouch.instruction",
                        payload=rel_inst,
                        operation_id="op-cr12-release",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-cr12-release",
            ).status
            == "FINAL"
        )
        rel_row = seq_svc._journal.hold("cr12-release")  # noqa: SLF001
        assert rel_row is not None
        assert rel_row.status == "released"
        assert rel_row.bond_lien_released == secondary["bond_release"]

        # Validators must persist identical bond_lien_released values in their replicas.
        assert ledger.wait_for_final_delivery(timeout=15.0)
        for vsvc in ledger._validators.values():  # noqa: SLF001
            v_settle = vsvc._journal.hold("cr12-settle")  # noqa: SLF001
            v_rel = vsvc._journal.hold("cr12-release")  # noqa: SLF001
            v_lim = vsvc._journal.hold("cr12-limit")  # noqa: SLF001
            assert v_settle is not None and v_settle.bond_lien_released == primary["bond_release"]
            assert v_rel is not None and v_rel.bond_lien_released == secondary["bond_release"]
            assert v_lim is not None and v_lim.bond_lien_released == lim_row.bond_lien_released
