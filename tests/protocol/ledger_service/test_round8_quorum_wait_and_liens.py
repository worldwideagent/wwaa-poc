"""Round 8 tests: decoupled caller wait vs quorum collection, pending re-offers, and CR-LEDGER-R11-02 bond liens.

All tests use real SLH-DSA cryptography via ``InProcessLedger`` and drive validator
slowness deterministically with a gated transport (no wall-clock assertions or
sleep-based synchronization).
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import json
import threading
from typing import Any

import httpx
import pytest
from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode, Stage
from wwaa_core.types import validate
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
)

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    build_act1_terms,
    register_account_mandate,
    sign_wwap_envelope,
)


class _ProposalGate:
    """Deterministic barrier for validator ``POST /validator/v1/proposals`` calls."""

    def __init__(self, target_sequence: int) -> None:
        self.target_sequence = target_sequence
        self._cond = threading.Condition()
        self._released = False
        self.received: list[tuple[str, str]] = []  # (validator_id, body_digest)

    def intercept(self, validator_id: str, sequence: int, body_digest: str) -> None:
        if sequence != self.target_sequence:
            return
        with self._cond:
            self.received.append((validator_id, body_digest))
            self._cond.notify_all()
            self._cond.wait_for(lambda: self._released)

    def wait_received(self, count: int, *, timeout: float = 15.0) -> bool:
        with self._cond:
            return self._cond.wait_for(lambda: len(self.received) >= count, timeout=timeout)

    def snapshot_received(self) -> list[tuple[str, str]]:
        with self._cond:
            return list(self.received)

    def release(self) -> None:
        with self._cond:
            self._released = True
            self._cond.notify_all()


class _GatedValidatorTransport(httpx.BaseTransport):
    """Wraps a real validator transport, gating proposals for a target sequence."""

    def __init__(self, validator_id: str, inner: httpx.BaseTransport, gate: _ProposalGate) -> None:
        self._validator_id = validator_id
        self._inner = inner
        self._gate = gate

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/validator/v1/proposals":
            payload = json.loads(request.content.decode("utf-8"))
            seq = parse_index(payload["body"]["sequence"])
            body_digest = str(payload["body_digest"])
            self._gate.intercept(self._validator_id, seq, body_digest)
        return self._inner.handle_request(request)


def _install_gate(ledger: Any, gate: _ProposalGate) -> dict[str, httpx.BaseTransport]:
    """Wrap all three validator clients' transports behind ``gate``; return originals."""
    originals: dict[str, httpx.BaseTransport] = {}
    for vid, vclient in ledger._sequencer._validators.items():  # noqa: SLF001
        orig = vclient._http._transport  # noqa: SLF001
        originals[vid] = orig
        vclient._http._transport = _GatedValidatorTransport(vid, orig, gate)  # noqa: SLF001
    return originals


def _restore_transports(ledger: Any, originals: dict[str, httpx.BaseTransport]) -> None:
    for vid, orig in originals.items():
        ledger._sequencer._validators[vid]._http._transport = orig  # noqa: SLF001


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


def _wait_checkpoint_seq(ledger: Any, target_seq: int, *, wait_ms: int = 20_000) -> None:
    """Wait on the sequencer's stream condition until ``latest_checkpoint >= target_seq``."""
    client = ledger.client
    cursor = "0"
    while parse_index(client.get_latest_checkpoint().body["sequence"]) < target_seq:
        page = client.get_ledger_stream(cursor=cursor, wait_ms=wait_ms)
        if page.events:
            cursor = page.next_cursor
        else:
            break


def test_caller_wait_expiry_returns_503_while_block_still_finalises_in_background(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Caller's short wait_ms returns 503 INDETERMINATE while quorum collection continues and finalises."""
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        quorum_timeout_ms=20_000,
    ) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        assert client.get_latest_checkpoint().body["sequence"] == "0"

        gate = _ProposalGate(target_sequence=1)
        originals = _install_gate(ledger, gate)
        try:
            env = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="alex",
                payload_type="royalty_policy",
                payload=_sample_royalty(b"r8-slow-1"),
                operation_id="op-r8-slow-1",
            )
            req = LedgerOpRequest(operation_id="op-r8-slow-1", envelope=env, wait_ms=10)
            with pytest.raises(LedgerClientError) as exc_info:
                client.submit_ledger_op(req, idempotency_key="idem-r8-slow-1")
            assert exc_info.value.status_code == 503
            assert exc_info.value.retryable is True
            assert ReasonCode.VERIFICATION_UNAVAILABLE in exc_info.value.reason_codes

            # Validators have received height 1 and are still waiting on the gate.
            assert gate.wait_received(2)
            pending = seq._store.get_pending_proposal()  # noqa: SLF001
            assert pending is not None
            assert pending.sequence == 1
            frozen_digest = pending.body_digest

            # Status read during slow collection does not block and reports UNKNOWN.
            st_during = client.get_ledger_operation("op-r8-slow-1", account_id="alex")
            assert st_during.status == "UNKNOWN"
            assert st_during.stage is Stage.UNKNOWN
            assert client.get_latest_checkpoint().body["sequence"] == "0"

            # Release the validator gate: quorum arrives before quorum_timeout_ms -> block 1 finalises!
            gate.release()
            _wait_checkpoint_seq(ledger, 1)
        finally:
            gate.release()
            _restore_transports(ledger, originals)

        # Operation status read now answers FINAL with the exact same checkpoint!
        st_final = client.get_ledger_operation("op-r8-slow-1", account_id="alex")
        assert st_final.status == "FINAL"
        assert st_final.stage is Stage.CONFIRMED
        assert st_final.checkpoint_seq == "1"
        assert st_final.checkpoint_digest == frozen_digest
        assert client.get_latest_checkpoint().body["sequence"] == "1"
        assert client.get_latest_checkpoint().body_digest == frozen_digest

        # Re-submitting the same op returns FINAL (replayed=True) with zero new blocks.
        replay = client.submit_ledger_op(req, idempotency_key="idem-r8-slow-1")
        assert replay.status == "FINAL"
        assert replay.replayed is True
        assert replay.checkpoint_seq == "1"
        assert replay.checkpoint_digest == frozen_digest
        assert client.get_latest_checkpoint().body["sequence"] == "1"


def test_second_submit_during_slow_round_does_not_shorten_collection(
    crypto_rig: SessionCryptoRig,
) -> None:
    """A second short-wait submit (retry, new op, or conflict) during a slow round never shortens collection."""
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        quorum_timeout_ms=20_000,
    ) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None

        gate = _ProposalGate(target_sequence=1)
        originals = _install_gate(ledger, gate)
        try:
            env1 = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="alex",
                payload_type="royalty_policy",
                payload=_sample_royalty(b"r8-second-1"),
                operation_id="op-r8-second-1",
            )
            env2 = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="sam",
                payload_type="royalty_policy",
                payload=_sample_royalty(b"r8-second-2"),
                operation_id="op-r8-second-2",
            )
            env1_conflict = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="alex",
                payload_type="royalty_policy",
                payload=_sample_royalty(b"r8-second-1-conflict"),
                operation_id="op-r8-second-1",
            )

            # First submit returns 503 INDETERMINATE after its short caller wait.
            with pytest.raises(LedgerClientError) as err1:
                client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-r8-second-1", envelope=env1, wait_ms=10),
                    idempotency_key="idem-r8-second-1",
                )
            assert err1.value.status_code == 503
            assert gate.wait_received(3)
            pending = seq._store.get_pending_proposal()  # noqa: SLF001
            assert pending is not None
            frozen_digest = pending.body_digest

            # (a) Conflicting body for in-flight op-r8-second-1 STILL returns 409 immediately.
            with pytest.raises(LedgerClientError) as conflict_err:
                client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-r8-second-1", envelope=env1_conflict, wait_ms=10),
                    idempotency_key="idem-r8-second-1-conflict",
                )
            assert conflict_err.value.status_code == 409

            # (b) Retry of op-r8-second-1 with short wait_ms gets 503 without shortening/restarting collection.
            with pytest.raises(LedgerClientError) as err_retry:
                client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-r8-second-1", envelope=env1, wait_ms=10),
                    idempotency_key="idem-r8-second-1",
                )
            assert err_retry.value.status_code == 503

            # (c) A second distinct op with short wait_ms gets 503 without shortening height-1 collection.
            with pytest.raises(LedgerClientError) as err2:
                client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-r8-second-2", envelope=env2, wait_ms=10),
                    idempotency_key="idem-r8-second-2",
                )
            assert err2.value.status_code == 503

            # Height-1 proposal was sent at most once per validator (never aborted/restarted).
            rec = gate.snapshot_received()
            assert len(rec) == 3
            assert all(dig == frozen_digest for _, dig in rec)

            # Release the gate: height 1 finalises with op-r8-second-1, then height 2 with op-r8-second-2!
            gate.release()
            _wait_checkpoint_seq(ledger, 2)
        finally:
            gate.release()
            _restore_transports(ledger, originals)

        st1 = client.get_ledger_operation("op-r8-second-1", account_id="alex")
        assert st1.status == "FINAL"
        assert st1.checkpoint_seq == "1"
        assert st1.checkpoint_digest == frozen_digest

        st2 = client.get_ledger_operation("op-r8-second-2", account_id="sam")
        assert st2.status == "FINAL"
        assert st2.checkpoint_seq == "2"
        assert client.get_latest_checkpoint().body["sequence"] == "2"


def test_reoffered_pending_block_uses_full_quorum_limit_across_all_paths(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Frozen pending proposals re-offer with identical bytes and full quorum_timeout_ms on every path."""
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        quorum_timeout_ms=20_000,
    ) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None

        # --- Path A: In-request same-op re-offer with short wait_ms=10 ---
        ledger.stop_validator("validator-2")
        ledger.stop_validator("validator-3")
        env_a = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=_sample_royalty(b"r8-reoffer-a"),
            operation_id="op-r8-reoffer-a",
        )
        with pytest.raises(LedgerClientError) as err_a:
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-r8-reoffer-a", envelope=env_a, wait_ms=10),
                idempotency_key="idem-r8-reoffer-a",
            )
        assert err_a.value.status_code == 503
        pending_a = seq._store.get_pending_proposal()  # noqa: SLF001
        assert pending_a is not None and pending_a.sequence == 1
        frozen_a = pending_a.body_digest

        ledger.start_validator("validator-2")
        ledger.start_validator("validator-3")
        gate_a = _ProposalGate(target_sequence=1)
        orig_a = _install_gate(ledger, gate_a)
        try:
            with pytest.raises(LedgerClientError) as err_a2:
                client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-r8-reoffer-a", envelope=env_a, wait_ms=10),
                    idempotency_key="idem-r8-reoffer-a",
                )
            assert err_a2.value.status_code == 503
            assert gate_a.wait_received(2)
            assert all(dig == frozen_a for _, dig in gate_a.snapshot_received())
            gate_a.release()
            _wait_checkpoint_seq(ledger, 1)
        finally:
            gate_a.release()
            _restore_transports(ledger, orig_a)

        st_a = client.get_ledger_operation("op-r8-reoffer-a", account_id="alex")
        assert st_a.status == "FINAL"
        assert st_a.checkpoint_seq == "1"
        assert st_a.checkpoint_digest == frozen_a

        # --- Path B: Batch-path re-offer triggered by a DIFFERENT op with short wait_ms=10 ---
        ledger.stop_validator("validator-2")
        ledger.stop_validator("validator-3")
        env_b = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=_sample_royalty(b"r8-reoffer-b"),
            operation_id="op-r8-reoffer-b",
        )
        with pytest.raises(LedgerClientError):
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-r8-reoffer-b", envelope=env_b, wait_ms=10),
                idempotency_key="idem-r8-reoffer-b",
            )
        pending_b = seq._store.get_pending_proposal()  # noqa: SLF001
        assert pending_b is not None and pending_b.sequence == 2
        frozen_b = pending_b.body_digest

        ledger.start_validator("validator-2")
        ledger.start_validator("validator-3")
        gate_b = _ProposalGate(target_sequence=2)
        orig_b = _install_gate(ledger, gate_b)
        try:
            env_b_new = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="sam",
                payload_type="royalty_policy",
                payload=_sample_royalty(b"r8-reoffer-b-new"),
                operation_id="op-r8-reoffer-b-new",
            )
            with pytest.raises(LedgerClientError) as err_b_new:
                client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-r8-reoffer-b-new", envelope=env_b_new, wait_ms=10),
                    idempotency_key="idem-r8-reoffer-b-new",
                )
            assert err_b_new.value.status_code == 503
            assert gate_b.wait_received(2)
            assert all(dig == frozen_b for _, dig in gate_b.snapshot_received())
            gate_b.release()
            _wait_checkpoint_seq(ledger, 3)
        finally:
            gate_b.release()
            _restore_transports(ledger, orig_b)

        st_b = client.get_ledger_operation("op-r8-reoffer-b", account_id="alex")
        assert st_b.status == "FINAL"
        assert st_b.checkpoint_seq == "2"
        assert st_b.checkpoint_digest == frozen_b
        st_b_new = client.get_ledger_operation("op-r8-reoffer-b-new", account_id="sam")
        assert st_b_new.status == "FINAL"
        assert st_b_new.checkpoint_seq == "3"

        # --- Path C: retry_pending(wait_ms=10) ignores shorter wait and uses full quorum_timeout_ms ---
        ledger.stop_validator("validator-2")
        ledger.stop_validator("validator-3")
        env_c = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=_sample_royalty(b"r8-reoffer-c"),
            operation_id="op-r8-reoffer-c",
        )
        with pytest.raises(LedgerClientError):
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-r8-reoffer-c", envelope=env_c, wait_ms=10),
                idempotency_key="idem-r8-reoffer-c",
            )
        pending_c = seq._store.get_pending_proposal()  # noqa: SLF001
        assert pending_c is not None and pending_c.sequence == 4
        frozen_c = pending_c.body_digest

        ledger.start_validator("validator-2")
        ledger.start_validator("validator-3")
        gate_c = _ProposalGate(target_sequence=4)
        orig_c = _install_gate(ledger, gate_c)
        observed_waits: list[int] = []
        orig_collect = seq._collect_quorum  # noqa: SLF001

        def _spy_collect(*args: Any, **kwargs: Any) -> Any:
            if "wait_ms" in kwargs and kwargs["wait_ms"] is not None:
                observed_waits.append(int(kwargs["wait_ms"]))
            else:
                observed_waits.append(seq.config.quorum_timeout_ms)
            return orig_collect(*args, **kwargs)

        seq._collect_quorum = _spy_collect  # type: ignore[method-assign]  # noqa: SLF001
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(ledger.retry_pending, wait_ms=10)
                assert gate_c.wait_received(2)
                assert all(dig == frozen_c for _, dig in gate_c.snapshot_received())
                gate_c.release()
                cp_c = fut.result(timeout=15.0)
        finally:
            seq._collect_quorum = orig_collect  # type: ignore[method-assign]  # noqa: SLF001
            gate_c.release()
            _restore_transports(ledger, orig_c)

        assert observed_waits == [seq.config.quorum_timeout_ms]
        assert cp_c is not None
        assert cp_c.body_digest == frozen_c
        st_c = client.get_ledger_operation("op-r8-reoffer-c", account_id="alex")
        assert st_c.status == "FINAL"
        assert st_c.checkpoint_seq == "4"
        assert st_c.checkpoint_digest == frozen_c


def test_fail_closed_when_quorum_cannot_be_reached_within_quorum_timeout(
    crypto_rig: SessionCryptoRig,
) -> None:
    """When validators truly do not answer within quorum_timeout_ms, sequencer fails closed cleanly."""
    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        quorum_timeout_ms=25_000,
    ) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        assert client.get_latest_checkpoint().body["sequence"] == "0"
        # Lower quorum_timeout_ms after genesis Block 0 is finalised so height 1 times out deterministically.
        seq.config = dataclasses.replace(seq.config, quorum_timeout_ms=150)

        gate = _ProposalGate(target_sequence=1)
        originals = _install_gate(ledger, gate)
        try:
            env = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="alex",
                payload_type="royalty_policy",
                payload=_sample_royalty(b"r8-fail-closed"),
                operation_id="op-r8-fail-closed",
            )
            with pytest.raises(LedgerClientError) as exc_info:
                client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-r8-fail-closed", envelope=env, wait_ms=0),
                    idempotency_key="idem-r8-fail-closed",
                )
            assert exc_info.value.status_code == 503
            assert exc_info.value.retryable is True
            assert ReasonCode.VERIFICATION_UNAVAILABLE in exc_info.value.reason_codes

            # Pending remains frozen, head stays at genesis, operation stays UNKNOWN.
            assert client.get_latest_checkpoint().body["sequence"] == "0"
            st = client.get_ledger_operation("op-r8-fail-closed", account_id="alex")
            assert st.status == "UNKNOWN"
            assert st.stage is Stage.UNKNOWN
            pending = seq._store.get_pending_proposal()  # noqa: SLF001
            assert pending is not None and pending.sequence == 1
        finally:
            gate.release()
            _restore_transports(ledger, originals)


def test_cr_ledger_r11_02_get_ledger_account_includes_bond_lien_rows(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """CR-LEDGER-R11-02: GET /ledger/v1/accounts/{id} includes lien:<hold_id> rows encumbering bond_free:{id}."""
    act1 = golden["act1"]
    primary = act1["primary"]
    secondary = act1["secondary"]

    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-r8-lien-mandate"
        )
        terms, term_cid = build_act1_terms(ledger.genesis, golden)
        open_resp = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r8-lien-open",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-r8-lien-open",
                    mandate_digest=mandate_digest,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r8-lien-open",
        )
        assert open_resp.status == "FINAL"

        # Alex's bond is encumbered by lien:act1-primary and lien:act1-secondary -> both must appear.
        alex_acct = client.get_ledger_account("alex")
        alex_by_ref = {row.account_ref: row for row in alex_acct.accounts}
        assert "bond_free:alex" in alex_by_ref
        assert "lien:act1-primary" in alex_by_ref
        assert "lien:act1-secondary" in alex_by_ref
        assert alex_by_ref["lien:act1-primary"].kind == "lien"
        assert alex_by_ref["lien:act1-secondary"].kind == "lien"
        assert parse_amount(alex_by_ref["lien:act1-primary"].booked) == primary["seller_lien"]
        assert parse_amount(alex_by_ref["lien:act1-secondary"].booked) == secondary["seller_lien"]
        lien_total = sum(parse_amount(r.live) for r in alex_acct.accounts if r.kind == "lien")
        assert lien_total == act1["liens_total"]

        # Sam's account does NOT include Alex's bond liens.
        sam_acct = client.get_ledger_account("sam")
        sam_refs = {row.account_ref for row in sam_acct.accounts}
        assert "lien:act1-primary" not in sam_refs
        assert "lien:act1-secondary" not in sam_refs

        # Freezing a dispute slice on act1-primary creates a frozen slice account (lien:<slice_id>)
        # funded from the hold, NOT from bond_free:alex; it must NOT appear as a bond lien on Alex.
        case_intent = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "case_id": "case-r8-slice",
                "term_cid": term_cid,
                "hold_id": "act1-primary",
                "held_amount": "5000000",
                "alleged_rule": "poc:rule",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"r8-ev")),
                "opened_at": "0",
            },
        )
        frz_resp = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r8-lien-freeze",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="dispute.case_intent",
                    payload=case_intent,
                    operation_id="op-r8-lien-freeze",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r8-lien-freeze",
        )
        assert frz_resp.status == "FINAL"
        hold_row = ledger._sequencer._journal.hold("act1-primary")  # noqa: SLF001
        assert hold_row is not None and hold_row.frozen_account is not None
        alex_after_frz = client.get_ledger_account("alex")
        alex_frz_refs = {row.account_ref for row in alex_after_frz.accounts}
        assert hold_row.frozen_account not in alex_frz_refs
        assert "lien:act1-primary" in alex_frz_refs
        assert "lien:act1-secondary" in alex_frz_refs

        # Releasing act1-secondary zeros its bond lien live balance.
        rel_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act1-secondary",
                "op": "HOLD_RELEASE",
                "amount": str(secondary["principal"]),
                "basis_digest": digest_text(digest("wwaa-poc/v1/ledger.payload.hold_release", b"r8-rel")),
            },
        )
        rel_resp = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r8-lien-release",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=rel_payload,
                    operation_id="op-r8-lien-release",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r8-lien-release",
        )
        assert rel_resp.status == "FINAL"
        alex_after_rel = {r.account_ref: r for r in client.get_ledger_account("alex").accounts}
        assert alex_after_rel["lien:act1-secondary"].live == "0"
        assert parse_amount(alex_after_rel["lien:act1-primary"].live) == primary["seller_lien"]
