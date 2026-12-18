"""Reproduction tests for Round 6 Part C (Ruling 19 guards & CR-LEDGER-02 evidence settlement).

Each guard and requirement has a dedicated test that fails before the Part C fix:
1. Unsigned ``vouch.instruction`` ``HOLD_SETTLE`` with co-signed ``obs.cosigned`` in
   ``LedgerOpRequest.evidence`` settles the hold with a ledger-derived ``tx_id``
   (``sys:evidence-settle:...``), conserves value across sequencer and all 3 validators,
   supports idempotent replay, refuses a hold line with no matching ``settle_slot``
   without recording any nonce, and never settles twice (same or reversed ``att`` order).
2. Pinned terms must exist before any nonce is recorded (``TERMS_NOT_PINNED``).
3. Observation slot must be declared on the pinned terms before any nonce is recorded
   (``SLOT_MISMATCH``).
4. The two signers must be exactly the pinned payer and payee before any nonce is
   recorded (``PRINCIPAL_MISMATCH``); an honest block's nonce is never burned.
5. Every signature block must name the genesis ledger issuer as audience before any
   nonce is recorded (``RECIPIENT_NOT_ALLOWED``).
6. Registering a lone single-signature ``obs.statement`` records NO nonce so a peer
   holding one honest block cannot burn its nonce.
7. Writer fence is checked per block before any nonce is recorded (``WRITER_FENCED``).
8. Registration of the same co-signed pair is idempotent by statement digest and parties
   (including reversed ``att`` order and subsequent evidence settlement using the
   already-registered pair).
"""

from __future__ import annotations

import secrets
from collections import defaultdict
from typing import Any

import pytest
from wwaa_core.canonical import format_hex, parse_amount, parse_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.crypto_pq.secret import generate_sig_keypair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import prepare_signed_context, unsigned_envelope
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerEvidenceItem,
    LedgerOpRequest,
    PolicyUpdateRequest,
)
from wwaa_services.ledger_node.sequencer.translation import replica_substates

from .conftest import (
    SessionCryptoRig,
    register_account_mandate,
    sign_cold_policy_update,
    sign_wwap_envelope,
)
from .test_recheck1_repro import _make_terms, _snapshot_state


def _assert_replicas_conserve(ledger: Any) -> None:
    seq = ledger._sequencer  # noqa: SLF001
    assert seq is not None
    seq_cp = ledger.client.get_latest_checkpoint()
    seq_height = parse_index(seq_cp.body["sequence"])
    seq_substates = replica_substates(seq._journal, seq._meta)  # noqa: SLF001
    seq._journal.verify_conservation()  # noqa: SLF001
    for h in range(seq_height + 1):
        prop = seq._store.get_proposal_archive(h)  # noqa: SLF001
        assert prop is not None
        for tx in prop["transactions"]:
            totals: dict[str, int] = defaultdict(int)
            for p in tx["postings"]:
                amt = parse_amount(p["amount"])
                totals[str(p["asset_id"])] += amt if p["direction"] == "CREDIT" else -amt
            for asset, net in totals.items():
                assert net == 0, f"block {h} tx {tx['tx_id']} unbalanced for {asset}: {net}"
    assert ledger.wait_for_final_delivery(timeout=15.0)
    for vid, vsvc in ledger._validators.items():  # noqa: SLF001
        assert vsvc._meta is not None  # noqa: SLF001
        assert replica_substates(vsvc._journal, vsvc._meta) == seq_substates, f"{vid} diverged"
        vsvc._journal.verify_conservation()  # noqa: SLF001


def _make_obs_statement(
    *,
    subject_ref: str,
    slot: str,
    observed_at: int = 0,
    tag: bytes = b"r19-ok",
) -> dict[str, Any]:
    return validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": subject_ref,
            "role": "poc:observer",
            "kind": slot,
            "observed_at": str(observed_at),
            "measurements_digest": digest_text(digest("wwaa-poc/v1/obs.statement", tag)),
            "previous_digest": None,
            "observation_slot": slot,
        },
    )


def _sign_obs_block(
    rig: SessionCryptoRig,
    ledger: Any,
    *,
    account_id: str,
    statement: dict[str, Any],
    operation_id: str,
    audience: str | None = None,
    nonce: bytes | None = None,
    writer_fence: str | None = None,
    signing_key_override: tuple[str, bytes] | None = None,
) -> dict[str, Any]:
    st = ledger.client.get_account_status(account_id)
    effective_audience = ledger.genesis.ledger.issuer if audience is None else audience
    effective_fence = st.active_writer_fence if writer_fence is None else writer_fence
    mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128F,
        execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
        account_id=account_id,
        policy_epoch=st.policy_state["policy_epoch"],
        authority_id=account_id,
        audience=effective_audience,
        operation_id=operation_id,
        nonce=secrets.token_bytes(16) if nonce is None else nonce,
        not_before=0,
        expires_at=10_000,
        keyset_commitment=st.policy_state["keyset_commitment"],
        payload_type="obs.statement",
        payload=statement,
        purpose=SignPurpose.WWAP_ENVELOPE.value,
        writer_fence=effective_fence,
    )
    if signing_key_override is not None:
        kid, sk = signing_key_override
        sig = pq_sign(SUITE_SLH_DSA_128F, sk, mat.canonical_bytes)
    else:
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


def _unsigned_hold_settle_env(
    *, hold_id: str, amount: int, basis_digest: str
) -> dict[str, Any]:
    inst = validate(
        "vouch.instruction",
        {
            "schema": "wwaa-poc/vouch.instruction/1",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "hold_id": hold_id,
            "op": "HOLD_SETTLE",
            "amount": str(amount),
            "basis_digest": basis_digest,
        },
    )
    return unsigned_envelope("vouch.instruction", inst)


def _open_single_settle_hold(
    rig: SessionCryptoRig,
    ledger: Any,
    *,
    hold_id: str,
    amount: int = 25_000_000,
    tag: str,
) -> str:
    m_dig = register_account_mandate(
        rig,
        ledger,
        account_id="sam",
        max_amount=500_000_000,
        mandate_id=f"m-{tag}",
        operation_id=f"op-m-{tag}",
    )
    rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
    terms, term_cid = _make_terms(
        ledger.genesis,
        holds=[
            {
                "hold_id": hold_id,
                "amount": str(amount),
                "release_rule_digest": rule_set,
                "max_hold_epochs": "24",
                "default_action": "settle",
                "settle_slot": "poc:completion",
            }
        ],
        observation_slots=["poc:completion"],
        tag=tag,
    )
    assert (
        ledger.client.submit_ledger_op(
            LedgerOpRequest(
                operation_id=f"op-open-{tag}",
                envelope=sign_wwap_envelope(
                    rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id=f"op-open-{tag}",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key=f"idem-open-{tag}",
        ).status
        == "FINAL"
    )
    return term_cid


def test_r19_unsigned_hold_settle_with_cosigned_evidence_and_no_double_settle(
    crypto_rig: SessionCryptoRig,
) -> None:
    """CR-LEDGER-02 / Ruling 19: unsigned HOLD_SETTLE + obs.cosigned evidence settles once with ledger-derived tx_id."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None

        m_dig = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-r19-sam",
            operation_id="op-r19-m-sam",
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        terms, term_cid = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-r19-stay",
                    "amount": "50000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                },
                {
                    "hold_id": "hold-r19-stay2",
                    "amount": "30000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                },
                {
                    "hold_id": "hold-r19-deposit",
                    "amount": "20000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                },
            ],
            observation_slots=["poc:completion"],
            tag="r19-ev",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r19-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-r19-open",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r19-open",
            ).status
            == "FINAL"
        )

        # Build co-signed obs.cosigned evidence addressed to ledger issuer.
        stmt = _make_obs_statement(subject_ref=term_cid, slot="poc:completion", tag=b"r19-settle-1")
        blk_sam = _sign_obs_block(crypto_rig, ledger, account_id="sam", statement=stmt, operation_id="op-r19-obs-s1")
        blk_alex = _sign_obs_block(crypto_rig, ledger, account_id="alex", statement=stmt, operation_id="op-r19-obs-a1")
        cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [blk_sam, blk_alex]},
        )
        cosigned_dig = digest_text(record_digest("obs.cosigned", cosigned))

        # 1. Attempting to settle hold-r19-deposit (settle_slot=None) with this evidence -> REJECTED SLOT_MISMATCH
        #    and MUST NOT record any nonce!
        nonces_before = set(seq._meta.nonces)  # noqa: SLF001
        snap_before_dep = _snapshot_state(ledger, holds=("hold-r19-stay", "hold-r19-stay2", "hold-r19-deposit"))
        dep_req = LedgerOpRequest(
            operation_id="settle-hold-r19-deposit",
            envelope=_unsigned_hold_settle_env(
                hold_id="hold-r19-deposit", amount=20_000_000, basis_digest=cosigned_dig
            ),
            evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned)],
            wait_ms=0,
        )
        dep_res = client.submit_ledger_op(dep_req, idempotency_key="idem-r19-dep")
        assert dep_res.status == "REJECTED"
        assert ReasonCode.SLOT_MISMATCH in dep_res.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r19-stay", "hold-r19-stay2", "hold-r19-deposit")) == snap_before_dep
        assert set(seq._meta.nonces) == nonces_before  # noqa: SLF001

        # 2. Now submit the EXACT SAME evidence on hold-r19-stay (which declares settle_slot="poc:completion") -> FINAL!
        alex_before = sum(
            parse_amount(a.live) for a in client.get_ledger_account("alex").accounts if a.kind == "spendable"
        )
        settle_req = LedgerOpRequest(
            operation_id="settle-hold-r19-stay",
            envelope=_unsigned_hold_settle_env(
                hold_id="hold-r19-stay", amount=50_000_000, basis_digest=cosigned_dig
            ),
            evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned)],
            wait_ms=0,
        )
        settle_res = client.submit_ledger_op(settle_req, idempotency_key="idem-settle-hold-r19-stay")
        assert settle_res.status == "FINAL"
        assert settle_res.tx_id is not None and settle_res.tx_id.startswith("sys:evidence-settle:")
        assert client.get_ledger_hold("hold-r19-stay").state == "SETTLED"
        alex_after = sum(
            parse_amount(a.live) for a in client.get_ledger_account("alex").accounts if a.kind == "spendable"
        )
        assert alex_after - alex_before == 50_000_000
        _assert_replicas_conserve(ledger)

        # Per-account status lookup succeeds for payer/payee and 404s for unrelated account.
        assert client.get_ledger_operation("settle-hold-r19-stay", account_id="alex").status == "FINAL"
        assert client.get_ledger_operation("settle-hold-r19-stay", account_id="sam").status == "FINAL"
        with pytest.raises(LedgerClientError) as nf:
            client.get_ledger_operation("settle-hold-r19-stay", account_id="maya")
        assert nf.value.status_code == 404

        # 3. Replaying the EXACT SAME request (lost-ack retry) returns FINAL with replayed=True and unchanged state.
        snap_after_settle = _snapshot_state(ledger, holds=("hold-r19-stay", "hold-r19-stay2", "hold-r19-deposit"))
        retry_res = client.submit_ledger_op(settle_req, idempotency_key="idem-settle-hold-r19-stay")
        assert retry_res.status == "FINAL"
        assert retry_res.replayed is True
        assert retry_res.tx_id == settle_res.tx_id
        assert _snapshot_state(ledger, holds=("hold-r19-stay", "hold-r19-stay2", "hold-r19-deposit")) == snap_after_settle

        # 3b. Re-submitting the SAME evidence for the SAME hold under a NEW caller op id & idem key
        #     is idempotent by (hold_id, statement_digest, parties), returning the same ledger-derived tx_id.
        retry_new_id = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-hold-r19-stay-retry2",
                envelope=_unsigned_hold_settle_env(
                    hold_id="hold-r19-stay", amount=50_000_000, basis_digest=cosigned_dig
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-hold-r19-stay-retry2",
        )
        assert retry_new_id.status == "FINAL"
        assert retry_new_id.replayed is True
        assert retry_new_id.tx_id == settle_res.tx_id
        assert _snapshot_state(ledger, holds=("hold-r19-stay", "hold-r19-stay2", "hold-r19-deposit")) == snap_after_settle

        # 4. Evidence is NOT a ticket: reusing the SAME evidence (even with REVERSED att order!) to settle
        #    hold-r19-stay2 MUST be REFUSED (NONCE_REPLAY), state unchanged!
        cosigned_rev = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [blk_alex, blk_sam]},
        )
        cosigned_rev_dig = digest_text(record_digest("obs.cosigned", cosigned_rev))
        reuse_req = LedgerOpRequest(
            operation_id="settle-hold-r19-stay2",
            envelope=_unsigned_hold_settle_env(
                hold_id="hold-r19-stay2", amount=30_000_000, basis_digest=cosigned_rev_dig
            ),
            evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned_rev)],
            wait_ms=0,
        )
        reuse_res = client.submit_ledger_op(reuse_req, idempotency_key="idem-settle-hold-r19-stay2")
        assert reuse_res.status == "REJECTED"
        assert ReasonCode.NONCE_REPLAY in reuse_res.reason_codes
        assert client.get_ledger_hold("hold-r19-stay2").state == "OPEN"
        assert _snapshot_state(ledger, holds=("hold-r19-stay", "hold-r19-stay2", "hold-r19-deposit")) == snap_after_settle


def test_r19_guard_pinned_terms_exist_before_nonce(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Ruling 19 guard: unpinned subject_ref is refused with TERMS_NOT_PINNED before recording any nonce."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None

        nonces_start = set(seq._meta.nonces)  # noqa: SLF001
        snap_start = _snapshot_state(ledger)

        unpinned_stmt = _make_obs_statement(
            subject_ref=digest_text(digest("wwaa-poc/v1/terms", b"never-pinned")),
            slot="poc:completion",
            tag=b"r19g-unpinned",
        )
        unpinned_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "obs.statement",
                "payload": unpinned_stmt,
                "att": [
                    _sign_obs_block(crypto_rig, ledger, account_id="sam", statement=unpinned_stmt, operation_id="op-g-a1"),
                    _sign_obs_block(crypto_rig, ledger, account_id="alex", statement=unpinned_stmt, operation_id="op-g-a2"),
                ],
            },
        )
        r_a = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-r19g-unpinned", envelope=unpinned_env, wait_ms=0),
            idempotency_key="idem-r19g-unpinned",
        )
        assert r_a.status == "REJECTED"
        assert ReasonCode.TERMS_NOT_PINNED in r_a.reason_codes
        assert _snapshot_state(ledger) == snap_start
        assert set(seq._meta.nonces) == nonces_start  # noqa: SLF001


def test_r19_guard_slot_declared_on_terms_before_nonce(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Ruling 19 guard: undeclared observation slot is refused with SLOT_MISMATCH before recording any nonce."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        term_cid = _open_single_settle_hold(crypto_rig, ledger, hold_id="hold-r19-slot", tag="r19-slot")

        nonces_start = set(seq._meta.nonces)  # noqa: SLF001
        snap_start = _snapshot_state(ledger, holds=("hold-r19-slot",))

        bad_slot_stmt = _make_obs_statement(subject_ref=term_cid, slot="poc:undeclared", tag=b"r19g-slot")
        bad_slot_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "obs.statement",
                "payload": bad_slot_stmt,
                "att": [
                    _sign_obs_block(crypto_rig, ledger, account_id="sam", statement=bad_slot_stmt, operation_id="op-g-b1"),
                    _sign_obs_block(crypto_rig, ledger, account_id="alex", statement=bad_slot_stmt, operation_id="op-g-b2"),
                ],
            },
        )
        r_b = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-r19g-slot", envelope=bad_slot_env, wait_ms=0),
            idempotency_key="idem-r19g-slot",
        )
        assert r_b.status == "REJECTED"
        assert ReasonCode.SLOT_MISMATCH in r_b.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r19-slot",)) == snap_start
        assert set(seq._meta.nonces) == nonces_start  # noqa: SLF001


def test_r19_guard_exact_payer_and_payee_before_nonce(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Ruling 19 guard: non-party co-signer is refused with PRINCIPAL_MISMATCH without burning honest signer's nonce."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        term_cid = _open_single_settle_hold(crypto_rig, ledger, hold_id="hold-r19-party", tag="r19-party")

        sam_nonce = secrets.token_bytes(16)
        valid_stmt = _make_obs_statement(subject_ref=term_cid, slot="poc:completion", tag=b"r19-party-stmt")
        honest_sam_blk = _sign_obs_block(
            crypto_rig,
            ledger,
            account_id="sam",
            statement=valid_stmt,
            operation_id="op-r19p-sam",
            nonce=sam_nonce,
        )
        maya_blk = _sign_obs_block(
            crypto_rig, ledger, account_id="maya", statement=valid_stmt, operation_id="op-r19p-maya"
        )

        nonces_start = set(seq._meta.nonces)  # noqa: SLF001
        snap_start = _snapshot_state(ledger, holds=("hold-r19-party",))

        wrong_party_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "obs.statement",
                "payload": valid_stmt,
                "att": [honest_sam_blk, maya_blk],
            },
        )
        r_c = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-r19g-party", envelope=wrong_party_env, wait_ms=0),
            idempotency_key="idem-r19g-party",
        )
        assert r_c.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in r_c.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r19-party",)) == snap_start
        assert set(seq._meta.nonces) == nonces_start  # noqa: SLF001

        # Prove Sam's nonce was NOT burned: honest Alex completes the pair and settles hold-r19-party!
        good_alex_blk = _sign_obs_block(
            crypto_rig, ledger, account_id="alex", statement=valid_stmt, operation_id="op-r19p-alex"
        )
        cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": valid_stmt, "att": [honest_sam_blk, good_alex_blk]},
        )
        cosigned_dig = digest_text(record_digest("obs.cosigned", cosigned))
        settle_r = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-hold-r19-party",
                envelope=_unsigned_hold_settle_env(
                    hold_id="hold-r19-party", amount=25_000_000, basis_digest=cosigned_dig
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-hold-r19-party",
        )
        assert settle_r.status == "FINAL"
        assert client.get_ledger_hold("hold-r19-party").state == "SETTLED"
        _assert_replicas_conserve(ledger)


def test_r19_guard_ledger_audience_before_nonce(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Ruling 19 guard: block addressed to counterparty instead of ledger issuer is refused RECIPIENT_NOT_ALLOWED before nonce."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        term_cid = _open_single_settle_hold(crypto_rig, ledger, hold_id="hold-r19-aud", tag="r19-aud")

        sam_nonce = secrets.token_bytes(16)
        valid_stmt = _make_obs_statement(subject_ref=term_cid, slot="poc:completion", tag=b"r19-aud-stmt")
        honest_sam_blk = _sign_obs_block(
            crypto_rig,
            ledger,
            account_id="sam",
            statement=valid_stmt,
            operation_id="op-r19a-sam",
            nonce=sam_nonce,
        )
        bad_aud_alex = _sign_obs_block(
            crypto_rig,
            ledger,
            account_id="alex",
            statement=valid_stmt,
            operation_id="op-r19a-bad-alex",
            audience="sam",
        )
        nonces_start = set(seq._meta.nonces)  # noqa: SLF001
        snap_start = _snapshot_state(ledger, holds=("hold-r19-aud",))

        # 1. Pair registration with counterparty audience -> RECIPIENT_NOT_ALLOWED, no nonce recorded.
        bad_aud_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "obs.statement",
                "payload": valid_stmt,
                "att": [honest_sam_blk, bad_aud_alex],
            },
        )
        r_d = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-r19g-aud", envelope=bad_aud_env, wait_ms=0),
            idempotency_key="idem-r19g-aud",
        )
        assert r_d.status == "REJECTED"
        assert ReasonCode.RECIPIENT_NOT_ALLOWED in r_d.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r19-aud",)) == snap_start
        assert set(seq._meta.nonces) == nonces_start  # noqa: SLF001

        # 2. Unsigned evidence HOLD_SETTLE with counterparty audience -> RECIPIENT_NOT_ALLOWED, no nonce recorded.
        bad_cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": valid_stmt, "att": [honest_sam_blk, bad_aud_alex]},
        )
        bad_dig = digest_text(record_digest("obs.cosigned", bad_cosigned))
        r_ev = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-hold-r19-aud-bad",
                envelope=_unsigned_hold_settle_env(
                    hold_id="hold-r19-aud", amount=25_000_000, basis_digest=bad_dig
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=bad_cosigned)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-hold-r19-aud-bad",
        )
        assert r_ev.status == "REJECTED"
        assert ReasonCode.RECIPIENT_NOT_ALLOWED in r_ev.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r19-aud",)) == snap_start
        assert set(seq._meta.nonces) == nonces_start  # noqa: SLF001

        # 3. Sam's honest block's nonce is unburned and still settles when paired with ledger-addressed Alex block.
        good_alex_blk = _sign_obs_block(
            crypto_rig, ledger, account_id="alex", statement=valid_stmt, operation_id="op-r19a-good-alex"
        )
        good_cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": valid_stmt, "att": [honest_sam_blk, good_alex_blk]},
        )
        good_dig = digest_text(record_digest("obs.cosigned", good_cosigned))
        r_ok = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-hold-r19-aud-ok",
                envelope=_unsigned_hold_settle_env(
                    hold_id="hold-r19-aud", amount=25_000_000, basis_digest=good_dig
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=good_cosigned)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-hold-r19-aud-ok",
        )
        assert r_ok.status == "FINAL"
        assert client.get_ledger_hold("hold-r19-aud").state == "SETTLED"
        _assert_replicas_conserve(ledger)


def test_r19_guard_lone_statement_records_no_nonce(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Ruling 19 guard (2): registering a lone 1-sig obs.statement records NO nonce so the block still settles."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        term_cid = _open_single_settle_hold(crypto_rig, ledger, hold_id="hold-r19-lone", tag="r19-lone")

        sam_nonce = secrets.token_bytes(16)
        valid_stmt = _make_obs_statement(subject_ref=term_cid, slot="poc:completion", tag=b"r19-lone-stmt")
        honest_sam_blk = _sign_obs_block(
            crypto_rig,
            ledger,
            account_id="sam",
            statement=valid_stmt,
            operation_id="op-r19l-sam",
            nonce=sam_nonce,
        )
        nonces_start = set(seq._meta.nonces)  # noqa: SLF001

        lone_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "obs.statement",
                "payload": valid_stmt,
                "att": [honest_sam_blk],
            },
        )
        r_lone = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-r19l-sam", envelope=lone_env, wait_ms=0),
            idempotency_key="idem-r19l-lone",
        )
        assert r_lone.status == "FINAL"
        assert set(seq._meta.nonces) == nonces_start  # noqa: SLF001

        # Exact same honest_sam_blk (same nonce!) now completes the pair and settles hold-r19-lone.
        good_alex_blk = _sign_obs_block(
            crypto_rig, ledger, account_id="alex", statement=valid_stmt, operation_id="op-r19l-alex"
        )
        cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": valid_stmt, "att": [honest_sam_blk, good_alex_blk]},
        )
        cosigned_dig = digest_text(record_digest("obs.cosigned", cosigned))
        settle_r = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-hold-r19-lone",
                envelope=_unsigned_hold_settle_env(
                    hold_id="hold-r19-lone", amount=25_000_000, basis_digest=cosigned_dig
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-hold-r19-lone",
        )
        assert settle_r.status == "FINAL"
        assert client.get_ledger_hold("hold-r19-lone").state == "SETTLED"
        _assert_replicas_conserve(ledger)


def test_r19_idempotent_pair_registration_and_per_block_writer_fence(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Ruling 19: writer fence checked per block before nonce; pair registration is idempotent (incl. reversed att)."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        seq = ledger._sequencer  # noqa: SLF001
        assert seq is not None
        term_cid = _open_single_settle_hold(
            crypto_rig, ledger, hold_id="hold-r19f-1", amount=20_000_000, tag="r19-fence"
        )

        # Rebind Sam so Sam has an active writer_fence!
        st_sam = client.get_account_status("sam")
        new_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        new_key_rec = validate(
            "key",
            {
                "schema": "wwaa-poc/key/1",
                "suite_id": SUITE_SLH_DSA_128F,
                "public_key": format_hex(new_kp.public_key),
            },
        )
        new_kid = digest_text(record_digest("key", new_key_rec))
        fence_val = digest_text(digest("wwaa-poc/v1/client.rebind", b"r19-sam-fence-1"))
        rebind_body = validate(
            "client.rebind",
            {
                "schema": "wwaa-poc/client.rebind/1",
                "account_id": "sam",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "new_delegate_key_id": new_kid,
                "writer_fence": fence_val,
                "predecessor_update_digest": None,
            },
        )
        rebind_sig = sign_cold_policy_update(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            record_type="client.rebind",
            body=rebind_body,
            policy_epoch_for_ctx=1,
            keyset_commitment=st_sam.policy_state["keyset_commitment"],
            approval_code="CODE-R19-REBIND",
        )
        reb_r = client.submit_policy_update(
            PolicyUpdateRequest(
                record_type="client.rebind",
                body=rebind_body,
                signature=rebind_sig,
                new_keys={new_kid: new_key_rec},
                wait_ms=0,
            ),
            idempotency_key="idem-r19-rebind",
        )
        assert reb_r.status == "FINAL"
        assert client.get_account_status("sam").active_writer_fence == fence_val

        # 1. Co-signed observation where Sam's block has WRONG writer_fence -> REJECTED WRITER_FENCED, no nonce recorded!
        stmt = _make_obs_statement(subject_ref=term_cid, slot="poc:completion", tag=b"r19f-stmt")
        wrong_fence = digest_text(digest("wwaa-poc/v1/client.rebind", b"stale-fence"))
        sam_bad_fence = _sign_obs_block(
            crypto_rig,
            ledger,
            account_id="sam",
            statement=stmt,
            operation_id="op-r19f-s-bad",
            writer_fence=wrong_fence,
            signing_key_override=(new_kid, new_kp.secret_key),
        )
        alex_good = _sign_obs_block(
            crypto_rig, ledger, account_id="alex", statement=stmt, operation_id="op-r19f-a-ok"
        )
        nonces_before_wf = set(seq._meta.nonces)  # noqa: SLF001
        snap_before_wf = _snapshot_state(ledger, holds=("hold-r19f-1",))

        # 1a. Pair registration with wrong writer_fence -> WRITER_FENCED, Alex's nonce NOT burned!
        bad_reg_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "obs.statement",
                "payload": stmt,
                "att": [sam_bad_fence, alex_good],
            },
        )
        wf_reg = client.submit_ledger_op(
            LedgerOpRequest(operation_id="obs-r19f-bad", envelope=bad_reg_env, wait_ms=0),
            idempotency_key="idem-obs-r19f-bad",
        )
        assert wf_reg.status == "REJECTED"
        assert ReasonCode.WRITER_FENCED in wf_reg.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r19f-1",)) == snap_before_wf
        assert set(seq._meta.nonces) == nonces_before_wf  # noqa: SLF001

        # 1b. Unsigned evidence HOLD_SETTLE with wrong writer_fence -> WRITER_FENCED, Alex's nonce NOT burned!
        bad_cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [sam_bad_fence, alex_good]},
        )
        bad_dig = digest_text(record_digest("obs.cosigned", bad_cosigned))
        wf_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-hold-r19f-bad",
                envelope=_unsigned_hold_settle_env(
                    hold_id="hold-r19f-1", amount=20_000_000, basis_digest=bad_dig
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=bad_cosigned)],
                wait_ms=0,
            ),
            idempotency_key="idem-r19f-bad",
        )
        assert wf_res.status == "REJECTED"
        assert ReasonCode.WRITER_FENCED in wf_res.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r19f-1",)) == snap_before_wf
        assert set(seq._meta.nonces) == nonces_before_wf  # noqa: SLF001

        # 2. Now Sam signs with the ACTIVE writer_fence. Register pair [sam, alex], then re-register
        #    in REVERSED order [alex, sam] -> idempotent FINAL (no NONCE_REPLAY!), then settle with evidence -> FINAL!
        sam_good_fence = _sign_obs_block(
            crypto_rig,
            ledger,
            account_id="sam",
            statement=stmt,
            operation_id="op-r19f-s-ok",
            writer_fence=fence_val,
            signing_key_override=(new_kid, new_kp.secret_key),
        )
        reg1_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "obs.statement",
                "payload": stmt,
                "att": [sam_good_fence, alex_good],
            },
        )
        r1 = client.submit_ledger_op(
            LedgerOpRequest(operation_id="obs-r19f-1", envelope=reg1_env, wait_ms=0),
            idempotency_key="idem-obs-r19f-1",
        )
        assert r1.status == "FINAL"

        snap_after_r1 = _snapshot_state(ledger, holds=("hold-r19f-1",))
        reg2_rev_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "obs.statement",
                "payload": stmt,
                "att": [alex_good, sam_good_fence],
            },
        )
        r2 = client.submit_ledger_op(
            LedgerOpRequest(operation_id="obs-r19f-2-rev", envelope=reg2_rev_env, wait_ms=0),
            idempotency_key="idem-obs-r19f-2-rev",
        )
        assert r2.status == "FINAL"
        assert _snapshot_state(ledger, holds=("hold-r19f-1",)) == snap_after_r1

        # 3. Settle using the already-registered pair as evidence (reversed order!) -> FINAL (idempotent, never NONCE_REPLAY)!
        good_cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [alex_good, sam_good_fence]},
        )
        good_dig = digest_text(record_digest("obs.cosigned", good_cosigned))
        settle_ok = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="settle-hold-r19f-1",
                envelope=_unsigned_hold_settle_env(
                    hold_id="hold-r19f-1", amount=20_000_000, basis_digest=good_dig
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=good_cosigned)],
                wait_ms=0,
            ),
            idempotency_key="idem-settle-hold-r19f-1",
        )
        assert settle_ok.status == "FINAL"
        assert settle_ok.tx_id is not None and settle_ok.tx_id.startswith("sys:evidence-settle:")
        assert client.get_ledger_hold("hold-r19f-1").state == "SETTLED"
        _assert_replicas_conserve(ledger)
