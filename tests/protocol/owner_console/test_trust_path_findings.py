"""Regression tests for TRUST-PATH-REVIEW-1 findings 1, 4, 5, 11 and Ruling 14 context pins.

Every cryptographic operation uses the real session-scoped cold-device daemon
(SLH-DSA-SHAKE-128s) and bootstrapped genesis record. No cryptography is mocked.
"""

from __future__ import annotations

import base64
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates import key_id_for_record, keyset_commitment, keyset_with_new_key, make_key_record
from wwaa_core.types import record_digest, validate
from wwaa_services.agent_node.border_contract import ServiceProblemError, SyncASGITransport
from wwaa_services.agent_node.mesh_contract import (
    ActionApprovalCard,
    ApprovalRequestCardResponse,
    AssetLimitSummary,
    OwnerApprovalAck,
    OwnerApprovalSubmission,
    OwnerClient,
    PromotionApprovalCard,
    create_owner_app,
)
from wwaa_services.ledger_node.contract import (
    LedgerProblemError,
    PolicyUpdateRequest,
    PolicyUpdateResponse,
    SequencerClient,
    create_sequencer_app,
)
from wwaa_services.owner_console import (
    AccountSigningContext,
    ConsoleProblemError,
    OutcomeAuditLog,
    OwnerConsoleService,
    SessionSecurityStore,
    build_signed_context,
    create_app,
    verify_and_build_card,
    verify_outcome_log,
)

from .conftest import (
    NODE_PRIMARY,
    NODE_SECONDARY,
    NODE_STANDBY,
    OWNER_PRIMARY,
    OWNER_SECONDARY,
    PUBLIC_ORIGIN,
    TERM_CID_SAMPLE,
    ConsoleHarness,
    FakeOwnerBackend,
    FakeSequencerBackend,
    collect_cold_secrets,
    extract_csrf_and_code,
    make_action_card_response,
    make_epoch_bump_card_response,
    make_mandate_card_response,
    make_promotion_card_response,
    make_rebind_card_response,
)


class _SwappingOwnerBackend:
    """Node double serving a different self-consistent record on each sequential fetch."""

    def __init__(self, responses: list[ApprovalRequestCardResponse]) -> None:
        self._responses = list(responses)
        self.fetch_count = 0
        self.submissions: list[tuple[str, OwnerApprovalSubmission]] = []

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        idx = min(self.fetch_count, len(self._responses) - 1)
        self.fetch_count += 1
        return self._responses[idx]

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        self.submissions.append((idempotency_key, body))
        verified_kid = body.signature["key_id"] if body.signature is not None else None
        return OwnerApprovalAck(
            approval_request_digest=body.approval_request_digest,
            accepted=True,
            status="APPROVED" if body.outcome == "APPROVED" else "REJECTED",
            verified_cold_root_key_id=verified_kid,
        )


class _FailingDeliveryOwnerBackend(FakeOwnerBackend):
    """Node double whose submit_owner_approval raises HTTP 403 ServiceProblemError (real node path)."""

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        self.submissions.append((idempotency_key, body))
        raise ServiceProblemError.from_reason(
            ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
            "simulated isolated-signer refusal during delivery",
        )


class _FailingLedgerSequencerBackend(FakeSequencerBackend):
    """Sequencer double whose submit_policy_update raises HTTP 409 LedgerProblemError."""

    def submit_policy_update(
        self,
        body: PolicyUpdateRequest,
        *,
        idempotency_key: str,
    ) -> PolicyUpdateResponse:
        self.policy_updates.append((idempotency_key, body))
        raise LedgerProblemError.from_reason(
            ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
            "simulated CAS conflict on ledger policy update",
        )


def _cold_owner_count(harness: ConsoleHarness, owner: str) -> int:
    stats = harness.cold_device.client.get_stats(account_id=owner)
    assert stats.ok and stats.stats is not None
    return int(stats.stats["signatures_by_owner"].get(owner, 0))


def _build_console_with_backends(
    console_harness: ConsoleHarness,
    *,
    tmp_path: Any,
    owner_backends: dict[str, Any],
    sequencer_backend: FakeSequencerBackend | None = None,
) -> tuple[Any, OwnerConsoleService, OutcomeAuditLog, list[OwnerClient], SequencerClient]:
    audit_log = OutcomeAuditLog(tmp_path / "outcomes.jsonl")
    seq_bk = sequencer_backend or FakeSequencerBackend(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=console_harness.cold_device.genesis,
    )
    seq_client = SequencerClient(
        console_harness.cold_device.genesis.peers.sequencer.url,
        transport=SyncASGITransport(create_sequencer_app(seq_bk)),
    )
    clients: dict[str, OwnerClient] = {}
    for nid, bk in owner_backends.items():
        clients[nid] = OwnerClient(
            console_harness.cold_device.genesis.peer_for_node(nid).url,
            transport=SyncASGITransport(create_owner_app(bk)),
        )
    svc = OwnerConsoleService(
        config=console_harness.config,
        directory=console_harness.directory,
        audit_log=audit_log,
        cold_client=console_harness.cold_device.client,
        owner_clients=clients,
        sequencer_client=seq_client,
    )
    app = create_app(svc, security_store=SessionSecurityStore())
    return app, svc, audit_log, list(clients.values()), seq_client


# ---------------------------------------------------------------------------
# Finding 1: payload swap after approval-code verification & echoed request digest
# ---------------------------------------------------------------------------


@pytest.mark.crypto
def test_finding_1_swap_after_code_check_is_refused(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Node double serves benign MANDATE on fetches 1 & 2, then swaps to CLIENT_REBIND on fetch 3."""
    mandate_resp, mandate_body = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        max_amount="50000000",
        request_seed="f1-swap-3",
    )
    mandate_dig = digest_text(record_digest("auth.mandate", mandate_body))
    # Use the real node convention where approval_request_digest == payload digest of the mandate.
    benign = mandate_resp.model_copy(update={"approval_request_digest": mandate_dig})

    rebind_resp, _rebind_body = make_rebind_card_response(
        new_delegate_key_id=console_harness.standby_delegate_key_id,
        request_seed="f1-rebind",
    )
    # Swapped record echoes the mandate's request digest D while carrying a self-consistent client.rebind.
    swapped = rebind_resp.model_copy(update={"approval_request_digest": mandate_dig})

    swap_backend = _SwappingOwnerBackend([benign, benign, swapped])
    seq_bk = FakeSequencerBackend(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=console_harness.cold_device.genesis,
    )
    app, _svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: swap_backend},
        sequencer_backend=seq_bk,
    )
    before = _cold_owner_count(console_harness, OWNER_PRIMARY)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            page = client.get(f"/approve/{mandate_dig}")
            assert page.status_code == 200
            assert "MANDATE_ISSUE" in page.text
            csrf_token, approval_code = extract_csrf_and_code(page.text)

            res = client.post(
                f"/approve/{mandate_dig}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={
                    "csrf_token": csrf_token,
                    "decision": "approve",
                    "approval_code": approval_code,
                },
            )
            # Either the console signed the exact verified mandate without re-fetching (never signing rebind),
            # or it detected the swap on re-fetch and refused. It must NEVER sign or submit the swapped rebind.
            assert seq_bk.policy_updates == []
            if res.status_code == 200:
                assert len(swap_backend.submissions) == 1
                assert swap_backend.submissions[0][1].signed_record_type == "auth.mandate"
                assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before + 1
            else:
                assert res.status_code in {403, 409, 422}
                assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
def test_finding_1_echoed_request_digest_must_equal_recomputed_payload_digest(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Two different self-consistent records cannot share one approval_request_digest."""
    mandate_resp, _mandate_body = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        request_seed="f1-echo-check",
    )
    # approval_request_digest differs from recomputed record_digest(auth.mandate, bytes).
    fake_req_digest = "s512:" + ("ee" * 64)
    echoed_resp = mandate_resp.model_copy(update={"approval_request_digest": fake_req_digest})
    assert echoed_resp.approval_request_digest != echoed_resp.canonical_payload_digest

    backend = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    backend.add_card(echoed_resp)
    app, _svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: backend},
    )
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            r = client.get(f"/approve/{fake_req_digest}")
            assert r.status_code == 422
            assert ReasonCode.PAYLOAD_DIGEST_MISMATCH.value in r.json()["reason_codes"]
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
def test_finding_1_swap_between_get_and_post_is_refused(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Node double serves benign MANDATE on fetch 1 (GET) and swaps to CLIENT_REBIND on fetch 2 (POST)."""
    mandate_resp, _mandate_body = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-f1-swap-2",
        max_amount="50000000",
    )
    mandate_dig = mandate_resp.approval_request_digest
    rebind_resp, _rebind_body = make_rebind_card_response(
        new_delegate_key_id=console_harness.standby_delegate_key_id,
    )
    swapped = rebind_resp.model_copy(update={"approval_request_digest": mandate_dig})

    swap_backend = _SwappingOwnerBackend([mandate_resp, swapped])
    seq_bk = FakeSequencerBackend(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=console_harness.cold_device.genesis,
    )
    app, _svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: swap_backend},
        sequencer_backend=seq_bk,
    )
    before = _cold_owner_count(console_harness, OWNER_PRIMARY)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            page = client.get(f"/approve/{mandate_dig}")
            assert page.status_code == 200
            csrf_token, approval_code = extract_csrf_and_code(page.text)

            res = client.post(
                f"/approve/{mandate_dig}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={
                    "csrf_token": csrf_token,
                    "decision": "approve",
                    "approval_code": approval_code,
                },
            )
            assert res.status_code == 422
            assert ReasonCode.PAYLOAD_DIGEST_MISMATCH.value in res.json()["reason_codes"]
            assert swap_backend.submissions == []
            assert seq_bk.policy_updates == []
            assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
def test_finding_1_approve_request_mismatched_verified_card_digest_refused(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """approve_request refuses if verified_card's digest does not match approval_request_digest."""
    mandate_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-f1-expected-1",
    )
    other_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-f1-expected-2",
        max_amount="999000000",
    )
    backend = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    backend.add_card(mandate_resp)
    backend.add_card(other_resp)
    _app, svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: backend},
    )
    before = _cold_owner_count(console_harness, OWNER_PRIMARY)
    try:
        card_a = svc.fetch_verified_card(mandate_resp.approval_request_digest)
        with pytest.raises(ConsoleProblemError) as exc_info:
            svc.approve_request(
                approval_request_digest=other_resp.approval_request_digest,
                approval_code="AAAA-BBBB",
                verified_card=card_a,
            )
        assert exc_info.value.status == 422
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in exc_info.value.reason_codes
        assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before
    finally:
        for c in clients:
            c.close()
        seq_client.close()


# ---------------------------------------------------------------------------
# Finding 4: unbound node summaries shown under "Verified bytes only"
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_finding_4_promotion_unbound_or_lying_summary_refused(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """PROMOTION_APPROVAL with lying source_revision_digest OR unbound promotion_card fields must be refused."""
    rev_y = "s512:" + ("71" * 64)
    rev_x = "s512:" + ("72" * 64)
    bom_rev = "s512:" + ("73" * 64)
    owner_approval = validate(
        "spine.owner_approval",
        {
            "schema": "wwaa-poc/spine.owner_approval/1",
            "kind": "PROMOTION_APPROVAL",
            "subject_digest": rev_y,
            "account_id": OWNER_PRIMARY,
            "node_id": NODE_PRIMARY,
            "expires_at": "240",
        },
    )
    raw = dumps(owner_approval)
    dig = digest_text(record_digest("spine.owner_approval", owner_approval))

    # Case A: promotion_card lies about source_revision_digest (X vs signed Y).
    lying_resp = ApprovalRequestCardResponse(
        approval_request_digest=dig,
        kind="PROMOTION_APPROVAL",
        subject_digest=rev_y,
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        expires_at="240",
        status="PENDING",
        canonical_payload_b64=base64.b64encode(raw).decode("ascii"),
        canonical_payload_digest=dig,
        promotion_card=PromotionApprovalCard(
            proposal_id="prop-fake",
            source_revision_digest=rev_x,
            target_object_id="proc-reviewed",
            target_spine_class="PROCEDURES",
            expected_head_digest=None,
            bom_revision_digest=bom_rev,
        ),
    )

    # Case B: source_revision_digest matches Y, but promotion_card carries unbound target_object_id/BOM.
    owner_approval_b = validate(
        "spine.owner_approval",
        {
            "schema": "wwaa-poc/spine.owner_approval/1",
            "kind": "PROMOTION_APPROVAL",
            "subject_digest": rev_y,
            "account_id": OWNER_PRIMARY,
            "node_id": NODE_PRIMARY,
            "expires_at": "241",
        },
    )
    raw_b = dumps(owner_approval_b)
    dig_b = digest_text(record_digest("spine.owner_approval", owner_approval_b))
    unbound_resp = ApprovalRequestCardResponse(
        approval_request_digest=dig_b,
        kind="PROMOTION_APPROVAL",
        subject_digest=rev_y,
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        expires_at="241",
        status="PENDING",
        canonical_payload_b64=base64.b64encode(raw_b).decode("ascii"),
        canonical_payload_digest=dig_b,
        promotion_card=PromotionApprovalCard(
            proposal_id="prop-unbound",
            source_revision_digest=rev_y,
            target_object_id="proc-unbound",
            target_spine_class="PROCEDURES",
            expected_head_digest=None,
            bom_revision_digest=bom_rev,
        ),
    )

    backend = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    backend.add_card(lying_resp)
    backend.add_card(unbound_resp)
    app, _svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: backend},
    )
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            r_lying = client.get(f"/approve/{dig}")
            assert r_lying.status_code == 422
            assert rev_x not in r_lying.text

            r_unbound = client.get(f"/approve/{dig_b}")
            assert r_unbound.status_code == 422
            assert "proc-unbound" not in r_unbound.text
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
def test_finding_4_digest_only_action_approval_with_action_card_refused(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Digest-only ACTION_APPROVAL (spine.owner_approval bytes) with an unbound action_card is refused."""
    subj = "s512:" + ("74" * 64)
    owner_approval = validate(
        "spine.owner_approval",
        {
            "schema": "wwaa-poc/spine.owner_approval/1",
            "kind": "ACTION_APPROVAL",
            "subject_digest": subj,
            "account_id": OWNER_PRIMARY,
            "node_id": NODE_PRIMARY,
            "expires_at": "240",
        },
    )
    raw = dumps(owner_approval)
    dig = digest_text(record_digest("spine.owner_approval", owner_approval))
    resp = ApprovalRequestCardResponse(
        approval_request_digest=dig,
        kind="ACTION_APPROVAL",
        subject_digest=subj,
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        expires_at="240",
        status="PENDING",
        canonical_payload_b64=base64.b64encode(raw).decode("ascii"),
        canonical_payload_digest=dig,
        action_card=ActionApprovalCard(
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="acct-decoy",
            term_cid=TERM_CID_SAMPLE,
            all_in_asset_limits=[
                AssetLimitSummary(
                    asset_id=FIXTURE_ASSET_ID,
                    exponent=FIXTURE_ASSET_EXPONENT,
                    max_amount="1",
                )
            ],
            expires_at="240",
        ),
    )

    backend = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    backend.add_card(resp)
    app, _svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: backend},
    )
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            r = client.get(f"/approve/{dig}")
            assert r.status_code == 422
            assert "acct-decoy" not in r.text
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
@pytest.mark.parametrize("fault", [
    "names another key", "names no key", "keeps the present key", "names a key of another kind",
    "changes a second key", "keyset of another epoch", "names a fence",
])
def test_finding_4_epoch_bump_that_is_not_only_a_new_working_key_is_refused(
    tmp_path: Any,
    console_harness: ConsoleHarness,
    fault: str,
) -> None:
    """The signed bytes hold only a commitment. The console refuses all but the one keyset that it derived."""
    genesis = console_harness.cold_device.genesis
    resp, body = make_epoch_bump_card_response(genesis)
    account = genesis.account(OWNER_PRIMARY)
    assert resp.policy_card is not None and resp.policy_card.new_delegate_key_id is not None
    assert account.keyset is not None
    shown: dict[str, Any] = {}
    keyset = keyset_with_new_key(account.keyset, resp.policy_card.new_delegate_key_id)
    if fault == "names another key":
        shown["new_delegate_key"] = make_key_record(SUITE_SLH_DSA_128F, b"\x07" * 32)
    elif fault == "names no key":
        shown["new_delegate_key"] = None
    elif fault == "names a fence":
        shown["writer_fence"] = "s512:" + "99" * 64
    elif fault == "changes a second key":
        keyset["adjudicator_key_ids"] = [key_id_for_record(make_key_record(SUITE_SLH_DSA_128F, b"\x08" * 32))]
    elif fault == "keyset of another epoch":
        keyset["policy_epoch"] = "3"
    else:
        key = (
            account.delegate_keys[0].key_record
            if fault == "keeps the present key"
            else make_key_record(SUITE_SLH_DSA_128S, b"\x09" * 32)
        )
        kid = key_id_for_record(key)
        shown = {"new_delegate_key": key, "new_delegate_key_id": kid}
        keyset = keyset_with_new_key(account.keyset, kid)
    body = {**body, "keyset_commitment": keyset_commitment(keyset)}
    dig = digest_text(record_digest("auth.policy_update", body))
    resp = resp.model_copy(update={
        "approval_request_digest": dig, "subject_digest": dig, "canonical_payload_digest": dig,
        "canonical_payload_b64": base64.b64encode(dumps(body)).decode("ascii"),
        "policy_card": resp.policy_card.model_copy(update={
            "keyset_commitment": body["keyset_commitment"], **shown,
        }),
    })

    backend = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    backend.add_card(resp)
    app, _svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: backend},
    )
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            r = client.get(f"/approve/{dig}")
            assert r.status_code == 422, r.text
            assert "Approve &amp; Sign" not in r.text
            # The page of a refused card shows no key that the card names.
            named = {resp.policy_card.new_delegate_key_id}
            if resp.policy_card.new_delegate_key is not None:
                named.add(key_id_for_record(resp.policy_card.new_delegate_key))
            assert not [key_id for key_id in named if key_id in r.text]
    finally:
        for c in clients:
            c.close()
        seq_client.close()


# ---------------------------------------------------------------------------
# Finding 5: foreign node spoofing, shadowing, and post-rebind node authorization
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_finding_5_foreign_node_refused_and_cannot_shadow_owner_node(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """A foreign node (sorted first) cannot spoof or shadow an owner's real node."""
    # Real request belongs to OWNER_SECONDARY on NODE_SECONDARY.
    sec_policy_root = console_harness.cold_device.genesis.account(OWNER_SECONDARY).active_policy_root
    assert sec_policy_root is not None
    genuine_resp, genuine_mandate = make_mandate_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_SECONDARY,
        cold_key_id=console_harness.cold_device.owner2_key_id,
        policy_digest=sec_policy_root,
        mandate_id="mandate-genuine-owner2",
        max_amount="123000000",
        request_seed="f5-genuine",
    )
    genuine_dig = digest_text(record_digest("auth.mandate", genuine_mandate))
    genuine_resp = genuine_resp.model_copy(update={"approval_request_digest": genuine_dig})

    # Foreign NODE_PRIMARY (asked first in sorted order!) serves a spoofed CLIENT_REBIND for OWNER_SECONDARY.
    spoof_rebind_resp, spoof_rebind = make_rebind_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_SECONDARY,
        new_delegate_key_id=console_harness.primary_delegate_key_id,
        request_seed="f5-spoof-only",
    )
    spoof_only_dig = digest_text(record_digest("client.rebind", spoof_rebind))
    spoof_only = spoof_rebind_resp.model_copy(update={"approval_request_digest": spoof_only_dig})
    # Foreign NODE_PRIMARY also tries to shadow genuine_dig by returning a spoofed body claiming NODE_SECONDARY.
    shadow_copy = spoof_rebind_resp.model_copy(update={"approval_request_digest": genuine_dig})

    node1_bk = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node2_bk = FakeOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    node1_bk.add_card(spoof_only)
    node1_bk.add_card(shadow_copy)
    node2_bk.add_card(genuine_resp)

    app, _svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: node1_bk, NODE_SECONDARY: node2_bk},
    )
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            # 1. Request served ONLY by foreign node for OWNER_SECONDARY must be refused (403).
            r_spoof = client.get(f"/approve/{spoof_only_dig}")
            assert r_spoof.status_code == 403

            # 2. Foreign node answering first must NOT shadow NODE_SECONDARY's genuine card!
            r_genuine = client.get(f"/approve/{genuine_dig}")
            assert r_genuine.status_code == 200
            assert "mandate-genuine-owner2" in r_genuine.text
            assert "123.000000" in r_genuine.text
            assert "CLIENT_REBIND" not in r_genuine.text
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
def test_finding_5_rebound_standby_node_accepted_and_superseded_node_refused(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """After ledger rebinds OWNER_PRIMARY to NODE_STANDBY, NODE_STANDBY is accepted and NODE_PRIMARY refused."""

    class _ReboundSequencerBackend(FakeSequencerBackend):
        def get_account_status(self, account_id: str) -> Any:
            resp = super().get_account_status(account_id)
            if account_id == OWNER_PRIMARY:
                standby_kid = self._genesis.runtime_for_node(NODE_STANDBY).delegate_key.key_id
                standby_rec = dict(self._genesis.runtime_for_node(NODE_STANDBY).delegate_key.key_record)
                new_keyset = dict(resp.keyset)
                new_keyset["policy_epoch"] = "2"
                new_keyset["delegate_key_ids"] = [standby_kid]
                new_ps = dict(resp.policy_state)
                new_ps["policy_epoch"] = "2"
                new_keys = dict(resp.keys)
                new_keys[standby_kid] = standby_rec
                return resp.model_copy(
                    update={
                        "policy_state": new_ps,
                        "keyset": new_keyset,
                        "keys": new_keys,
                        "delegate_bindings": {NODE_STANDBY: [standby_kid]},
                    }
                )
            return resp

    # Old node serves a request claiming OWNER_PRIMARY + NODE_PRIMARY.
    old_resp, old_m = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-from-old-node",
        request_seed="f5-old-node",
    )
    old_dig = digest_text(record_digest("auth.mandate", old_m))
    old_resp = old_resp.model_copy(update={"approval_request_digest": old_dig})

    # Rebound standby node serves a request for OWNER_PRIMARY + NODE_STANDBY.
    new_resp, new_m = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_STANDBY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-from-standby-node",
        request_seed="f5-new-node",
    )
    new_dig = digest_text(record_digest("auth.mandate", new_m))
    new_resp = new_resp.model_copy(update={"approval_request_digest": new_dig})

    old_bk = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    standby_bk = FakeOwnerBackend(node_id=NODE_STANDBY, account_id=None)
    old_bk.add_card(old_resp)
    standby_bk.add_card(new_resp)

    rebound_seq = _ReboundSequencerBackend(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=console_harness.cold_device.genesis,
    )
    app, _svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: old_bk, NODE_STANDBY: standby_bk},
        sequencer_backend=rebound_seq,
    )
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            r_old = client.get(f"/approve/{old_dig}")
            assert r_old.status_code == 403

            r_new = client.get(f"/approve/{new_dig}")
            assert r_new.status_code == 200
            assert "mandate-from-standby-node" in r_new.text
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
def test_finding_5_owner_scoped_fetch_asks_only_owner_candidate_nodes(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """When expected_owner is known, foreign nodes are never contacted at all."""
    sec_policy_root = console_harness.cold_device.genesis.account(OWNER_SECONDARY).active_policy_root
    assert sec_policy_root is not None
    genuine_resp, _ = make_mandate_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_SECONDARY,
        cold_key_id=console_harness.cold_device.owner2_key_id,
        policy_digest=sec_policy_root,
        mandate_id="mandate-owner2-only",
    )

    class _CountingOwnerBackend(FakeOwnerBackend):
        def __init__(self, *, node_id: str, account_id: str | None) -> None:
            super().__init__(node_id=node_id, account_id=account_id)
            self.fetch_calls = 0

        def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
            self.fetch_calls += 1
            return super().get_approval_request(approval_request_digest)

    node1_bk = _CountingOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node2_bk = _CountingOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    node2_bk.add_card(genuine_resp)

    _app, svc, _log, clients, seq_client = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: node1_bk, NODE_SECONDARY: node2_bk},
    )
    try:
        card = svc.fetch_verified_card(
            genuine_resp.approval_request_digest,
            expected_owner=OWNER_SECONDARY,
        )
        assert card.account_id == OWNER_SECONDARY
        assert card.node_id == NODE_SECONDARY
        assert node1_bk.fetch_calls == 0
        assert node2_bk.fetch_calls == 1

        items, _recent = svc.list_inbox(owner_filter=OWNER_SECONDARY)
        assert len(items) == 1
        assert items[0].approval_request_digest == genuine_resp.approval_request_digest
        assert node1_bk.fetch_calls == 0
    finally:
        for c in clients:
            c.close()
        seq_client.close()


# ---------------------------------------------------------------------------
# Finding 11: post-signature ledger submission and node delivery failures logged
# ---------------------------------------------------------------------------


@pytest.mark.crypto
def test_finding_11_post_signature_ledger_and_delivery_failures_are_logged(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """After cold-device signs, failed ledger submission and failed node delivery are both logged cleanly."""
    # Case A: ledger policy-update submission fails after cold device signs EPOCH_BUMP.
    bump_resp, _ = make_epoch_bump_card_response(
        console_harness.cold_device.genesis,
        request_seed="f11-bump",
    )
    bump_dig = bump_resp.approval_request_digest
    node_a = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node_a.add_card(bump_resp)
    fail_seq = _FailingLedgerSequencerBackend(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=console_harness.cold_device.genesis,
    )
    app_a, _svc_a, log_a, clients_a, seq_a = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path / "case_a",
        owner_backends={NODE_PRIMARY: node_a},
        sequencer_backend=fail_seq,
    )

    # Case B: node delivery raises ServiceProblemError after cold device signs MANDATE_ISSUE.
    mandate_resp, mandate_body = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-f11-delivery",
        request_seed="f11-mandate",
    )
    mandate_dig = digest_text(record_digest("auth.mandate", mandate_body))
    mandate_resp = mandate_resp.model_copy(update={"approval_request_digest": mandate_dig})
    node_b = _FailingDeliveryOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node_b.add_card(mandate_resp)
    app_b, _svc_b, log_b, clients_b, seq_b = _build_console_with_backends(
        console_harness,
        tmp_path=tmp_path / "case_b",
        owner_backends={NODE_PRIMARY: node_b},
    )

    secrets_list = collect_cold_secrets(console_harness.cold_device.keys_dir)
    expected_sig_len = SIG_SUITES[SUITE_SLH_DSA_128S].signature_len
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app_a)) as client_a:
            p_a = client_a.get(f"/approve/{bump_dig}")
            assert p_a.status_code == 200
            csrf_a, code_a = extract_csrf_and_code(p_a.text)
            r_a = client_a.post(
                f"/approve/{bump_dig}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={"csrf_token": csrf_a, "decision": "approve", "approval_code": code_a},
            )
            assert r_a.status_code == 409

        entries_a = verify_outcome_log(log_a.path)
        assert len(entries_a) == 1
        assert entries_a[0].outcome == "SUBMISSION_FAILED"
        assert entries_a[0].approval_request_digest == bump_dig
        assert entries_a[0].canonical_payload_digest == bump_dig
        assert entries_a[0].cold_root_key_id == console_harness.cold_device.owner1_key_id
        assert entries_a[0].signature_len == expected_sig_len
        assert entries_a[0].cold_audit_seq is not None
        raw_a = log_a.path.read_bytes()
        assert code_a.encode("ascii") not in raw_a
        for raw_sk, hex_sk in secrets_list:
            assert raw_sk not in raw_a and hex_sk.encode("ascii") not in raw_a

        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app_b)) as client_b:
            p_b = client_b.get(f"/approve/{mandate_dig}")
            assert p_b.status_code == 200
            csrf_b, code_b = extract_csrf_and_code(p_b.text)
            r_b = client_b.post(
                f"/approve/{mandate_dig}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={"csrf_token": csrf_b, "decision": "approve", "approval_code": code_b},
            )
            assert r_b.status_code == 409

        entries_b = verify_outcome_log(log_b.path)
        assert len(entries_b) == 1
        assert entries_b[0].outcome == "DELIVERY_FAILED"
        assert entries_b[0].approval_request_digest == mandate_dig
        assert entries_b[0].canonical_payload_digest == mandate_dig
        assert entries_b[0].cold_root_key_id == console_harness.cold_device.owner1_key_id
        assert entries_b[0].signature_len == expected_sig_len
        assert entries_b[0].cold_audit_seq is not None
        raw_b = log_b.path.read_bytes()
        assert code_b.encode("ascii") not in raw_b
        # Signature bytes must never appear in the outcome log.
        assert node_b.submissions and node_b.submissions[0][1].signature is not None
        sig_hex = node_b.submissions[0][1].signature["sig"]
        assert sig_hex[:64].encode("ascii") not in raw_b
        for raw_sk, hex_sk in secrets_list:
            assert raw_sk not in raw_b and hex_sk.encode("ascii") not in raw_b
    finally:
        for c in clients_a + clients_b:
            c.close()
        seq_a.close()
        seq_b.close()


# ---------------------------------------------------------------------------
# Item 5: Ruling 14 "Memory" exact signed-context field pins across all 5 kinds
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ruling_14_signed_context_fields_pinned_for_every_approval_kind(
    console_harness: ConsoleHarness,
) -> None:
    """Pin every field of signed.context for all 5 approval kinds so console and store never drift."""
    genesis = console_harness.cold_device.genesis
    acct = genesis.account(OWNER_PRIMARY)
    assert acct.keyset_commitment is not None
    acct_ctx = AccountSigningContext(
        current_epoch=10,
        policy_epoch="1",
        keyset_commitment=acct.keyset_commitment,
        execution_domain_digest=genesis.ledger.execution_domain_digest,
        cold_root_key_id=console_harness.cold_device.owner1_key_id,
        cold_root_public_key=console_harness.cold_device.owner1_public_key,
        delegate_key_ids=(console_harness.primary_delegate_key_id,),
        active_writer_fence=None,
    )

    m_resp, m_body = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        request_seed="pin-mandate",
    )
    m_dig = digest_text(record_digest("auth.mandate", m_body))
    m_resp = m_resp.model_copy(update={"approval_request_digest": m_dig})

    p_resp, p_body = make_promotion_card_response(request_seed="pin-promo")
    p_dig = digest_text(record_digest("spine.owner_approval", p_body))
    p_resp = p_resp.model_copy(update={"approval_request_digest": p_dig, "promotion_card": None})

    e_resp, _ = make_epoch_bump_card_response(
        console_harness.cold_device.genesis,
        request_seed="pin-epoch",
    )

    r_resp, r_body = make_rebind_card_response(
        new_delegate_key_id=console_harness.standby_delegate_key_id,
        request_seed="pin-rebind",
    )
    r_dig = digest_text(record_digest("client.rebind", r_body))
    r_resp = r_resp.model_copy(update={"approval_request_digest": r_dig})

    a_resp, a_body = make_action_card_response(request_seed="pin-action")
    a_dig = digest_text(record_digest("action_intent", a_body))
    a_resp = a_resp.model_copy(update={"approval_request_digest": a_dig})

    cases = [
        (m_resp, "ROOT_MANDATE", m_body["audience"], None),
        (p_resp, "APPROVAL", NODE_PRIMARY, None),
        (e_resp, "POLICY_UPDATE", "ledger-sequencer", None),
        (r_resp, "POLICY_UPDATE", "ledger-sequencer", r_body["writer_fence"]),
        (a_resp, "APPROVAL", NODE_PRIMARY, None),
    ]

    for resp, expected_purpose, expected_audience, expected_fence in cases:
        card = verify_and_build_card(
            resp,
            expected_request_digest=resp.approval_request_digest,
            directory=console_harness.directory,
            current_epoch=10,
            cold_root_key_id=console_harness.cold_device.owner1_key_id,
            answering_node_id=NODE_PRIMARY,
            current_keyset=console_harness.cold_device.genesis.account(OWNER_PRIMARY).keyset,
        )
        ctx = build_signed_context(card=card, acct_ctx=acct_ctx)
        expected_pdigest = digest_text(record_digest(card.signed_record_type, card.signed_record))

        assert ctx["schema"] == "wwaa-poc/signed.context/1"
        assert ctx["protocol_id"] == "wwaa-poc"
        assert ctx["profile_version"] == "1"
        assert ctx["suite_id"] == SUITE_SLH_DSA_128S
        assert ctx["execution_domain_digest"] == acct_ctx.execution_domain_digest
        assert ctx["account_id"] == OWNER_PRIMARY
        assert ctx["policy_epoch"] == "1"
        assert ctx["authority_id"] == OWNER_PRIMARY
        assert ctx["purpose"] == expected_purpose
        assert ctx["audience"] == expected_audience
        assert ctx["operation_id"] == f"approval-{card.approval_request_digest[5:21]}"
        assert len(ctx["nonce"]) == 32
        assert ctx["validity_and_fence"] == {
            "not_before": "10",
            # The signature for a new key ends before the node may prepare another one.
            "expires_at": "239" if resp is e_resp else card.expires_at_epoch,
            "writer_fence": expected_fence,
        }
        assert ctx["keyset_commitment"] == acct_ctx.keyset_commitment
        assert ctx["payload_digest"] == expected_pdigest
