"""Round 4 regression tests: fail-closed required arguments, scoped page fetches, and decline safety.

Every cryptographic operation uses the real session-scoped cold-device daemon
(SLH-DSA-SHAKE-128s) and bootstrapped genesis record. No cryptography is mocked.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from wwaa_core.errors import ReasonCode
from wwaa_services.agent_node.border_contract import SyncASGITransport
from wwaa_services.agent_node.mesh_contract import (
    ApprovalRequestCardResponse,
    OwnerClient,
    create_owner_app,
)
from wwaa_services.ledger_node.contract import SequencerClient, create_sequencer_app
from wwaa_services.owner_console import (
    CLOCK_UNAVAILABLE,
    CardVerificationError,
    ConsoleProblemError,
    OutcomeAuditLog,
    OwnerConsoleService,
    SessionSecurityStore,
    create_app,
    verify_and_build_card,
)

from .conftest import (
    NODE_PRIMARY,
    NODE_SECONDARY,
    OWNER_PRIMARY,
    OWNER_SECONDARY,
    PUBLIC_ORIGIN,
    ConsoleHarness,
    FakeOwnerBackend,
    FakeSequencerBackend,
    extract_csrf_and_code,
    make_mandate_card_response,
    make_rebind_card_response,
)


class _CountingOwnerBackend(FakeOwnerBackend):
    """Owner backend double that counts how many times GET approval-request was called."""

    def __init__(self, *, node_id: str, account_id: str | None) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self.fetch_calls = 0

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        self.fetch_calls += 1
        return super().get_approval_request(approval_request_digest)


class _ForbiddenColdClient:
    """Stand-in cold-device client that fails immediately if any method is ever invoked."""

    def __getattr__(self, name: str) -> Any:
        def _fail(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError(f"decline path must never invoke cold device ({name})")

        return _fail


def _cold_owner_count(harness: ConsoleHarness, owner: str) -> int:
    stats = harness.cold_device.client.get_stats(account_id=owner)
    assert stats.ok and stats.stats is not None
    return int(stats.stats["signatures_by_owner"].get(owner, 0))


def _build_console(
    console_harness: ConsoleHarness,
    *,
    tmp_path: Any,
    owner_backends: dict[str, Any],
    cold_client: Any | None = None,
) -> tuple[Any, OwnerConsoleService, OutcomeAuditLog, list[OwnerClient], SequencerClient]:
    audit_log = OutcomeAuditLog(tmp_path / "outcomes.jsonl")
    seq_bk = FakeSequencerBackend(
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
        cold_client=cold_client if cold_client is not None else console_harness.cold_device.client,
        owner_clients=clients,
        sequencer_client=seq_client,
    )
    app = create_app(svc, security_store=SessionSecurityStore())
    return app, svc, audit_log, list(clients.values()), seq_client


# ---------------------------------------------------------------------------
# Round 4 Item 1: approve_request requires a verified card (never re-fetches)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_round4_item1_approve_request_without_card_refused_and_never_signs(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Calling approve_request without a verified card must raise TypeError or refuse, never sign."""
    mandate_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r4-item1",
    )
    backend = _CountingOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    backend.add_card(mandate_resp)
    _app, svc, _log, clients, seq_client = _build_console(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: backend},
    )
    before = _cold_owner_count(console_harness, OWNER_PRIMARY)
    try:
        with pytest.raises((TypeError, ConsoleProblemError)):
            svc.approve_request(  # type: ignore[call-arg]
                approval_request_digest=mandate_resp.approval_request_digest,
                approval_code="AAAA-BBBB",
            )
        assert backend.fetch_calls == 0
        assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
def test_round4_item1_approve_request_none_card_refused_and_never_signs(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Passing verified_card=None explicitly must raise TypeError or refuse, never sign."""
    mandate_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r4-item1-none",
    )
    backend = _CountingOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    backend.add_card(mandate_resp)
    _app, svc, _log, clients, seq_client = _build_console(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: backend},
    )
    before = _cold_owner_count(console_harness, OWNER_PRIMARY)
    try:
        with pytest.raises((TypeError, ConsoleProblemError)):
            svc.approve_request(
                approval_request_digest=mandate_resp.approval_request_digest,
                approval_code="AAAA-BBBB",
                verified_card=None,  # type: ignore[arg-type]
            )
        assert backend.fetch_calls == 0
        assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before
    finally:
        for c in clients:
            c.close()
        seq_client.close()


# ---------------------------------------------------------------------------
# Round 4 Item 2: verify_and_build_card defaults must not switch off checks
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_round4_item2_verify_and_build_card_requires_answering_node_id(
    console_harness: ConsoleHarness,
) -> None:
    """Omitting answering_node_id or passing None must fail rather than skipping the node check."""
    mandate_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r4-item2-node",
    )
    with pytest.raises(TypeError):
        verify_and_build_card(  # type: ignore[call-arg]
            mandate_resp,
            expected_request_digest=mandate_resp.approval_request_digest,
            directory=console_harness.directory,
            current_epoch=10,
            cold_root_key_id=console_harness.cold_device.owner1_key_id,
        )
    with pytest.raises(TypeError):
        verify_and_build_card(
            mandate_resp,
            expected_request_digest=mandate_resp.approval_request_digest,
            directory=console_harness.directory,
            current_epoch=10,
            cold_root_key_id=console_harness.cold_device.owner1_key_id,
            answering_node_id=None,  # type: ignore[arg-type]
        )


@pytest.mark.unit
def test_round4_item2_verify_and_build_card_requires_cold_root_key_id(
    console_harness: ConsoleHarness,
) -> None:
    """Omitting cold_root_key_id must fail; a mandate issuer_key_id mismatch must be refused."""
    mandate_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r4-item2-cold",
    )
    with pytest.raises(TypeError):
        verify_and_build_card(  # type: ignore[call-arg]
            mandate_resp,
            expected_request_digest=mandate_resp.approval_request_digest,
            directory=console_harness.directory,
            current_epoch=10,
            answering_node_id=NODE_PRIMARY,
        )
    with pytest.raises(TypeError):
        verify_and_build_card(
            mandate_resp,
            expected_request_digest=mandate_resp.approval_request_digest,
            directory=console_harness.directory,
            current_epoch=10,
            cold_root_key_id=None,  # type: ignore[arg-type]
            answering_node_id=NODE_PRIMARY,
        )
    # Mandate claiming a foreign issuer_key_id must be refused against the owner's cold root.
    wrong_issuer_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner2_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r4-item2-wrong-issuer",
    )
    with pytest.raises(CardVerificationError) as exc_info:
        verify_and_build_card(
            wrong_issuer_resp,
            expected_request_digest=wrong_issuer_resp.approval_request_digest,
            directory=console_harness.directory,
            current_epoch=10,
            cold_root_key_id=console_harness.cold_device.owner1_key_id,
            answering_node_id=NODE_PRIMARY,
        )
    assert exc_info.value.reason_code is ReasonCode.KEY_NOT_IN_KEYSET


@pytest.mark.unit
def test_round4_item2_verify_and_build_card_rejects_bare_none_current_epoch(
    console_harness: ConsoleHarness,
) -> None:
    """Passing current_epoch=None directly must be rejected; CLOCK_UNAVAILABLE is the explicit sentinel."""
    mandate_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r4-item2-epoch",
    )
    with pytest.raises(TypeError):
        verify_and_build_card(
            mandate_resp,
            expected_request_digest=mandate_resp.approval_request_digest,
            directory=console_harness.directory,
            current_epoch=None,  # type: ignore[arg-type]
            cold_root_key_id=console_harness.cold_device.owner1_key_id,
            answering_node_id=NODE_PRIMARY,
        )
    # Explicit named sentinel produces a fail-closed read-only card with can_approve=False.
    card = verify_and_build_card(
        mandate_resp,
        expected_request_digest=mandate_resp.approval_request_digest,
        directory=console_harness.directory,
        current_epoch=CLOCK_UNAVAILABLE,
        cold_root_key_id=console_harness.cold_device.owner1_key_id,
        answering_node_id=NODE_PRIMARY,
    )
    assert card.clock_unavailable is True
    assert card.can_approve is False
    assert card.current_epoch is None


# ---------------------------------------------------------------------------
# Round 4 Item 3: owner-scoped page path & unscoped foreign-node refusal
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_round4_item3_pages_use_owner_scoped_fetch_without_contacting_foreign_node(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Inbox link and approval page with owner scope must never contact a foreign owner's node."""
    sec_policy_root = console_harness.cold_device.genesis.account(OWNER_SECONDARY).active_policy_root
    assert sec_policy_root is not None
    genuine_resp, _ = make_mandate_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_SECONDARY,
        cold_key_id=console_harness.cold_device.owner2_key_id,
        policy_digest=sec_policy_root,
        mandate_id="mandate-r4-owner2-page",
    )
    node1_bk = _CountingOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node2_bk = _CountingOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    node2_bk.add_card(genuine_resp)

    app, svc, _log, clients, seq_client = _build_console(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: node1_bk, NODE_SECONDARY: node2_bk},
    )
    svc.register_pending_digest(genuine_resp.approval_request_digest, NODE_SECONDARY)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            inbox = client.get("/inbox", params={"owner": OWNER_SECONDARY})
            assert inbox.status_code == 200
            expected_href = f"/approve/{genuine_resp.approval_request_digest}?owner={OWNER_SECONDARY}"
            assert expected_href in inbox.text
            assert node1_bk.fetch_calls == 0

            # Clear cached hint so GET /approve/{digest}?owner=... must rely strictly on owner scope.
            svc._known_digests.clear()
            page = client.get(
                f"/approve/{genuine_resp.approval_request_digest}",
                params={"owner": OWNER_SECONDARY},
            )
            assert page.status_code == 200
            assert node1_bk.fetch_calls == 0
            assert "mandate-r4-owner2-page" in page.text

            # Clear cached hint again so POST /approve/{digest} uses the session challenge's owner scope.
            svc._known_digests.clear()
            csrf_token, _code = extract_csrf_and_code(page.text)
            post_res = client.post(
                f"/approve/{genuine_resp.approval_request_digest}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={"csrf_token": csrf_token, "decision": "decline"},
            )
            assert post_res.status_code == 200
            assert node1_bk.fetch_calls == 0
    finally:
        for c in clients:
            c.close()
        seq_client.close()


@pytest.mark.unit
def test_round4_item3_unscoped_fetch_refuses_foreign_node_answering_first(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Even on the unscoped fetch_verified_card(digest) path, a foreign node answering first is refused."""
    spoof_resp, _ = make_rebind_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_SECONDARY,
        new_delegate_key_id=console_harness.primary_delegate_key_id,
    )
    # NODE_PRIMARY sorts before NODE_SECONDARY and answers first for OWNER_SECONDARY's request.
    node1_bk = _CountingOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node2_bk = _CountingOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    node1_bk.add_card(spoof_resp)

    _app, svc, _log, clients, seq_client = _build_console(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: node1_bk, NODE_SECONDARY: node2_bk},
    )
    try:
        with pytest.raises(ConsoleProblemError) as exc_info:
            svc.fetch_verified_card(spoof_resp.approval_request_digest)
        assert exc_info.value.status == 403
        assert ReasonCode.PRINCIPAL_MISMATCH in exc_info.value.reason_codes
        assert node1_bk.fetch_calls == 1
    finally:
        for c in clients:
            c.close()
        seq_client.close()


# ---------------------------------------------------------------------------
# Round 4 Item 4: decline_request never reaches the cold device
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_round4_item4_decline_request_never_reaches_cold_device(
    tmp_path: Any,
    console_harness: ConsoleHarness,
) -> None:
    """Both direct decline_request and POST decision=decline never touch the cold device client."""
    mandate_direct, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r4-decline-direct",
    )
    mandate_http, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r4-decline-http",
    )
    backend = _CountingOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    backend.add_card(mandate_direct)
    backend.add_card(mandate_http)

    before_count = _cold_owner_count(console_harness, OWNER_PRIMARY)
    app, svc, _log, clients, seq_client = _build_console(
        console_harness,
        tmp_path=tmp_path,
        owner_backends={NODE_PRIMARY: backend},
        cold_client=_ForbiddenColdClient(),
    )
    try:
        # 1. Direct service call with a cold client that fails on any attribute access.
        res_direct = svc.decline_request(
            approval_request_digest=mandate_direct.approval_request_digest,
        )
        assert res_direct.outcome == "REJECTED"
        assert res_direct.cold_root_key_id is None
        assert res_direct.signature_len is None

        # 2. Full HTTP GET + POST decline with the same no-touch cold client.
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            page = client.get(f"/approve/{mandate_http.approval_request_digest}")
            assert page.status_code == 200
            csrf_token, _code = extract_csrf_and_code(page.text)
            res_http = client.post(
                f"/approve/{mandate_http.approval_request_digest}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={"csrf_token": csrf_token, "decision": "decline"},
            )
            assert res_http.status_code == 200
            assert "REJECTED" in res_http.text

        assert len(backend.submissions) == 2
        assert all(sub.outcome == "REJECTED" for _idem, sub in backend.submissions)
        assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_count
    finally:
        for c in clients:
            c.close()
        seq_client.close()
