"""End-to-end approval flows with real SLH-DSA-128s cold-device signatures."""

from __future__ import annotations

import httpx
import pytest
from wwaa_core.canonical import dumps
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import ReasonCode
from wwaa_services.agent_node.api_contract import PROBLEM_MEDIA_TYPE
from wwaa_services.agent_node.border_contract import SyncASGITransport
from wwaa_services.owner_console import verify_outcome_log

from .conftest import (
    NODE_PRIMARY,
    OWNER_PRIMARY,
    PUBLIC_ORIGIN,
    TERM_CID_SAMPLE,
    WRITER_FENCE_DIGEST,
    ConsoleHarness,
    collect_cold_secrets,
    extract_csrf_and_code,
    make_action_card_response,
    make_epoch_bump_card_response,
    make_mandate_card_response,
    make_promotion_card_response,
    make_rebind_card_response,
)

pytestmark = pytest.mark.crypto


def _http_client(harness: ConsoleHarness) -> httpx.Client:
    return httpx.Client(
        base_url=PUBLIC_ORIGIN,
        transport=SyncASGITransport(harness.app),
    )


def _cold_owner_count(harness: ConsoleHarness, owner: str) -> int:
    stats = harness.cold_device.client.get_stats(account_id=owner)
    assert stats.ok and stats.stats is not None
    return int(stats.stats["signatures_by_owner"].get(owner, 0))


def test_mandate_issue_end_to_end_verifies_with_crypto_pq_public(
    console_harness: ConsoleHarness,
) -> None:
    """Full mandate-issue flow: render card -> type code -> cold 128s sign -> node delivery -> verify."""
    card_resp, canonical_mandate = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        max_amount="600000000",
        fee_amount="1000000",
        per_action_limits=[
            {
                "action_kind": "PAY_HOLD",
                "asset_id": FIXTURE_ASSET_ID,
                "max_amount": "500402792",
            }
        ],
        expires_at="168",
        window_epochs="168",
        request_seed="e2e-mandate-1",
    )
    console_harness.node1_backend.add_card(card_resp)
    console_harness.service.register_pending_digest(card_resp.approval_request_digest, NODE_PRIMARY)
    before_count = _cold_owner_count(console_harness, OWNER_PRIMARY)

    with _http_client(console_harness) as client:
        # Inbox lists the pending mandate for the owner.
        inbox = client.get("/inbox", params={"owner": OWNER_PRIMARY})
        assert inbox.status_code == 200
        assert card_resp.approval_request_digest in inbox.text
        assert "Issue Root Mandate" in inbox.text

        # GET approval card page.
        page = client.get(f"/approve/{card_resp.approval_request_digest}")
        assert page.status_code == 200
        html = page.text

        # Verify required typed fields are rendered without rounding.
        assert "MANDATE_ISSUE" in html
        assert OWNER_PRIMARY in html
        assert NODE_PRIMARY in html
        assert console_harness.cold_device.owner1_key_id in html
        assert "DISCOVER" in html and "QUOTE_ACCEPT" in html and "PAY_HOLD" in html
        assert "AI_TRAINING" in html and "REDISTRIBUTE" in html
        assert "600.000000" in html
        assert "600000000" in html
        assert "500.402792" in html
        assert "Per-action cap (PAY_HOLD)" in html
        assert FIXTURE_ASSET_ID in html
        assert "exponent=<bdi>6</bdi>" in html
        assert "Epoch <code><bdi>168</bdi></code>" in html
        assert "158" in html  # 168 - 10 hours remaining
        assert "Approve &amp; Sign with Cold Root" in html
        assert "Decline Request" in html

        csrf_token, approval_code = extract_csrf_and_code(html)

        # POST approval with same-origin Origin, valid CSRF token, and typed-back code.
        res = client.post(
            f"/approve/{card_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={
                "csrf_token": csrf_token,
                "decision": "approve",
                "approval_code": approval_code,
            },
        )
        assert res.status_code == 200
        result_html = res.text

        expected_sig_len = SIG_SUITES[SUITE_SLH_DSA_128S].signature_len
        assert "APPROVED" in result_html
        assert card_resp.canonical_payload_digest in result_html
        assert f"{expected_sig_len}" in result_html
        assert console_harness.cold_device.owner1_key_id in result_html

        # Already-resolved request cannot be approved again.
        replay = client.post(
            f"/approve/{card_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={
                "csrf_token": csrf_token,
                "decision": "approve",
                "approval_code": approval_code,
            },
        )
        assert replay.status_code == 409
        assert replay.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)

    # Cold-device signature counter incremented exactly once.
    after_count = _cold_owner_count(console_harness, OWNER_PRIMARY)
    assert after_count == before_count + 1
    assert f"<dd><bdi>{after_count}</bdi></dd>" in result_html

    # Verify the signed result delivered to the node with wwaa_core.crypto_pq.public.
    assert len(console_harness.node1_backend.submissions) == 1
    _idem, sub = console_harness.node1_backend.submissions[0]
    assert sub.outcome == "APPROVED"
    assert sub.signed_record_type == "auth.mandate"
    assert sub.signed_record == canonical_mandate
    assert sub.signature is not None
    assert sub.signature["alg"] == SUITE_SLH_DSA_128S
    assert sub.signature["key_id"] == console_harness.cold_device.owner1_key_id

    sig_bytes = bytes.fromhex(sub.signature["sig"])
    assert len(sig_bytes) == expected_sig_len
    preimage = dumps(sub.signature["ctx"])
    assert pq_verify(
        SUITE_SLH_DSA_128S,
        console_harness.cold_device.owner1_public_key,
        preimage,
        sig_bytes,
    )
    # Wrong owner key and tampered signature must fail verification.
    assert not pq_verify(
        SUITE_SLH_DSA_128S,
        console_harness.cold_device.owner2_public_key,
        preimage,
        sig_bytes,
    )
    tampered = bytearray(sig_bytes)
    tampered[0] ^= 0xFF
    assert not pq_verify(
        SUITE_SLH_DSA_128S,
        console_harness.cold_device.owner1_public_key,
        preimage,
        bytes(tampered),
    )

    # Append-only outcome log records the decision with zero secret material or raw code.
    entries = verify_outcome_log(console_harness.config.audit_log_path)
    assert len(entries) == 1
    assert entries[0].outcome == "APPROVED"
    assert entries[0].signature_len == expected_sig_len
    assert entries[0].cold_owner_sig_count == after_count

    raw_log = console_harness.config.audit_log_path.read_bytes()
    assert approval_code.encode("ascii") not in raw_log
    assert csrf_token.encode("ascii") not in raw_log
    for raw_sk, hex_sk in collect_cold_secrets(console_harness.cold_device.keys_dir):
        assert raw_sk not in raw_log
        assert hex_sk.encode("ascii") not in raw_log


def test_promotion_and_epoch_bump_flows_verify_signatures(
    console_harness: ConsoleHarness,
) -> None:
    """PROMOTION_APPROVAL and EPOCH_BUMP render typed fields, sign with cold root, and verify."""
    promo_resp, promo_payload = make_promotion_card_response(request_seed="e2e-promo-1")
    bump_resp, bump_payload = make_epoch_bump_card_response(
        new_delegate_key_id=console_harness.standby_delegate_key_id,
        request_seed="e2e-bump-1",
    )
    console_harness.node1_backend.add_card(promo_resp)
    console_harness.node1_backend.add_card(bump_resp)

    with _http_client(console_harness) as client:
        # 1. SPINE Procedures promotion approval (only verified subject_digest rendered).
        p_page = client.get(f"/approve/{promo_resp.approval_request_digest}")
        assert p_page.status_code == 200
        assert "PROMOTION_APPROVAL" in p_page.text
        assert promo_payload["subject_digest"] in p_page.text
        p_csrf, p_code = extract_csrf_and_code(p_page.text)

        p_res = client.post(
            f"/approve/{promo_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": p_csrf, "decision": "approve", "approval_code": p_code},
        )
        assert p_res.status_code == 200
        assert "APPROVED" in p_res.text

        # 2. Policy epoch bump shows old/new epoch and verified policy fields, signs, and submits to ledger + node.
        b_page = client.get(f"/approve/{bump_resp.approval_request_digest}")
        assert b_page.status_code == 200
        assert "EPOCH_BUMP" in b_page.text
        assert "Old policy epoch" in b_page.text
        assert "New policy epoch" in b_page.text
        assert console_harness.primary_delegate_key_id in b_page.text
        assert bump_payload["keyset_commitment"] in b_page.text
        b_csrf, b_code = extract_csrf_and_code(b_page.text)

        b_res = client.post(
            f"/approve/{bump_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": b_csrf, "decision": "approve", "approval_code": b_code},
        )
        assert b_res.status_code == 200
        assert "APPROVED" in b_res.text
        assert "FINAL" in b_res.text

    # Verify both delivered signatures with crypto_pq.public.
    assert len(console_harness.node1_backend.submissions) == 2
    sub_promo = console_harness.node1_backend.submissions[0][1]
    assert sub_promo.signed_record_type == "spine.owner_approval"
    assert sub_promo.signed_record == promo_payload
    assert sub_promo.signature is not None
    assert pq_verify(
        SUITE_SLH_DSA_128S,
        console_harness.cold_device.owner1_public_key,
        dumps(sub_promo.signature["ctx"]),
        bytes.fromhex(sub_promo.signature["sig"]),
    )

    sub_bump = console_harness.node1_backend.submissions[1][1]
    assert sub_bump.signed_record_type == "auth.policy_update"
    assert sub_bump.signed_record == bump_payload
    assert sub_bump.signature is not None
    assert pq_verify(
        SUITE_SLH_DSA_128S,
        console_harness.cold_device.owner1_public_key,
        dumps(sub_bump.signature["ctx"]),
        bytes.fromhex(sub_bump.signature["sig"]),
    )
    assert len(console_harness.sequencer_backend.policy_updates) == 1
    assert console_harness.sequencer_backend.account_epochs[OWNER_PRIMARY] == "2"


def test_decline_client_rebind_never_invokes_cold_device_and_logs_rejection(
    console_harness: ConsoleHarness,
) -> None:
    """Declining is prominent, never touches the cold device, notifies the node, and records outcome."""
    rebind_resp, _rebind = make_rebind_card_response(
        new_delegate_key_id=console_harness.standby_delegate_key_id,
        request_seed="decline-rebind-1",
    )
    console_harness.node1_backend.add_card(rebind_resp)
    before_count = _cold_owner_count(console_harness, OWNER_PRIMARY)

    with _http_client(console_harness) as client:
        page = client.get(f"/approve/{rebind_resp.approval_request_digest}")
        assert page.status_code == 200
        assert "CLIENT_REBIND" in page.text
        assert WRITER_FENCE_DIGEST in page.text
        assert console_harness.standby_delegate_key_id in page.text
        csrf_token, _code = extract_csrf_and_code(page.text)

        res = client.post(
            f"/approve/{rebind_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf_token, "decision": "decline"},
        )
        assert res.status_code == 200
        assert "REJECTED" in res.text
        assert "cold device was not invoked" in res.text

    assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_count
    assert len(console_harness.node1_backend.submissions) == 1
    assert console_harness.node1_backend.submissions[0][1].outcome == "REJECTED"
    entries = verify_outcome_log(console_harness.config.audit_log_path)
    assert entries[-1].outcome == "REJECTED"


def test_action_approval_card_renders_terms_id_and_exact_amount(
    console_harness: ConsoleHarness,
) -> None:
    """ACTION_APPROVAL card displays term_cid and exact all-in amount without rounding."""
    action_resp, _intent = make_action_card_response(request_seed="action-render-1")
    console_harness.node1_backend.add_card(action_resp)

    with _http_client(console_harness) as client:
        page = client.get(f"/approve/{action_resp.approval_request_digest}")
        assert page.status_code == 200
        assert "ACTION_APPROVAL" in page.text
        assert TERM_CID_SAMPLE in page.text
        assert "500.402792" in page.text
        assert "500402792" in page.text
        assert "PAY_HOLD" in page.text


def test_expired_request_cannot_be_approved(console_harness: ConsoleHarness) -> None:
    """An expired approval request shows EXPIRED with no approve form and refuses POST."""
    card_resp, _mandate = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        expires_at="15",
        request_seed="expired-mandate-1",
    )
    console_harness.node1_backend.add_card(card_resp)
    before_count = _cold_owner_count(console_harness, OWNER_PRIMARY)

    with _http_client(console_harness) as client:
        # First GET at logical epoch 10 (still valid) to obtain CSRF + code.
        valid_page = client.get(f"/approve/{card_resp.approval_request_digest}")
        assert valid_page.status_code == 200
        csrf_token, approval_code = extract_csrf_and_code(valid_page.text)

        # Advance logical clock past expires_at (15 -> 20).
        console_harness.sequencer_backend.current_epoch = 20
        console_harness.sequencer_backend.observed_epoch = 20

        expired_page = client.get(f"/approve/{card_resp.approval_request_digest}")
        assert expired_page.status_code == 200
        assert "EXPIRED" in expired_page.text
        assert 'name="approval_code"' not in expired_page.text

        # Attempting POST with the previously-issued code must fail closed without calling cold device.
        post_res = client.post(
            f"/approve/{card_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={
                "csrf_token": csrf_token,
                "decision": "approve",
                "approval_code": approval_code,
            },
        )
        assert post_res.status_code == 409
        assert post_res.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        body = post_res.json()
        assert ReasonCode.VALIDITY_EXPIRED.value in body["reason_codes"]

    assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_count
    assert not console_harness.node1_backend.submissions


def test_stale_ledger_watermark_fails_closed(console_harness: ConsoleHarness) -> None:
    """When attested ledger status exceeds max_status_age, approval fails closed with 503."""
    card_resp, _mandate = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        expires_at="200",
        request_seed="stale-watermark-1",
    )
    console_harness.node1_backend.add_card(card_resp)
    before_count = _cold_owner_count(console_harness, OWNER_PRIMARY)

    with _http_client(console_harness) as client:
        page = client.get(f"/approve/{card_resp.approval_request_digest}")
        assert page.status_code == 200
        csrf_token, approval_code = extract_csrf_and_code(page.text)

        # Make attested watermark stale (current=100, observed=10, max_age=24).
        console_harness.sequencer_backend.current_epoch = 100
        console_harness.sequencer_backend.observed_epoch = 10

        res = client.post(
            f"/approve/{card_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={
                "csrf_token": csrf_token,
                "decision": "approve",
                "approval_code": approval_code,
            },
        )
        assert res.status_code == 503
        assert res.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        assert ReasonCode.STATUS_WATERMARK_STALE.value in res.json()["reason_codes"]

    assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_count
