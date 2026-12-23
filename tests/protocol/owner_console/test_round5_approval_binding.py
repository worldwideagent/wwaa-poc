"""Round 5 regression tests: Finding 22 / Contract Amendment 9 approval_binding end to end.

Every cryptographic operation uses the real session-scoped cold-device daemon
(SLH-DSA-SHAKE-128s) and bootstrapped genesis record. No cryptography is mocked.
"""

from __future__ import annotations

import httpx
import pytest
from wwaa_core.canonical import dumps
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.errors import ReasonCode
from wwaa_core.types.signing import SignerResult
from wwaa_services.agent_node.border_contract import SyncASGITransport
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.owner_console import (
    AccountSigningContext,
    ConsoleProblemError,
    build_signed_context,
    verify_outcome_log,
)

from .conftest import (
    NODE_PRIMARY,
    OWNER_PRIMARY,
    OWNER_SECONDARY,
    PUBLIC_ORIGIN,
    ConsoleHarness,
    extract_csrf_and_code,
    make_action_card_response,
    make_epoch_bump_card_response,
    make_mandate_card_response,
    make_promotion_card_response,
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


def test_round5_end_to_end_all_three_cold_ops_signed_with_approval_binding(
    console_harness: ConsoleHarness,
) -> None:
    """SIGN_ROOT_MANDATE, SIGN_POLICY_UPDATE, and SIGN_APPROVAL all succeed end to end via console."""
    mandate_resp, mandate_body = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r5-e2e",
    )
    bump_resp, bump_body = make_epoch_bump_card_response(console_harness.cold_device.genesis)
    promo_resp, promo_body = make_promotion_card_response()
    action_resp, _action_intent = make_action_card_response()

    for resp in (mandate_resp, bump_resp, promo_resp, action_resp):
        console_harness.node1_backend.add_card(resp)

    before_count = _cold_owner_count(console_harness, OWNER_PRIMARY)

    with _http_client(console_harness) as client:
        for resp in (mandate_resp, bump_resp, promo_resp, action_resp):
            page = client.get(
                f"/approve/{resp.approval_request_digest}",
                params={"owner": OWNER_PRIMARY},
            )
            assert page.status_code == 200
            assert "script-src 'none'" in page.headers["content-security-policy"]
            csrf_token, approval_code = extract_csrf_and_code(page.text)

            post = client.post(
                f"/approve/{resp.approval_request_digest}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={
                    "csrf_token": csrf_token,
                    "decision": "approve",
                    "approval_code": approval_code,
                },
            )
            assert post.status_code == 200
            assert "APPROVED" in post.text

    assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_count + 4
    assert len(console_harness.node1_backend.submissions) == 4

    expected_types = [
        ("auth.mandate", mandate_body),
        ("auth.policy_update", bump_body),
        ("spine.owner_approval", promo_body),
        ("spine.owner_approval", None),
    ]
    for (_idem, sub), (exp_type, exp_body) in zip(
        console_harness.node1_backend.submissions,
        expected_types,
        strict=True,
    ):
        assert sub.outcome == "APPROVED"
        assert sub.signed_record_type == exp_type
        if exp_body is not None:
            assert sub.signed_record == exp_body
        assert sub.signature is not None
        assert pq_verify(
            SUITE_SLH_DSA_128S,
            console_harness.cold_device.owner1_public_key,
            dumps(sub.signature["ctx"]),
            bytes.fromhex(sub.signature["sig"]),
        )

    entries = verify_outcome_log(console_harness.config.audit_log_path)
    assert len(entries) == 4
    assert all(e.outcome == "APPROVED" for e in entries)


def test_round5_swapped_binding_payload_and_account_refused_by_cold_device(
    console_harness: ConsoleHarness,
) -> None:
    """A binding computed for one verified card/account is refused by the cold device on another payload."""
    card_a_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r5-swap-a",
        max_amount="50000000",
    )
    card_b_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r5-swap-b",
        max_amount="999000000",
    )
    console_harness.node1_backend.add_card(card_a_resp)
    console_harness.node1_backend.add_card(card_b_resp)

    card_a = console_harness.service.fetch_verified_card(
        card_a_resp.approval_request_digest,
        expected_owner=OWNER_PRIMARY,
    )
    card_b = console_harness.service.fetch_verified_card(
        card_b_resp.approval_request_digest,
        expected_owner=OWNER_PRIMARY,
    )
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
    )
    signed_ctx_b = build_signed_context(card=card_b, acct_ctx=acct_ctx)
    before_primary = _cold_owner_count(console_harness, OWNER_PRIMARY)
    before_secondary = _cold_owner_count(console_harness, OWNER_SECONDARY)

    # 1. Binding computed for Card A sent with Card B's payload -> refused APPROVAL_REQUIRED.
    code_swap_payload = "SWAP-PAY1"
    binding_a = build_approval_binding(
        approval_code=code_swap_payload,
        account_id=card_a.account_id,
        node_id=card_a.node_id,
        kind=card_a.kind,
        payload_digest=card_a.canonical_payload_digest,
    )
    res_payload_swap = console_harness.cold_device.client.sign_root_mandate(
        account_id=card_b.account_id,
        m=signed_ctx_b,
        payload=card_b.signed_record,
        approval_code=code_swap_payload,
        approval_binding=binding_a,
    )
    assert res_payload_swap.result is SignerResult.REFUSED
    assert res_payload_swap.code is ReasonCode.APPROVAL_REQUIRED
    assert res_payload_swap.signature is None

    # 2. Binding computed for OWNER_SECONDARY sent with OWNER_PRIMARY's card -> refused APPROVAL_REQUIRED.
    code_swap_acct = "SWAP-ACC2"
    binding_wrong_acct = build_approval_binding(
        approval_code=code_swap_acct,
        account_id=OWNER_SECONDARY,
        node_id=NODE_PRIMARY,
        kind=card_b.kind,
        payload_digest=card_b.canonical_payload_digest,
    )
    res_acct_swap = console_harness.cold_device.client.sign_root_mandate(
        account_id=card_b.account_id,
        m=signed_ctx_b,
        payload=card_b.signed_record,
        approval_code=code_swap_acct,
        approval_binding=binding_wrong_acct,
    )
    assert res_acct_swap.result is SignerResult.REFUSED
    assert res_acct_swap.code is ReasonCode.APPROVAL_REQUIRED
    assert res_acct_swap.signature is None

    # 3. Swapped binding passed through approve_request is also refused by the cold device.
    code_swap_svc = "SWAP-SVC3"
    binding_a_svc = build_approval_binding(
        approval_code=code_swap_svc,
        account_id=card_a.account_id,
        node_id=card_a.node_id,
        kind=card_a.kind,
        payload_digest=card_a.canonical_payload_digest,
    )
    with pytest.raises(ConsoleProblemError) as exc_info:
        console_harness.service.approve_request(
            approval_request_digest=card_b.approval_request_digest,
            approval_code=code_swap_svc,
            verified_card=card_b,
            approval_binding=binding_a_svc,
        )
    assert exc_info.value.status == 403
    assert ReasonCode.APPROVAL_REQUIRED in exc_info.value.reason_codes

    assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_primary
    assert _cold_owner_count(console_harness, OWNER_SECONDARY) == before_secondary


def test_round5_reused_code_refused_by_console_and_by_cold_device_when_bypassed(
    console_harness: ConsoleHarness,
) -> None:
    """Reusing an approval code is refused by console AND, when console check is bypassed, by cold device."""
    resp1, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r5-reuse-1",
    )
    resp2, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r5-reuse-2",
    )
    console_harness.node1_backend.add_card(resp1)
    console_harness.node1_backend.add_card(resp2)
    before_count = _cold_owner_count(console_harness, OWNER_PRIMARY)

    with _http_client(console_harness) as client:
        # 1. First approval succeeds end to end and consumes code1 at both console and cold device.
        p1 = client.get(f"/approve/{resp1.approval_request_digest}", params={"owner": OWNER_PRIMARY})
        assert p1.status_code == 200
        csrf1, code1 = extract_csrf_and_code(p1.text)
        r1 = client.post(
            f"/approve/{resp1.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf1, "decision": "approve", "approval_code": code1},
        )
        assert r1.status_code == 200
        assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_count + 1

        # 2. Second use of code1 on resp2 via console HTTP is refused by SessionSecurityStore.
        p2 = client.get(f"/approve/{resp2.approval_request_digest}", params={"owner": OWNER_PRIMARY})
        assert p2.status_code == 200
        csrf2, _code2 = extract_csrf_and_code(p2.text)
        r2_console = client.post(
            f"/approve/{resp2.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf2, "decision": "approve", "approval_code": code1},
        )
        assert r2_console.status_code == 403
        assert ReasonCode.APPROVAL_REQUIRED.value in r2_console.json()["reason_codes"]
        assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_count + 1

    # 3. Bypass console SessionSecurityStore and call approve_request directly with reused code1:
    #    the cold device itself refuses the reused code with ReasonCode.APPROVAL_REQUIRED.
    card2 = console_harness.service.fetch_verified_card(
        resp2.approval_request_digest,
        expected_owner=OWNER_PRIMARY,
    )
    with pytest.raises(ConsoleProblemError) as exc_info:
        console_harness.service.approve_request(
            approval_request_digest=card2.approval_request_digest,
            approval_code=code1,
            verified_card=card2,
        )
    assert exc_info.value.status == 403
    assert ReasonCode.APPROVAL_REQUIRED in exc_info.value.reason_codes
    assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before_count + 1
