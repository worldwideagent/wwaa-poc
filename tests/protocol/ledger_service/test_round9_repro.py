"""Round 9 reproduction and regression tests (NLSEC-01, NLSEC-02, TMO-06, TMO-07, CR-LEDGER-R12-01)."""

from __future__ import annotations

from typing import Any

from wwaa_core.canonical import format_amount, parse_amount
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import validate
from wwaa_core.wwap.terms import pin
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import LedgerOpRequest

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
