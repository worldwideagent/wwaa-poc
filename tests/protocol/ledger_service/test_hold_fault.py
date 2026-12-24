"""``fault_authority_id`` on a signed disposition: who may be named, and what the replicas do with it."""

from __future__ import annotations

from typing import Any

import pytest
from wwaa_core.canonical import parse_amount
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import validate
from wwaa_ledger.evidence import build_equivocation_evidence
from wwaa_ledger.quorum import SigningProfile
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import LedgerOpRequest

from .conftest import SessionCryptoRig, register_account_mandate, sign_wwap_envelope
from .test_recheck2_money_repro import _assert_all_blocks_conserve_and_agree
from .test_recheck2_repro import _sign_bilateral_disposition
from .test_review1_auth_repro import _sign_obs_statement
from .test_round9_repro import _hold_terms

pytestmark = pytest.mark.ledger


def test_a_signed_disposition_names_only_the_payee(crypto_rig: SessionCryptoRig, golden: dict[str, Any]) -> None:
    """Sam pays, Alex is paid. Alex's lien makes Sam whole when both signed that Alex broke the contract."""
    figures = golden["rule_checks"]["proven_fault"]["whole_to_payer"]
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client, hooks = ledger.client, ledger.hooks_client
        assert hooks is not None
        terms, term_cid = _hold_terms(
            ledger.genesis,
            hold_id="hold-fault",
            amount=figures["principal"],
            max_hold_epochs=figures["time_limit"],
        )
        mandate = register_account_mandate(crypto_rig, ledger, operation_id="op-fault-mandate")
        freeze = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "case_id": "case-fault",
                "term_cid": term_cid,
                "hold_id": "hold-fault",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "alleged_rule": "poc:rule",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "held_amount": str(figures["principal"]),
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"case-fault")),
                "opened_at": "0",
            },
        )
        for operation_id, payload_type, payload, extra in (
            ("op-fault-open", "terms", terms, {"mandate_digest": mandate}),
            ("op-fault-freeze", "dispute.case_intent", freeze, {}),
        ):
            envelope = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="sam",
                payload_type=payload_type,
                payload=payload,
                operation_id=operation_id,
                **extra,
            )
            request = LedgerOpRequest(operation_id=operation_id, envelope=envelope, wait_ms=0)
            assert client.submit_ledger_op(request, idempotency_key=f"idem-{operation_id}").status == "FINAL"
        hooks.advance_clock(ClockAdvanceRequest(hours=figures["epoch"], reason="fault"), idempotency_key="clk-fault")
        before = client.get_ledger_hold("hold-fault")

        cost = figures["paid_by_lien"]

        def submit(operation_id: str, fault: str, highest: int = cost) -> Any:
            envelope = _sign_bilateral_disposition(
                crypto_rig,
                ledger.genesis,
                hold_id="hold-fault",
                term_cid=term_cid,
                held_amount=figures["principal"],
                release_amount=figures["principal"],
                payee_award=0,
                op_id=operation_id,
                case_id="case-fault",
                fault_authority_id=fault,
                max_fault_cost=highest,
            )
            request = LedgerOpRequest(operation_id=operation_id, envelope=envelope, wait_ms=0)
            return client.submit_ledger_op(request, idempotency_key=f"idem-{operation_id}")

        # The payer's fault has no effect on the money, so nobody may record it here.
        refused = submit("op-fault-payer", "sam")
        assert refused.status == "REJECTED" and ReasonCode.PRINCIPAL_MISMATCH in refused.reason_codes
        assert client.get_ledger_hold("hold-fault") == before

        # Both signed what the fault may cost Alex at most. One unit less than the real cost books nothing.
        too_low = submit("op-fault-too-low", "alex", cost - 1)
        assert too_low.status == "REJECTED" and too_low.reason_codes == [ReasonCode.BUDGET_EXCEEDED]
        assert too_low.fault_cost is None
        assert client.get_ledger_hold("hold-fault") == before
        # A node works the amount out from these three.
        assert parse_amount(before.reference_amount) == figures["payer_amount"]
        assert before.limit_epoch == before.funded_epoch == str(figures["time_limit"])

        booked = submit("op-fault-payee", "alex")
        assert (booked.status, booked.fault_cost) == ("FINAL", str(cost))
        # A node that lost the answer reads the same cost later.
        assert client.get_ledger_operation("op-fault-payee", account_id="alex").fault_cost == str(cost)
        closed = client.get_ledger_hold("hold-fault")
        assert (closed.state, closed.open_claims) == ("RELEASED", [])
        assert closed.bond_lien_released == str(figures["bond_release"])
        (entry,) = client.get_ledger_journal(op=LedgerOp.HOLD_DISPOSE).entries
        paid = {
            p["account_ref"]: parse_amount(p["amount"])
            for p in entry.transaction["postings"]
            if p["direction"] == "CREDIT"
        }
        assert (paid["spendable:sam"], paid["bond_free:alex"]) == (figures["payer_amount"], figures["bond_release"])
        assert "spendable:alex" not in paid
        # The finding is booked once, also when both parties sign it a second time.
        again = submit("op-fault-again", "alex", cost * 2)
        assert again.status == "REJECTED" and client.get_ledger_hold("hold-fault") == closed

        # For the same contract Alex has signed two statements that contradict each other. That is a
        # duty of its own with an agreed loss of its own. Alex's bond pays it to the destination that
        # its terms name, once, and Sam gets nothing on top of what the lien has paid.
        said = [
            _sign_obs_statement(
                crypto_rig, ledger.genesis, account_id="alex", subject_ref=term_cid, slot="poc:completion",
                kind="poc:completion", measurement_tag=tag, operation_id=f"op-said-{tag.decode()}",
            )
            for tag in (b"a", b"b", b"c")
        ]
        key = ledger.genesis.all_keys_for_account("alex")[said[0][1]["key_id"]]

        def report(first: int, second: int) -> Any:
            (one, sig_one, _), (two, sig_two, _) = said[first], said[second]
            evidence = build_equivocation_evidence(
                one, sig_one, two, sig_two, key, signing_profile=SigningProfile.TEST_128F
            )
            operation_id = f"op-report-{first}{second}"
            envelope = sign_wwap_envelope(
                crypto_rig, ledger.genesis, account_id="sam", payload_type="equivocation.evidence",
                payload={**evidence, "first_statement": one, "second_statement": two}, operation_id=operation_id,
            )
            request = LedgerOpRequest(operation_id=operation_id, envelope=envelope, wait_ms=0)
            answer = client.submit_ledger_op(request, idempotency_key=f"idem-{operation_id}")
            hooks.advance_clock(ClockAdvanceRequest(hours=1, reason="answer"), idempotency_key=f"clk-{operation_id}")
            return answer

        assert report(0, 1).status == "FINAL"
        for pair in ((0, 2), (1, 2)):
            refused = report(*pair)
            assert (refused.status, refused.reason_codes) == ("REJECTED", [ReasonCode.COORDINATE_ALREADY_SIGNED])
        (slash,) = client.get_ledger_journal(op=LedgerOp.BOND_SLASH).entries
        credited = {p["account_ref"] for p in slash.transaction["postings"] if p["direction"] == "CREDIT"}
        assert "commons:reserve" in credited and credited <= {"commons:reserve", "commons:collector"}
        # Every validator replays the block with the same result.
        _assert_all_blocks_conserve_and_agree(ledger)
