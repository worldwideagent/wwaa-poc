"""Publisher registrations, two-party checkout and single-use royalty settlement."""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from wwaa_core.dst import digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_ledger.quorum import SigningProfile
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import LedgerClientError, LedgerEvidenceItem, LedgerOpRequest
from wwaa_services.ledger_node.rights import build_allocation, build_catalogue, build_use
from wwaa_services.ledger_node.sequencer.translation import ReplicaMetadata

from .conftest import SessionCryptoRig, register_account_mandate, sign_wwap_envelope
from .test_review1_state_quorum_repro import _single_hold_terms
from .test_ruling19_evidence_repro import (
    _assert_replicas_conserve,
    _make_obs_statement,
    _sign_obs_block,
    _unsigned_hold_settle_env,
)


def _digest(kind: str, body: dict[str, Any]) -> str:
    return digest_text(record_digest(kind, body))


def test_act2_registered_use_and_one_block_split(crypto_rig: SessionCryptoRig, golden: dict[str, Any]) -> None:
    """Exercise the deployed unsigned settlement path with real delegate signatures."""
    g = golden["act2"]
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        genesis = ledger.genesis
        seq = ledger._sequencer
        assert seq is not None
        module, = genesis.seeded_procedures_for_account("maya")
        ref = genesis.initial_acceptances[0].royalty_policy_ref
        catalogue = build_catalogue(
            authority_id="maya",
            license_id="lic-1",
            resource_digest=module.procedure_digest,
            bom_revision_digest=module.bom_revision_digest,
            asset_id=genesis.ledger.asset_id,
            exponent=genesis.ledger.exponent,
            fee_split=[dict(row) for row in ref["fee_split"]],
            pool_account_id=ref["pool_account_id"],
            pool_split=[dict(row) for row in ref["pool_split"]],
        )
        policy = catalogue["royalty_policy"]
        policy_id = _digest("royalty_policy", policy)

        def submit(
            op: str, kind: str, body: dict[str, Any], *,
            account: str = "maya", mandate: str | None = None, refuse: ReasonCode | None = None,
        ) -> None:
            envelope = sign_wwap_envelope(
                crypto_rig, genesis, account_id=account, payload_type=kind, payload=body,
                operation_id=op, mandate_digest=mandate,
            )
            before = seq._meta.state_digest()
            head = client.get_latest_checkpoint().body_digest
            response = client.submit_ledger_op(
                LedgerOpRequest(operation_id=op, envelope=envelope, wait_ms=0), idempotency_key=op
            )
            if refuse:
                assert response.status == "REJECTED" and response.reason_codes == [refuse]
                assert seq._meta.state_digest() == before
                assert client.get_latest_checkpoint().body_digest == head
                return
            assert response.status == "FINAL" and response.checkpoint_seq is not None
            if kind != "terms":
                assert response.tx_id is None
                public = client.get_rights_record(_digest(kind, body))
                assert (public.record_type, public.body) == (kind, body)
                assert (public.account_id, public.key_id) == (account, envelope["att"][0]["key_id"])

        before = client.get_ledger_journal(limit=200)
        with pytest.raises(LedgerClientError) as missing:
            client.get_rights_record(policy_id)
        assert missing.value.status_code == 404
        submit("grant", "rights.grant", catalogue["rights.grant"])
        submit("licence", "rights.license", catalogue["rights.license"])
        submit("wrong-publisher", "royalty_policy", policy, account="alex", refuse=ReasonCode.PRINCIPAL_MISMATCH)
        swapped = {**policy, "pool_split": list(reversed(policy["pool_split"]))}
        submit("unaccepted", "royalty_policy", swapped, refuse=ReasonCode.GRANT_RESTRICTED)
        unscoped = {k: v for k, v in policy.items() if k not in {"asset_id", "exponent"}}
        submit("downgrade", "royalty_policy", unscoped, refuse=ReasonCode.PAYLOAD_DIGEST_MISMATCH)
        submit("publish", "royalty_policy", policy)
        assert client.get_ledger_journal(limit=200) == before

        mandate = register_account_mandate(crypto_rig, ledger, max_amount=600_000_000)
        dependency = {
            "license_digest": policy["license_digest"],
            "royalty_policy_digest": policy_id,
            "bom_revision_digest": module.bom_revision_digest,
            "fee": str(g["fee"]),
            "payer_account_id": "sam",
        }
        terms, cid = _single_hold_terms(
            genesis, hold_id="licensed-line", amount=g["principal"], max_hold_epochs=g["time_limit"],
            default_action="settle", rights_dependencies=[dependency],
        )
        for field, value, reason in (
            ("fee", "9999999", ReasonCode.TERM_CID_MISMATCH),
            ("payer_account_id", "alex", ReasonCode.PRINCIPAL_MISMATCH),
            ("license_digest", policy_id, ReasonCode.TERM_CID_MISMATCH),
            ("bom_revision_digest", policy_id, ReasonCode.TERM_CID_MISMATCH),
        ):
            bad = {**terms, "rights_dependencies": [{**dependency, field: value}]}
            submit(f"wrong-{field}", "terms", bad, account="sam", mandate=mandate, refuse=reason)
        submit("open", "terms", terms, account="sam", mandate=mandate)
        assert client.get_ledger_hold("licensed-line").locked_amount == str(g["locked"])
        assert ledger.hooks_client is not None
        ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=72, reason="checkout"), idempotency_key="advance-72"
        )

        use = build_use(
            catalogue=catalogue, actor_authority_id="alex", event_id="use-1",
            predicate_digest=terms["completion_predicate_digest"], inputs_digest=cid, result="SATISFIED",
        )
        verdict = use["completion.attestation"]
        event, receipt = use["rights.utilization_event"], use["rights.use_receipt"]
        receipt_id = _digest("rights.use_receipt", receipt)
        submit("forged", "completion.attestation", verdict, account="alex", refuse=ReasonCode.PRINCIPAL_MISMATCH)
        submit("failed", "completion.attestation", {**verdict, "result": "NOT_SATISFIED"},
               refuse=ReasonCode.GRANT_RESTRICTED)
        submit("wrong-inputs", "completion.attestation", {**verdict, "inputs_digest": policy_id},
               refuse=ReasonCode.TERM_CID_MISMATCH)
        submit("verdict", "completion.attestation", verdict)
        submit("missing-event", "rights.use_receipt", receipt, refuse=ReasonCode.ROYALTY_NO_UTILIZATION_EVENT)
        submit("training", "rights.utilization_event", {**event, "action_kind": "AI_TRAINING"},
               refuse=ReasonCode.GRANT_RESTRICTED)
        submit("wrong-actor", "rights.utilization_event", {**event, "actor_authority_id": "sam"},
               refuse=ReasonCode.TERM_CID_MISMATCH)
        submit("event", "rights.utilization_event", event)
        submit("repeat-event", "rights.utilization_event", {**event, "actor_authority_id": "sam"},
               refuse=ReasonCode.NONCE_REPLAY)
        submit("wrong-key", "rights.use_receipt", receipt, account="alex", refuse=ReasonCode.PRINCIPAL_MISMATCH)
        submit("wrong-result", "rights.use_receipt", {**receipt, "result_digest": cid},
               refuse=ReasonCode.PAYLOAD_DIGEST_MISMATCH)
        submit("use", "rights.use_receipt", receipt)
        submit("repeat-use", "rights.use_receipt", receipt, refuse=ReasonCode.NONCE_REPLAY)
        assert not client.get_ledger_journal(op=LedgerOp.HOLD_SETTLE).entries
        with pytest.raises(LedgerClientError) as not_paid:
            client.get_royalty_allocation(receipt_id)
        assert not_paid.value.status_code == 404

        def settle_request(op: str, measurements: str) -> LedgerOpRequest:
            statement = _make_obs_statement(subject_ref=cid, slot="poc:completion", observed_at=72)
            statement["measurements_digest"] = measurements
            blocks = [
                _sign_obs_block(crypto_rig, ledger, account_id=party, statement=statement,
                                operation_id=f"{op}-{party}")
                for party in ("sam", "alex")
            ]
            evidence = validate("obs.cosigned", {
                "schema": "wwaa-poc/obs.cosigned/1", "statement": statement, "att": blocks,
            })
            return LedgerOpRequest(
                operation_id=op,
                envelope=_unsigned_hold_settle_env(
                    hold_id="licensed-line", amount=g["principal"], basis_digest=_digest("obs.cosigned", evidence)
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=evidence)],
                wait_ms=0,
            )

        previous = seq._meta.state_digest()
        bad = client.submit_ledger_op(settle_request("bom-only", module.bom_revision_digest), idempotency_key="bad")
        assert bad.status == "REJECTED" and bad.reason_codes == [ReasonCode.ROYALTY_NO_UTILIZATION_EVENT]
        assert previous == seq._meta.state_digest()
        request = settle_request("settle", receipt_id)
        prior_seq = int(client.get_latest_checkpoint().body["sequence"])
        settled = client.submit_ledger_op(request, idempotency_key="settle")
        assert settled.status == "FINAL" and settled.checkpoint_seq == str(prior_seq + 1)
        assert settled.receipt["accepted_contract_digest"] == cid
        page = client.get_ledger_journal(op=LedgerOp.HOLD_SETTLE)
        row, = page.entries
        assert page.sum_zero_verified and row.checkpoint_seq == settled.checkpoint_seq
        assert row.transaction["tx_id"] == settled.tx_id
        postings = Counter()
        for p in row.transaction["postings"]:
            postings[p["account_ref"]] += int(p["amount"]) * (1 if p["direction"] == "CREDIT" else -1)
        assert postings["hold:licensed-line"] == -g["locked"]
        assert postings["spendable:alex"] == g["base_payee_amount"]
        assert postings["spendable:maya"] == g["publisher_amount"]
        assert postings["spendable:acoustic-lab"] == g["upstream_first"]
        assert postings["spendable:hvac-coop"] == g["upstream_second"]
        assert postings["commons:reserve"] == g["commons_net"]
        assert client.get_ledger_hold("licensed-line").bond_lien_released == str(g["bond_release"])
        budget = seq._journal.budget_for("sam", mandate)
        assert budget.in_flight == 0 and budget.cap - budget.spent == 190_000_000

        result = client.get_royalty_allocation(receipt_id)
        assert settled.receipt["allocation_digest"] == result.allocation_digest
        assert result.allocation == build_allocation(
            policy=policy, use_receipt=receipt, fee=g["fee"], term_cid=cid,
            checkpoint_seq=settled.checkpoint_seq, commons_net=g["commons_net"],
        )
        assert {leg["payee_account_id"]: int(leg["amount"]) for leg in result.allocation["legs"]} == {
            "maya": 7_000_000, "acoustic-lab": 1_680_000, "hvac-coop": 1_120_000,
            "commons:reserve": 62_350, "commons:collector": 137_650,
        }
        replay = client.submit_ledger_op(request, idempotency_key="settle")
        assert replay.replayed and replay.receipt == settled.receipt
        assert page == client.get_ledger_journal(op=LedgerOp.HOLD_SETTLE)
        assert seq._meta.used_utilization_events == {receipt["utilization_event_digest"]}
        restored = ReplicaMetadata.from_dict(seq._meta.to_dict())
        assert restored.state_digest() == seq._meta.state_digest()
        restored.rights_records.clear()
        assert restored.state_digest() != seq._meta.state_digest()
        _assert_replicas_conserve(ledger)
