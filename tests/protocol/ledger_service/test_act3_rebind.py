"""Act 3 on a real sequencer and three independently re-executing validators."""

from __future__ import annotations

from contextlib import closing
from typing import Any

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_ledger.quorum import SigningProfile
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerEvidenceItem,
    LedgerOpRequest,
    PolicyUpdateRequest,
)
from wwaa_services.ledger_node.sequencer.translation import (
    TranslationRejected,
    clone_journal_in_memory,
    execute_verified_envelopes,
    verify_and_plan_envelope,
)

from .conftest import SessionCryptoRig, register_account_mandate, sign_cold_policy_update, sign_wwap_envelope
from .test_review1_state_quorum_repro import _single_hold_terms
from .test_ruling19_evidence_repro import (
    _assert_replicas_conserve,
    _make_obs_statement,
    _unsigned_hold_settle_env,
)


def _hash(kind: str, body: Any) -> str:
    return digest_text(digest(tag_for(kind), dumps(body)))


def _legacy_freeze_digest(seq: Any, env: dict[str, Any]) -> str:
    """Re-execute an old-style sealed freeze, including its exact two postings."""
    plan = verify_and_plan_envelope(
        env, genesis=seq.genesis, journal=seq._journal, meta=seq._meta.clone(),
    )
    tx, = plan.transactions
    for valid in (False, True):
        postings = [
            {
                "schema": "wwaa-poc/ledger.posting/1", "ordinal": str(i), "direction": direction,
                "amount": tx.payload["amount"] if valid else "1", "account_ref": tx.payload["hold_account"],
                "asset_id": tx.payload["asset_id"], "exponent": tx.payload["exponent"],
            }
            for i, direction in enumerate(("DEBIT", "CREDIT"))
        ]
        wire = {**tx.tx_header, "postings": postings}
        with closing(clone_journal_in_memory(seq._journal)) as replica:
            try:
                applied = execute_verified_envelopes(
                    genesis=seq.genesis, journal=replica, meta=seq._meta.clone(), envelopes=[env],
                    proposed_txs=[wire], checkpoint_anchor=seq.get_latest_checkpoint().body_digest,
                )
            except TranslationRejected as exc:
                assert not valid and exc.reason == ReasonCode.PAYLOAD_DIGEST_MISMATCH
            else:
                assert valid and applied == [wire]
                return replica.operation(wire["tx_id"]).body_digest
    raise AssertionError("valid legacy freeze rejected")


def test_act3_rebind_and_resolve_frozen_hold(crypto_rig: SessionCryptoRig, golden: dict[str, Any]) -> None:
    """A frozen case, one live budget and two independent signatures survive the handoff."""
    g = golden["act3"]
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client, genesis, seq = ledger.client, ledger.genesis, ledger._sequencer
        assert seq is not None and ledger.hooks_client is not None
        hold_id = "hold-3"
        budget_id = "guest-m3"
        mandate = register_account_mandate(
            crypto_rig, ledger, max_amount=600_000_000, budget_authority_id=budget_id,
        )
        terms, cid = _single_hold_terms(
            genesis, hold_id=hold_id, amount=g["principal"], max_hold_epochs=g["time_limit"],
            default_action="settle",
        )

        def signed(
            op: str, kind: str, body: dict[str, Any], account: str = "sam",
            runtime: str | None = None, **kwargs: Any,
        ) -> dict[str, Any]:
            return sign_wwap_envelope(
                crypto_rig, genesis, account_id=account, runtime_id=runtime, payload_type=kind,
                payload=body, operation_id=op, **kwargs,
            )

        def submit(op: str, env: dict[str, Any], reason: ReasonCode | None = None) -> None:
            before = client.get_latest_checkpoint().body_digest
            response = client.submit_ledger_op(
                LedgerOpRequest(operation_id=op, envelope=env, wait_ms=0), idempotency_key="id-" + op,
            )
            if reason is None:
                assert response.status == "FINAL", response.reason_codes
            else:
                assert response.status == "REJECTED" and response.reason_codes == [reason]
                assert client.get_latest_checkpoint().body_digest == before

        def advance(hours: int, label: str) -> None:
            ledger.hooks_client.advance_clock(
                ClockAdvanceRequest(hours=hours, reason=label), idempotency_key=label,
            )

        submit("open", signed("open", "terms", terms, mandate_digest=mandate))
        assert client.get_ledger_hold(hold_id).locked_amount == str(g["locked"])
        advance(g["freeze_epoch"], "freeze-at-48")
        evidence = validate("dispute.evidence", {
            "schema": "wwaa-poc/dispute.evidence/1", "evidence_id": "op-3e",
            "case_id": "case-3", "hold_id": hold_id, "term_cid": cid,
            "submitter_authority_id": "sam", "exhibit_digest": _hash("dispute.evidence", ["guest"]),
            "body": {"claim": "partial refund"},
        })
        common = {
            "case_id": "case-3", "hold_id": hold_id, "term_cid": cid,
            "claimant_authority_id": "sam", "respondent_authority_id": "alex",
            "asset_id": terms["asset_id"], "exponent": terms["exponent"], "held_amount": str(g["frozen_slice"]),
        }
        intent = validate("dispute.case_intent", {
            **common, "schema": "wwaa-poc/dispute.case_intent/1", "alleged_rule": "poc:rule",
            "evidence_digest": digest_text(record_digest("dispute.evidence", evidence)),
            "opened_at": str(g["freeze_epoch"]),
        })
        wrong_party = {**intent, "respondent_authority_id": "maya"}
        submit("other", signed("other", "dispute.case_intent", wrong_party), ReasonCode.PRINCIPAL_MISMATCH)
        freeze_env = signed("freeze", "dispute.case_intent", intent)
        legacy_digest = _legacy_freeze_digest(seq, freeze_env)
        submit("freeze", freeze_env)
        freeze, = client.get_ledger_journal(op=LedgerOp.HOLD_FREEZE_SLICE).entries
        assert freeze.transaction["postings"] == []
        assert seq._journal.operation(freeze.transaction["tx_id"]).body_digest == legacy_digest
        hold = client.get_ledger_hold(hold_id)
        assert hold.state == "FROZEN" and hold.frozen_slices[0].amount == str(g["frozen_slice"])
        assert (hold.booked, hold.ref_epoch, hold.live_amount) == (str(g["locked"]), "0", str(g["live_at_freeze"]))
        budget = seq._journal.budget_for("sam", mandate)
        assert budget.in_flight == g["locked"]
        old = client.get_account_status("sam")
        standby = genesis.runtimes["nomad"]
        effects = _hash("ledger.transaction", [hold_id])
        fence = _hash("active_state.summary", [old.checkpoint_digest, effects])
        rebind = validate("client.rebind", {
            "schema": "wwaa-poc/client.rebind/1", "account_id": "sam", "expected_policy_epoch": "1",
            "policy_epoch": "2", "predecessor_update_digest": None, "writer_fence": fence,
            "new_delegate_key_id": standby.delegate_key_id, "target_kem_key_id": standby.kem_key.key_id,
            "unresolved_effects_digest": effects,
        })

        def approved(body: dict[str, Any], code: str) -> PolicyUpdateRequest:
            signature = sign_cold_policy_update(
                crypto_rig, genesis, account_id="sam", record_type="client.rebind", body=body,
                policy_epoch_for_ctx=1, keyset_commitment=old.policy_state["keyset_commitment"],
                approval_code=code,
            )
            return PolicyUpdateRequest(record_type="client.rebind", body=body, signature=signature, wait_ms=0)

        for label, changed, reason in (
            ("stale", {"unresolved_effects_digest": _hash("ledger.transaction", [])},
             ReasonCode.POLICY_EPOCH_CAS_CONFLICT),
            ("wrong-kem", {"target_kem_key_id": old.keyset["kem_key_id"]}, ReasonCode.KEY_NOT_IN_KEYSET),
        ):
            with pytest.raises(LedgerClientError) as error:
                client.submit_policy_update(approved({**rebind, **changed}, "M3-" + label.upper()), idempotency_key=label)
            assert reason in error.value.reason_codes
            assert old == client.get_account_status("sam")
        request = approved(rebind, "M3-EXIT")
        bad_sig = dict(request.signature)
        bad_sig["sig"] = ("00" if bad_sig["sig"][:2] != "00" else "ff") + bad_sig["sig"][2:]
        with pytest.raises(LedgerClientError) as forged:
            client.submit_policy_update(request.model_copy(update={"signature": bad_sig}), idempotency_key="forged")
        assert ReasonCode.EVIDENCE_SIGNATURE_INVALID in forged.value.reason_codes
        assert old == client.get_account_status("sam")
        rebound = client.submit_policy_update(request, idempotency_key="switch")
        assert (rebound.status, rebound.policy_epoch, rebound.unresolved_effects_digest) == ("FINAL", "2", effects)
        policy_row = client.get_ledger_journal(op=LedgerOp.POLICY_UPDATE).entries[-1]
        assert policy_row.checkpoint_seq == rebound.checkpoint_seq and policy_row.transaction["postings"] == []
        new = client.get_account_status("sam")
        assert new.active_writer_fence == fence
        assert new.keyset["cold_root_key_id"] == old.keyset["cold_root_key_id"]
        assert new.keyset["delegate_key_ids"] == [standby.delegate_key_id]
        assert new.keyset["adjudicator_key_ids"] == [standby.adjudicator_key.key_id]
        assert new.active_rebind == {"schema": "wwaa-poc/wwap.envelope/1", "v": 1,
                                     "type": "client.rebind", "payload": rebind, "att": [request.signature]}
        assert new.keyset["kem_key_id"] == standby.kem_key.key_id
        assert set(new.keys) & set(old.keys) == {old.keyset["cold_root_key_id"]}
        assert new.delegate_bindings[standby.node_id] == [standby.delegate_key_id]
        assert client.get_ledger_hold(hold_id) == hold
        assert seq._journal.budget_for("sam", mandate) == budget
        with pytest.raises(LedgerClientError) as stale:
            client.submit_policy_update(request, idempotency_key="stale-epoch")
        assert stale.value.status_code == 409 and ReasonCode.POLICY_EPOCH_CAS_CONFLICT in stale.value.reason_codes
        credentials = dict(policy_epoch=2, keyset_commitment=new.policy_state["keyset_commitment"], writer_fence=fence)
        submit("old", signed("old", "dispute.case_intent", intent), ReasonCode.POLICY_EPOCH_SUPERSEDED)
        submit("retired", signed("retired", "dispute.case_intent", intent, **credentials), ReasonCode.KEY_NOT_IN_KEYSET)
        unfenced = signed(
            "unfenced", "dispute.case_intent", intent, runtime="nomad",
            **{**credentials, "writer_fence": None},
        )
        submit("unfenced", unfenced, ReasonCode.WRITER_FENCED)
        assert client.get_ledger_hold(hold_id) == hold

        # A newly signed Nomad mandate must not reset the budget. Even a
        # PAY_HOLD-capable reissue cannot spend the amount locked before exit.
        excess, _ = _single_hold_terms(
            genesis, hold_id="excess", amount=200_000_000, max_hold_epochs=168, default_action="settle",
        )
        for name, actions, reason in (
            ("restricted", ["OBSERVE", "DISPUTE_SUBMIT"], ReasonCode.ACTION_NOT_IN_MANDATE),
            ("over-limit", ["PAY_HOLD", "OBSERVE"], ReasonCode.BUDGET_EXCEEDED),
        ):
            replacement = register_account_mandate(
                crypto_rig, ledger, max_amount=600_000_000, mandate_id=name,
                operation_id="register-" + name, budget_authority_id=budget_id, allowed_actions=actions,
            )
            assert replacement != mandate
            assert seq._journal.budget_for("sam", replacement) is None
            attempt = signed(name, "terms", excess, runtime="nomad", mandate_digest=replacement, **credentials)
            submit(name, attempt, reason)
            assert seq._journal.budget_for("sam", mandate) == budget

        advance(g["settle_epoch"] - g["freeze_epoch"], "checkout-at-72")
        statement = _make_obs_statement(subject_ref=cid, slot="poc:completion", observed_at=g["settle_epoch"])
        observation = validate("obs.cosigned", {
            "schema": "wwaa-poc/obs.cosigned/1", "statement": statement,
            "att": [
                signed("sam-observe", "obs.statement", statement, runtime="nomad", **credentials)["att"][0],
                signed("alex-observe", "obs.statement", statement, "alex")["att"][0],
            ],
        })
        settle = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="checkout",
                envelope=_unsigned_hold_settle_env(
                    hold_id=hold_id, amount=g["settle_payee"],
                    basis_digest=digest_text(record_digest("obs.cosigned", observation)),
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=observation)], wait_ms=0,
            ), idempotency_key="checkout",
        )
        assert settle.status == "FINAL", settle.reason_codes
        remaining = client.get_ledger_hold(hold_id)
        assert remaining.state == "FROZEN" and remaining.frozen_slices == hold.frozen_slices
        assert (remaining.booked, remaining.ref_epoch) == (str(g["remainder"]), str(g["settle_epoch"]))

        advance(g["disposition_epoch"] - g["settle_epoch"], "resolve-at-80")
        disposition = validate("dispute.disposition", {
            **common, "schema": "wwaa-poc/dispute.disposition/1", "awards": [], "case_cost": "0",
            "release_amount": str(g["frozen_slice"]), "basis_digest": terms["dispute_policy_digest"],
        })

        def bilateral(body: dict[str, Any], suffix: str = "") -> dict[str, Any]:
            first = signed("propose" + suffix, "dispute.disposition", body, runtime="nomad", **credentials)
            final = signed("accept" + suffix, "dispute.disposition", body, "alex")
            return {**first, "att": first["att"] + final["att"]}

        submit("accept-other", bilateral({**disposition, "case_id": "other"}, "-other"), ReasonCode.UNTYPED_PROPOSAL)
        env = bilateral(disposition)
        submit("propose", env, ReasonCode.OPERATION_ID_MISMATCH)
        submit("accept", env)
        closed = client.get_ledger_hold(hold_id)
        assert closed.state == "RELEASED" and not closed.frozen_slices and closed.booked == "0"
        assert closed.bond_lien_released == str(g["lien_live_at_disposition"])
        for op, destination, amount in (
            (LedgerOp.HOLD_SETTLE, "spendable:alex", g["settle_payee"]),
            (LedgerOp.HOLD_DISPOSE, "spendable:sam", g["payer_returned"]),
        ):
            row, = client.get_ledger_journal(op=op).entries
            assert [int(p["amount"]) for p in row.transaction["postings"]
                    if p["account_ref"] == destination and p["direction"] == "CREDIT"] == [amount]
        budget = seq._journal.budget_for("sam", mandate)
        assert budget.in_flight == 0 and budget.spent == g["payer_net_cost"]
        _assert_replicas_conserve(ledger)
