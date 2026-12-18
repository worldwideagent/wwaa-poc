"""Journal invariants: idempotency, append-only rows, digests, clock, policy."""

from __future__ import annotations

import sqlite3

import pytest
import wwaa_ledger.apply  # noqa: F401  (registers handlers on import)
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest
from wwaa_ledger.handlers import register_all
from wwaa_ledger.journal import ClockRejected, IdempotencyConflict, Journal, JournalError, StalePolicyEpoch
from wwaa_ledger.state import state_digest, substate_digests
from wwaa_ledger.txtypes import DispatchClosed, LedgerOp, dispatch, reset_handlers

from tests.protocol.journal.conftest import Script, amount, index, marker, pack

pytestmark = pytest.mark.ledger

PAYER = "spendable:payer-1"
PAYEE = "spendable:payee-1"


def _policy_body(account_id: str, expected: int, new_epoch: int, predecessor: str | None) -> dict:
    return {
        "schema": "wwaa-poc/auth.policy_update/1",
        "account_id": account_id,
        "expected_policy_epoch": index(expected),
        "policy_epoch": index(new_epoch),
        "active_policy_root": marker("root-" + account_id + "-" + str(new_epoch)),
        "predecessor_update_digest": predecessor,
        "keyset_commitment": marker("keyset-" + account_id),
    }


def test_replay_posts_nothing(journal: Journal) -> None:
    script = Script(journal, "replay")
    first = script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(50)})
    stored_postings = journal.posting_count()
    stored_digest = state_digest(journal)
    transaction, payload = pack("replay-0001", "ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(50)})
    second = journal.apply(transaction, payload)
    assert second == first
    assert second.replayed is True
    assert first.replayed is False
    assert journal.posting_count() == stored_postings
    assert journal.transaction_count() == 1
    assert state_digest(journal) == stored_digest


def test_reused_operation_id_is_refused(journal: Journal) -> None:
    script = Script(journal, "reuse")
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(50)})
    transaction, payload = pack("reuse-0001", "ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(51)})
    with pytest.raises(IdempotencyConflict):
        journal.apply(transaction, payload)
    assert journal.transaction_count() == 1
    assert journal.account(PAYER).booked == 50
    other, other_payload = pack(
        "reuse-other",
        "ISSUE_FIXTURE",
        {"beneficiary_account": PAYER, "amount": amount(50)},
        idem="reuse-0001",
    )
    with pytest.raises(IdempotencyConflict):
        journal.apply(other, other_payload)
    assert journal.transaction_count() == 1


def test_append_only_and_integral_amounts(journal: Journal) -> None:
    script = Script(journal, "seal")
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(40)})
    tx_id = "seal-0001"
    before = journal.operation(tx_id).op
    with pytest.raises(sqlite3.IntegrityError):
        journal.connection.execute("UPDATE transactions SET op = 'CLOCK_ADVANCE' WHERE tx_id = ?", (tx_id,))
    with pytest.raises(sqlite3.IntegrityError):
        journal.connection.execute("DELETE FROM transactions WHERE tx_id = ?", (tx_id,))
    with pytest.raises(sqlite3.IntegrityError):
        journal.connection.execute("UPDATE postings SET amount = 1 WHERE tx_id = ?", (tx_id,))
    with pytest.raises(sqlite3.IntegrityError):
        journal.connection.execute("DELETE FROM postings WHERE tx_id = ?", (tx_id,))
    with pytest.raises(sqlite3.IntegrityError):
        journal.connection.execute(
            """
            INSERT INTO postings (
                tx_id, ordinal, account_ref, asset_id, exponent, direction, amount
            ) VALUES (?, 9, 'issuer', 'knc:fixture:wwaa-poc', 6, 'DEBIT', 1.5)
            """,
            (tx_id,),
        )
    with pytest.raises(sqlite3.IntegrityError):
        journal.connection.execute(
            """
            INSERT INTO postings (
                tx_id, ordinal, account_ref, asset_id, exponent, direction, amount
            ) VALUES (?, 8, 'issuer', 'knc:fixture:wwaa-poc', 6, 'DEBIT', -1)
            """,
            (tx_id,),
        )
    assert journal.operation(tx_id).op == before
    assert journal.posting_count() == 2
    journal.verify()


def test_replicas_agree_and_reorder_or_amount_changes_a_digest() -> None:
    empty_a = Journal.open()
    empty_b = Journal.open()
    assert substate_digests(empty_a) == substate_digests(empty_b)
    same_a = Journal.open()
    same_b = Journal.open()
    for book in (same_a, same_b):
        script = Script(book, "same")
        script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(20)})
    assert substate_digests(same_a) == substate_digests(same_b)
    for book in (same_a, same_b):
        Script(book, "same-clock").advance(1)
    assert substate_digests(same_a) == substate_digests(same_b)
    altered = Journal.open()
    Script(altered, "same").apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(21)})
    assert substate_digests(altered)["balances"] != substate_digests(same_a)["balances"]
    payer_first = Journal.open()
    payee_first = Journal.open()
    payer_script = Script(payer_first, "order")
    payee_script = Script(payee_first, "order")
    payer_script.apply(
        "ISSUE_FIXTURE",
        {"beneficiary_account": PAYER, "amount": amount(10)},
        tx_id="tx-payer",
    )
    payer_script.apply(
        "ISSUE_FIXTURE",
        {"beneficiary_account": PAYEE, "amount": amount(10)},
        tx_id="tx-payee",
    )
    payee_script.apply(
        "ISSUE_FIXTURE",
        {"beneficiary_account": PAYEE, "amount": amount(10)},
        tx_id="tx-payee",
    )
    payee_script.apply(
        "ISSUE_FIXTURE",
        {"beneficiary_account": PAYER, "amount": amount(10)},
        tx_id="tx-payer",
    )
    assert state_digest(payer_first) != state_digest(payee_first)
    assert substate_digests(payer_first)["log"] != substate_digests(payee_first)["log"]


def _clock_attempt(tx_id: str, from_epoch: int, to_epoch: int) -> tuple:
    """A clock payload the frozen record will reject. The digest is never computed."""
    payload = {
        "schema": "wwaa-poc/ledger.payload.clock_advance/1",
        "from_epoch": index(from_epoch),
        "to_epoch": index(to_epoch),
    }
    transaction = {
        "schema": "wwaa-poc/ledger.transaction/1",
        "tx_id": tx_id,
        "op": "CLOCK_ADVANCE",
        "idem_key": tx_id,
        "principal_id": "principal-1",
        "payload_digest": marker("not-a-clock"),
        "reversal_of": None,
        "decision_ref": None,
        "postings": [],
    }
    return transaction, payload


def test_clock_cannot_go_backwards(journal: Journal) -> None:
    script = Script(journal, "clock")
    script.advance(1)
    transaction, payload = pack(
        "clock-back",
        "CLOCK_ADVANCE",
        {"from_epoch": index(0), "to_epoch": index(1)},
    )
    with pytest.raises(ClockRejected):
        journal.apply(transaction, payload)
    # A non-successor is rejected by the frozen clock payload, before a digest exists.
    skipped, skipped_payload = _clock_attempt("clock-skip", 1, 3)
    with pytest.raises(JournalError):
        journal.apply(skipped, skipped_payload)
    backwards, backwards_payload = _clock_attempt("clock-reverse", 1, 0)
    with pytest.raises(JournalError):
        journal.apply(backwards, backwards_payload)
    assert journal.clock() == 1
    assert journal.transaction_count() == 1


def test_stale_policy_epoch_is_refused(journal: Journal) -> None:
    script = Script(journal, "policy")
    body = _policy_body("acct-1", 0, 1, None)
    digest = digest_text(record_digest("auth.policy_update", body))
    first = script.apply(
        "POLICY_UPDATE",
        {"policy_update_digest": digest},
        {"policy_update": body, "checkpoint_digest": marker("checkpoint-1")},
    )
    assert first.effects["policy_epoch"] == 1
    assert journal.policy("acct-1").policy_epoch == 1
    stale = _policy_body("acct-1", 0, 1, None)
    stale_digest = digest_text(record_digest("auth.policy_update", stale))
    with pytest.raises(StalePolicyEpoch) as caught:
        script.apply(
            "POLICY_UPDATE",
            {"policy_update_digest": stale_digest},
            {"policy_update": stale, "checkpoint_digest": marker("checkpoint-2")},
        )
    assert caught.value.reason is ReasonCode.POLICY_EPOCH_CAS_CONFLICT
    assert journal.policy("acct-1").policy_epoch == 1
    nxt = _policy_body("acct-1", 1, 2, digest)
    nxt_digest = digest_text(record_digest("auth.policy_update", nxt))
    script.apply(
        "POLICY_UPDATE",
        {"policy_update_digest": nxt_digest},
        {"policy_update": nxt, "checkpoint_digest": marker("checkpoint-3")},
    )
    assert journal.policy("acct-1").policy_epoch == 2
    assert journal.policy("acct-1").predecessor_update_digest == digest


def test_hold_is_not_touched_by_clock_or_sweep(journal: Journal) -> None:
    script = Script(journal, "quiet")
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(20_000_000)})
    script.apply(
        "BOND_POST",
        {
            "bond_terms_digest": marker("bond-terms"),
            "payer_account": PAYER,
            "bond_account": "bond_free:cover-1",
            "amount": amount(1_000_000),
        },
        {"claimant_account": PAYEE},
    )
    script.apply(
        "HOLD_OPEN",
        {
            "hold_id": "hold-quiet",
            "term_cid": marker("term-quiet"),
            "dispatch_digest": marker("dispatch-quiet"),
            "payer_account": PAYER,
            "hold_account": "hold:hold-quiet",
            "amount": amount(1_000_000),
            "max_hold_epochs": index(10),
        },
        {"bond_account": "bond_free:cover-1", "default_action": "release"},
    )
    booked = journal.account("hold:hold-quiet").booked
    ref = journal.account("hold:hold-quiet").ref_epoch
    lien_booked = journal.account("lien:hold-quiet").booked
    script.advance(4)
    assert journal.due_holds() == ()
    assert journal.account("hold:hold-quiet").booked == booked
    assert journal.account("hold:hold-quiet").ref_epoch == ref
    assert journal.account("lien:hold-quiet").booked == lien_booked
    before = state_digest(journal)
    assert state_digest(journal) == before
    assert journal.due_holds() == ()
    version = index(journal.account("hold:hold-quiet").version)
    with pytest.raises(JournalError):
        script.apply(
            "DEMURRAGE_SWEEP",
            {
                "source_account": "hold:hold-quiet",
                "collector_account": "commons:collector",
                "amount": amount(1),
                "policy_digest": marker("sweep-policy"),
                "interval_epochs": index(1),
                "balance_version": version,
                "accrual_key": "accrual-quiet",
            },
        )
    assert journal.account("hold:hold-quiet").booked == booked
    assert journal.account("hold:hold-quiet").ref_epoch == ref


def test_missing_handler_fails_closed(journal: Journal) -> None:
    transaction, payload = pack("closed-1", "ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(5)})
    reset_handlers()
    try:
        with pytest.raises(DispatchClosed):
            journal.apply(transaction, payload)
        assert journal.transaction_count() == 0
    finally:
        register_all()


def test_every_operation_has_a_handler() -> None:
    for op in LedgerOp:
        try:
            dispatch(op, {})
        except DispatchClosed:
            pytest.fail(op.value)
        except Exception:
            continue


def test_time_limit_default_and_budget(journal: Journal) -> None:
    script = Script(journal, "limit")
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(5_000_000)})
    script.apply(
        "BOND_POST",
        {
            "bond_terms_digest": marker("bond-limit"),
            "payer_account": PAYER,
            "bond_account": "bond_free:cover-1",
            "amount": amount(1_000_000),
        },
        {"claimant_account": PAYEE},
    )
    budget_digest = marker("payer-budget")
    journal.register_budget("payer-1", budget_digest, FIXTURE_ASSET_ID, 1)
    with pytest.raises(JournalError) as exceeded:
        script.apply(
            "HOLD_OPEN",
            {
                "hold_id": "hold-budget",
                "term_cid": marker("term-budget"),
                "dispatch_digest": marker("dispatch-budget"),
                "payer_account": PAYER,
                "hold_account": "hold:hold-budget",
                "amount": amount(1_000_000),
                "max_hold_epochs": index(4),
            },
            {
                "bond_account": "bond_free:cover-1",
                "default_action": "settle",
                "budget_authority_id": budget_digest,
            },
        )
    assert exceeded.value.reason is ReasonCode.BUDGET_EXCEEDED
    assert journal.hold("hold-budget") is None
    script.apply(
        "HOLD_OPEN",
        {
            "hold_id": "hold-limit",
            "term_cid": marker("term-limit"),
            "dispatch_digest": marker("dispatch-limit"),
            "payer_account": PAYER,
            "hold_account": "hold:hold-limit",
            "amount": amount(1_000_000),
            "max_hold_epochs": index(2),
        },
        {"bond_account": "bond_free:cover-1", "default_action": "settle"},
    )
    script.advance(2)
    assert len(journal.due_holds()) == 1
    with pytest.raises(JournalError):
        script.apply(
            "HOLD_RELEASE",
            {
                "hold_id": "hold-limit",
                "hold_account": "hold:hold-limit",
                "payer_account": PAYER,
                "amount": amount(1),
                "basis_digest": marker("basis-limit"),
            },
        )
    with pytest.raises(ClockRejected):
        script.advance(1)
    assert journal.clock() == 2
    script.apply(
        "HOLD_SETTLE",
        {
            "hold_id": "hold-limit",
            "hold_account": "hold:hold-limit",
            "payee_account": PAYEE,
            "amount": amount(1_000_000),
            "basis_digest": marker("basis-settle-limit"),
        },
    )
    script.advance(1)
    assert journal.clock() == 3
    assert journal.due_holds() == ()
    with pytest.raises(JournalError):
        script.apply(
            "BOND_POST",
            {
                "bond_terms_digest": marker("bond-limit"),
                "payer_account": PAYER,
                "bond_account": "bond_free:cover-2",
                "amount": amount(10_000_000_000),
            },
            {"claimant_account": PAYEE},
        )
    assert journal.bond("bond_free:cover-2") is None
    journal.verify()
