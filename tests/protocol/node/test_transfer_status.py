"""A received payment must keep its writer identity and original ledger anchor."""
from types import SimpleNamespace

import pytest
from wwaa_core.dst import digest_text
from wwaa_core.mandates.models import AccountStateSnapshot
from wwaa_core.types import example_for, record_digest
from wwaa_services.agent_node.runtime.status import StatusTracker


def test_gate_uses_current_fence_and_delegate_after_rebind():
    state = AccountStateSnapshot(
        policy_state={"policy_epoch": "2"}, keyset={}, keys={},
        delegate_bindings={"next": frozenset({"new"})}, active_writer_fence="fenced",
    )
    engine = SimpleNamespace(
        account_id="payer", config=SimpleNamespace(max_status_age=24),
        store=SimpleNamespace(get_meta=lambda _key, default: default),
        approvals=SimpleNamespace(catch_up_policy_update=lambda _status: None),
        genesis=SimpleNamespace(
            ledger=SimpleNamespace(genesis_checkpoint_digest="head"),
            delegate_keys_by_label=lambda _account: {"prior": "retired"},
        ),
    )
    tracker = StatusTracker(engine)
    tracker.get_account_status = lambda *_args, **_kwargs: SimpleNamespace(
        to_account_state_snapshot=lambda: state, observed_epoch="10", max_status_age="24",
        execution_domain_digest="ledger", checkpoint_digest="checkpoint",
    )
    tracker.current_ledger_epoch = lambda **_kwargs: 10
    snapshot, *_ = tracker.get_gate_context()
    assert snapshot == state


@pytest.mark.parametrize("kind", ["auth.policy_update", "client.rebind"])
def test_an_update_whose_answer_was_lost_is_found_on_the_ledger(kind):
    update = example_for(kind)
    ours = digest_text(record_digest(kind, update))
    now = int(update["policy_epoch"])
    entries = [
        {"update_digest": name, "policy_epoch": str(epoch)}
        for name, epoch in ((ours, now), ("other", now), ("before", now - 1), ("long ago", now - 2), ("next", now + 1))
    ]
    found = {}
    tracker = StatusTracker(SimpleNamespace(
        account_id="payer",
        genesis=SimpleNamespace(ledger=SimpleNamespace(genesis_checkpoint_digest="head")),
        store=SimpleNamespace(
            get_meta=lambda _key, default=None: default,
            list_mandates=lambda **_kwargs: [],
            list_policy_update_registrations=lambda **_kwargs: entries,
            update_policy_update_registration=lambda **row: found.update(
                {row["update_digest"]: row["ledger_registration_status"]}
            ),
        ),
    ))
    tracker.get_account_status = lambda *_args, **_kwargs: SimpleNamespace(
        policy_state={
            "policy_epoch": update["policy_epoch"], "predecessor_update_digest": "before",
            "update_digest": "the ledger's own digest, which covers another body for a move",
        },
        active_update={"type": kind, "payload": update, "att": []},
    )
    tracker.sync_pending_registrations()
    assert found == {ours: "FINAL", "before": "FINAL", "other": "REJECTED"}, "of the rest nothing is known"


def test_terminal_payouts_include_both_partial_settlement_and_disposition():
    def row(op, outgoing, recipient, amount):
        return SimpleNamespace(checkpoint_seq="1", transaction={"op": op, "postings": [
            {"direction": "DEBIT", "account_ref": "hold:part", "amount": outgoing},
            {"direction": "CREDIT", "account_ref": recipient, "amount": amount},
            {"direction": "CREDIT", "account_ref": "commons:collector", "amount": str(int(outgoing) - int(amount))},
        ]})
    rows = [
        row("HOLD_SETTLE", "350134292", "spendable:provider", "350000000"),
        row("HOLD_DISPOSE", "50178986", "spendable:payer", "50177115"),
    ]

    def journal(*, op, **_kwargs):
        return SimpleNamespace(has_more=False, entries=[entry for entry in rows if entry.transaction["op"] == op.value])

    tracker = StatusTracker(SimpleNamespace(
        ledger=SimpleNamespace(get_ledger_journal=journal),
        genesis=SimpleNamespace(ledger=SimpleNamespace(genesis_checkpoint_digest="head")),
    ))
    result = tracker._posted_figures(
        {"payee_account_id": "provider", "locked_amount": "400313278"},
        SimpleNamespace(state="RELEASED", payer_account="spendable:payer", hold_account="hold:part",
                        bond_lien_released=None),
    )
    assert result == {"returned": "50177115", "payee_amount": "350000000", "demurrage": "136163"}


def test_an_early_disposition_of_a_settled_hold_is_no_rebate():
    """Only the settlement gives unused carry back. What a decision returned before it has its own name."""
    def row(op, outgoing, credits):
        return SimpleNamespace(checkpoint_seq="1", transaction={"op": op, "postings": [
            {"direction": "DEBIT", "account_ref": "hold:part", "amount": outgoing},
            *({"direction": "CREDIT", "account_ref": ref, "amount": amount} for ref, amount in credits.items()),
        ]})
    rows = [
        row("HOLD_DISPOSE", "300", {"spendable:payer": "200", "spendable:provider": "90", "commons:collector": "10"}),
        row("HOLD_SETTLE", "700", {"spendable:provider": "600", "spendable:payer": "75", "commons:collector": "25"}),
    ]

    def journal(*, op, **_kwargs):
        return SimpleNamespace(has_more=False, entries=[entry for entry in rows if entry.transaction["op"] == op.value])

    tracker = StatusTracker(SimpleNamespace(
        ledger=SimpleNamespace(get_ledger_journal=journal),
        genesis=SimpleNamespace(ledger=SimpleNamespace(genesis_checkpoint_digest="head")),
    ))
    result = tracker._posted_figures(
        {"payee_account_id": "provider", "locked_amount": "1000"},
        SimpleNamespace(state="SETTLED", payer_account="spendable:payer", hold_account="hold:part",
                        bond_lien_released=None),
    )
    assert result == {"returned": "200", "rebate": "75", "payee_amount": "690", "demurrage": "35"}
