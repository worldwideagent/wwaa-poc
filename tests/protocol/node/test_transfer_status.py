"""A received payment must keep its writer identity and original ledger anchor."""
from types import SimpleNamespace

from wwaa_core.mandates.models import AccountStateSnapshot
from wwaa_services.agent_node.runtime.status import StatusTracker


def test_gate_uses_current_fence_and_delegate_after_rebind():
    state = AccountStateSnapshot(
        policy_state={"policy_epoch": "2"}, keyset={}, keys={},
        delegate_bindings={"next": frozenset({"new"})}, active_writer_fence="fenced",
    )
    engine = SimpleNamespace(
        account_id="payer", config=SimpleNamespace(max_status_age=24),
        store=SimpleNamespace(get_meta=lambda _key, default: default),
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
