"""A received payment must keep its writer identity and original ledger anchor."""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.mandates.models import AccountStateSnapshot
from wwaa_core.types import example_for, record_digest
from wwaa_ledger.journal import Journal
from wwaa_services.agent_node.runtime.status import StatusTracker, StatusUnavailableError
from wwaa_services.ledger_node.sequencer.service import SequencerService

from tests.protocol.journal.conftest import Script, amount, marker, pack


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
        paid = amount if recipient == "spendable:payer" else "0"
        return SimpleNamespace(checkpoint_seq="1", payer_amount=paid, transaction={"op": op, "postings": [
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
    result, _ = tracker._posted_figures(
        {"payee_account_id": "provider", "locked_amount": "400313278"},
        SimpleNamespace(state="RELEASED", payer_account="spendable:payer", hold_account="hold:part",
                        bond_lien_released=None),
    )
    assert result == {"returned": "50177115", "payee_amount": "350000000", "demurrage": "136163"}


def test_an_early_disposition_of_a_settled_hold_is_no_rebate():
    """Only the settlement gives unused carry back. What a decision returned before it has its own name."""
    def row(op, outgoing, credits):
        paid = credits["spendable:payer"]
        return SimpleNamespace(checkpoint_seq="1", payer_amount=paid, transaction={"op": op, "postings": [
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
    result, _ = tracker._posted_figures(
        {"payee_account_id": "provider", "locked_amount": "1000"},
        SimpleNamespace(state="SETTLED", payer_account="spendable:payer", hold_account="hold:part",
                        bond_lien_released=None),
    )
    assert result == {"returned": "200", "rebate": "75", "payee_amount": "690", "demurrage": "35"}


def _figures(locked, rows, state):
    """What the node reads of the hold ``h`` when the ledger answers with these transactions."""
    tracker = StatusTracker(SimpleNamespace(
        ledger=SimpleNamespace(get_ledger_journal=lambda *, op, **_kwargs: SimpleNamespace(
            has_more=False, entries=[row for row in rows if row.transaction["op"] == op.value],
        )),
        genesis=SimpleNamespace(ledger=SimpleNamespace(genesis_checkpoint_digest="head")),
    ))
    figures, _ = tracker._posted_figures(
        {"payee_account_id": "payee", "locked_amount": str(locked)},
        SimpleNamespace(state=state, payer_account="spendable:payer", hold_account="hold:h", bond_lien_released=None),
    )
    return figures


@pytest.mark.parametrize("earner", ["author", "payer"])
@pytest.mark.parametrize("epoch", [0, 5, 150])
@pytest.mark.parametrize("ending", ["whole", "slice to the payee", "slice to the payer", "breach"])
def test_a_share_of_the_fee_makes_the_purchase_no_cheaper(earner, epoch, ending):
    """The buyer also wrote a part of what is sold. Node and ledger must name the same cost."""
    with Journal.open() as journal:
        script = Script(journal, "earner")
        for who in ("payer", "payee"):
            script.apply("ISSUE_FIXTURE", {"beneficiary_account": f"spendable:{who}", "amount": amount(10**9)})
        script.apply(
            "BOND_POST",
            {"bond_terms_digest": marker("bond"), "payer_account": "spendable:payee",
             "bond_account": "bond_free:payee", "amount": amount(2 * 10**8)},
            {"claimant_account": "spendable:payer"},
        )
        budget = marker("budget")
        journal.register_budget("payer", budget, FIXTURE_ASSET_ID, 6 * 10**8)
        hold = {"hold_id": "h", "hold_account": "hold:h"}
        script.apply(
            "HOLD_OPEN",
            {**hold, "amount": amount(10**8), "term_cid": marker("term"), "dispatch_digest": marker("dispatch"),
             "payer_account": "spendable:payer", "max_hold_epochs": "168"},
            {"bond_account": "bond_free:payee", "default_action": "settle", "budget_authority_id": budget},
        )
        locked = journal.hold("h").booked
        part = 0 if ending == "whole" else 3 * 10**7
        if part:
            script.apply("HOLD_FREEZE_SLICE", {
                **hold, "slice_id": "s", "frozen_account": "lien:s", "amount": amount(part),
            })
        if epoch:
            script.advance(epoch)
        stored = []

        def pay(op, fields, supplement):
            done = script.apply(op, fields, supplement)
            transaction = {**pack(done.tx_id, op, fields)[0], "postings": list(done.postings)}
            stored.append(SimpleNamespace(seq=len(stored) + 1, checkpoint_seq=1, recorded_epoch=0, transaction=transaction))

        fee = {"fee": "10000000", "weights": [
            {"beneficiary": "spendable:author", "weight": 7000},
            {"beneficiary": "spendable:payer" if earner == "payer" else "spendable:coauthor", "weight": 2950},
            {"beneficiary": "commons:reserve", "weight": 50},
        ]}
        settle = {**hold, "payee_account": "spendable:payee", "basis_digest": marker("basis")}
        if ending != "breach":
            pay("HOLD_SETTLE", {**settle, "amount": amount(10**8 - part)}, fee)
        if ending == "slice to the payee":
            pay("HOLD_SETTLE", {**settle, "amount": amount(part)}, fee)
        elif part:
            pay("HOLD_DISPOSE", {
                "hold_id": "h", "disposition_digest": marker("d"), "frozen_account": "lien:s", "amount": amount(part),
            }, {"payer_principal": str(part), "payee_principal": "0"})
        if ending == "breach":
            pay("HOLD_REFUND_BREACH", {
                **hold, "payer_account": "spendable:payer", "amount": amount(journal.hold("h").reference),
                "basis_digest": marker("breach"),
            }, None)
        assert journal.hold("h").status != "open"
        # The rows as the ledger's service answers them.
        rows = SequencerService.get_ledger_journal(SimpleNamespace(
            _state_lock=nullcontext(), _guard_storage_read=lambda _label: nullcontext(), _journal=journal,
            _store=SimpleNamespace(list_journal=lambda **_page: (stored, False)),
        )).entries

        figures = _figures(locked, rows, "RELEASED" if ending in ("slice to the payer", "breach") else "SETTLED")
        back = int(figures.get("rebate", 0)) + int(figures.get("returned", 0))
        assert locked - back == journal.budget_for("payer", budget).spent
        assert journal.paid_to_payer("no such transaction") is None


@pytest.mark.parametrize(("named", "why"), [
    (None, "does not name the payer's part"), ("76", "more than the ledger posted"),
])
def test_a_cost_that_the_ledger_does_not_name_is_not_guessed(named, why, caplog):
    row = SimpleNamespace(checkpoint_seq="1", payer_amount=named, transaction={"op": "HOLD_SETTLE", "postings": [
        {"direction": "DEBIT", "account_ref": "hold:h", "amount": "1000"},
        {"direction": "CREDIT", "account_ref": "spendable:payee", "amount": "925"},
        {"direction": "CREDIT", "account_ref": "spendable:payer", "amount": "75"},
    ]})
    with pytest.raises(StatusUnavailableError, match=why):
        _figures(1000, [row], "SETTLED")
    assert ("until ledger and node come from the same revision" in caplog.text) == (named is None)
    row.payer_amount = "70"
    assert _figures(1000, [row], "SETTLED") == {"rebate": "70", "payee_amount": "925", "demurrage": "0"}
