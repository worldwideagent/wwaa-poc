"""A bond pays for a broken duty once.

The only finding that the ledger makes by itself is that one key signed two statements for one
coordinate. The journal, the bond handlers and the planner are those of the ledger service.
"""

from __future__ import annotations

from collections.abc import Iterator
from itertools import count
from types import SimpleNamespace
from typing import Any

import pytest
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.errors import ReasonCode
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_core.vouch.bond import LOSS_UNIT
from wwaa_core.wwap import observation, unsigned_envelope
from wwaa_ledger.evidence import build_equivocation_evidence
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.drills.decisions import SLOT, UNIT, Actor, FixtureLedger, open_contract, reference
from wwaa_services.ledger_node.sequencer import translation


class Case:
    """The seller has posted a bond of twenty agreed losses, and the buyer has paid for one service."""

    def __init__(self) -> None:
        self.book = FixtureLedger(SigningProfile.TEST_128F)
        self.seller, self.buyer = Actor("rhost"), Actor("rguest")
        self.names = count()
        self.genesis = SimpleNamespace(
            ledger=SimpleNamespace(
                issuer=LEDGER_PRINCIPAL, execution_domain_digest=reference("isolated-fixture"), **UNIT
            ),
            validators=SimpleNamespace(signing_profile=SigningProfile.TEST_128F),
        )
        self.meta = translation.ReplicaMetadata()
        for actor in (self.buyer, self.seller):
            self.meta.account_policy_states[actor.name] = actor.snapshot.policy_state
            self.meta.account_keysets[actor.name] = actor.snapshot.keyset
            self.meta.account_keys[actor.name] = actor.snapshot.keys
        self.cid = open_contract(self.book, self.buyer, self.seller, "rogue", LOSS_UNIT, 168, 20 * LOSS_UNIT)

    def says(self, what: str, slot: str = SLOT, role: str = "poc:observer", kind: str = "poc:service") -> tuple[dict[str, Any], dict[str, Any]]:
        """Return a statement and the seller's signature under it."""
        statement = observation(
            subject_ref=self.cid, role=role, kind=kind, observation_slot=slot,
            observed_at=0, measurements_digest=reference(what),
        )
        return statement["payload"], self.seller.signed(statement, f"says-{next(self.names)}")["att"][0]

    def report(self, first: tuple[dict, dict], second: tuple[dict, dict]) -> int:
        """Report a pair of statements, let the time for an answer pass, and return what the buyer got."""
        evidence = build_equivocation_evidence(first[0], first[1], second[0], second[1], self.seller.key)
        inline = {**evidence, "first_statement": first[0], "second_statement": second[0]}
        epoch = self.book.journal.clock()
        envelope = self.buyer.signed(
            unsigned_envelope("equivocation.evidence", inline), f"report-{next(self.names)}", epoch
        )
        staged = self.meta.clone()
        plan = translation.verify_and_plan_envelope(
            envelope, genesis=self.genesis, journal=self.book.journal, meta=staged
        )
        for tx in plan.transactions:
            self.book.journal.apply(tx.tx_header, tx.payload, tx.supplement)
        self.meta = staged
        before = self.balance(epoch + 1)  # what the buyer has already loses value until then
        translation.plan_and_apply_clock_advance(
            self.book.journal, self.meta, hours=1, idempotency_key=f"tick-{next(self.names)}", genesis=self.genesis
        )
        return self.balance(epoch + 1) - before

    def balance(self, epoch: int) -> int:
        row = self.book.journal.account("spendable:rguest")
        return 0 if row is None else value_at(Account(row.booked, row.ref_epoch), epoch)


@pytest.fixture()
def case() -> Iterator[Case]:
    made = Case()
    try:
        yield made
    finally:
        made.book.close()


def test_a_third_statement_is_no_second_loss(case: Case) -> None:
    """Three statements for one coordinate make three pairs. The agreed loss is owed once."""
    a, b, c = case.says("a"), case.says("b"), case.says("c")
    assert case.report(a, b) == LOSS_UNIT
    for pair in ((b, a), (a, c), (c, a), (b, c)):
        with pytest.raises(translation.TranslationRejected) as refused:
            case.report(*pair)
        assert refused.value.reason == ReasonCode.COORDINATE_ALREADY_SIGNED
    bond = case.book.journal.bond("bond_free:rhost")
    assert (bond.slashed_findings, bond.freeze_decision) == (1, None)


@pytest.mark.parametrize("label", [{"role": "poc:other"}, {"kind": "poc:other"}])
def test_another_label_makes_no_second_loss_of_one_slot(case: Case, label: dict[str, str]) -> None:
    """The seller chooses role and kind. The slot is the one that the terms name."""
    assert case.report(case.says("a"), case.says("b")) == LOSS_UNIT
    with pytest.raises(translation.TranslationRejected) as refused:
        case.report(case.says("a", **label), case.says("b", **label))
    assert refused.value.reason == ReasonCode.COORDINATE_ALREADY_SIGNED


def test_another_coordinate_is_another_breach(case: Case) -> None:
    """The schedule of the bond still grows with every coordinate at which the duty was broken."""
    assert case.report(case.says("a"), case.says("b")) == LOSS_UNIT
    assert case.report(case.says("a", "poc:s2"), case.says("b", "poc:s2")) == 4 * LOSS_UNIT


def test_the_slash_takes_nothing_from_the_lien_of_the_hold(case: Case) -> None:
    """The hold's own loss is paid from its lien by a disposition. The slash is for another duty."""
    before = case.book.journal.hold("rogue")
    assert case.report(case.says("a"), case.says("b")) == LOSS_UNIT
    assert case.book.journal.hold("rogue") == before
