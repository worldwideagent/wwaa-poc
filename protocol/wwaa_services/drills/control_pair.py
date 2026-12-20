"""RT5. Compare the funded sham transaction with a separately funded idle pair."""

from __future__ import annotations

from contextlib import closing

from wwaa_core.demurrage_q64 import Account, decay_at
from wwaa_core.types import validate
from wwaa_core.vouch.holds import carry_lien
from wwaa_core.wwap import hold_instruction
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.quorum import SigningProfile

from wwaa_services.drills.decisions import Actor, FixtureLedger, open_contract, record_id, reference, require

PRINCIPAL = 10_000_000_000
LIMIT = 1_440
BREACH_EPOCH = 1_416


def _credit(journal: Journal, tx: str, account: str) -> int:
    """Read an actual credit, independently of the handler's computed effects."""
    return sum(
        int(row["amount"]) for row in journal.postings_for(tx)
        if row["direction"] == "CREDIT" and row["account_ref"] == account
    )


def _sweep_idle(book: FixtureLedger, owner: str) -> int:
    source = "spendable:" + owner
    account = book.journal.account(source)
    epoch = book.journal.clock()
    decay = decay_at(Account(account.booked, account.ref_epoch), epoch)
    tx = "sweep-" + owner
    book.apply(tx, "DEMURRAGE_SWEEP", {
        "source_account": source, "collector_account": "commons:collector", "amount": str(decay),
        "policy_digest": reference("fixture-decay"), "interval_epochs": str(epoch - account.ref_epoch),
        "balance_version": str(account.version), "accrual_key": tx,
    })
    return _credit(book.journal, tx, "commons:collector")


def _run(profile: SigningProfile) -> dict:
    with closing(FixtureLedger(profile)) as book:
        buyer, seller = Actor("syb_buyer"), Actor("syb_seller")
        journal = book.journal
        cid = open_contract(book, buyer, seller, "sham", PRINCIPAL, LIMIT, carry_lien(PRINCIPAL, 0, LIMIT))
        hold = journal.hold("sham")
        initial = hold.booked + hold.lien_booked
        book.issue("idle_buyer", hold.booked)
        book.issue("idle_seller", hold.lien_booked)
        book.seal()
        book.advance(BREACH_EPOCH)
        require(journal.clock() == BREACH_EPOCH, "incorrect elapsed hours")

        instruction = hold_instruction(
            hold_id=hold.hold_id, op="HOLD_REFUND_BREACH", amount=hold.booked, basis_digest=cid,
        )
        signatures = [
            actor.signed(instruction, "breach-" + actor.name, journal.clock())["att"][0]
            for actor in (buyer, seller)
        ]
        require(signatures[0]["key_id"] != signatures[1]["key_id"], "buyer and seller keys coincide")
        agreement = validate("wwap.envelope", {**instruction, "att": signatures})
        refund = book.apply("refund", "HOLD_REFUND_BREACH", {
            "hold_id": hold.hold_id, "hold_account": hold.hold_account, "payer_account": hold.payer_account,
            "amount": agreement["payload"]["amount"], "basis_digest": record_id("wwap.envelope", agreement),
        }, signer=seller.name)
        payer = _credit(journal, "refund", hold.payer_account)
        returned = _credit(journal, "refund", hold.bond_account)
        pair_loss = initial - payer - returned
        collector = _credit(journal, "refund", "commons:collector")
        idle_loss = _sweep_idle(book, "idle_buyer") + _sweep_idle(book, "idle_seller")
        idle_left = sum(journal.account("spendable:" + name).booked for name in ("idle_buyer", "idle_seller"))
        require(payer == hold.booked and journal.hold(hold.hold_id).status == "refunded", "refund incomplete")
        require(pair_loss == collector == idle_loss == initial - idle_left > 0, "pair losses differ")
        require(journal.account("commons:collector").booked == collector + idle_loss, "collector did not balance")
        book.seal()
        return {
            "principal": hold.principal, "locked": hold.booked, "lien": hold.lien_booked,
            "terminal_epoch": journal.clock(), "hold_decay": refund.effects["hold_decay"],
            "lien_decay": refund.effects["lien_decay"], "payer_recovered": payer,
            "seller_returned": returned, "pair_loss": pair_loss, "control_pair_loss": idle_loss,
            "collector_gain": collector, "height": book.height, "checkpoint": book.checkpoint,
            "signing_profile": profile.value,
        }


def check(*, profile: SigningProfile = SigningProfile.PRODUCTION_128S) -> dict:
    """Report a permitted breach refund and the measured cost of the sham."""
    try:
        result = _run(profile)
    except (ValueError, JournalError, ArithmeticError) as exc:
        return {"status": "failed", "verdict": "INDETERMINATE", "reason_codes": [],
                "observed_outcome": f"Control pair failed ({type(exc).__name__})."}
    return {
        "status": "passed", "verdict": "ALLOW", "reason_codes": [],
        "observed_outcome": (
            f"Both parties signed the refund. The trading pair lost {result['pair_loss']:,} units "
            f"and the idle pair lost {result['control_pair_loss']:,} units over {result['terminal_epoch']:,} hours. "
            f"Isolated checkpoints use {profile.value}."
        ),
        "block_height": result["height"], "ledger_journal_ref": result["checkpoint"], "metrics": result,
    }
