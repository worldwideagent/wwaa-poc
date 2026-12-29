"""Lose a seller's working folder after an inventory commit. Test credits only."""
import argparse
import json
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory

import book
from catalog import EXAMPLES
from example import BUDGET, check, credit, offer_services, reconcile
from wwaa import Agent, LocalNetwork, OutcomeUnknown, StillWorking
from wwaa.errors import NoReply, Unreachable
from wwaa.rails import Clearing
from wwaa.service import RecordKeeper
from wwaa.standard.encoding import digest
from wwaa.store import Store


class CheckedOffers:
    """Keep evidence separately before the signed quote leaves the seller."""

    def __init__(self, seller, history):
        self.seller = seller
        self.history = history
        self.identity = seller.identity
        self.endpoints = seller.endpoints

    def handle(self, operation, body):
        reply = self.seller.handle(operation, body)
        if operation == "quote":
            checked = self.history.verify(reply["record"], "wwap.quote", evidence=reply["evidence"],
                                          known_extensions={"subject-to-availability/1"})
            check(checked.signer == self.seller.identity, "Different seller")
            self.history.remember(checked)
        return reply


def accounts(net, bank, buyer, *, name="keeper", units=BUDGET):
    keeper = RecordKeeper(name=name, store=bank.store, signer=bank.signer, assets={"test:credit": 2},
                          terms="Synthetic credits only.", endpoints=bank.endpoints, transport=net.transport(name))
    net.attach(name, keeper)
    keeper.accounts.pay_in(buyer.identity, credit(units), name="initial")
    buyer.add_account(net.locator(name))
    return keeper


def first_attempt(buyer, address, offer, keeper):
    quote = buyer.quote(address, "reserve-" + offer.service, offer.request)
    check(quote.record_keeper == keeper and quote.price == credit(offer.units), "Unexpected quote")
    try:
        buyer.accept(quote, limit=quote.price, wait=0)
    except (NoReply, Unreachable, OutcomeUnknown, StillWorking):
        pass
    else:
        raise RuntimeError("The interrupted purchase returned an answer")
    purchase = buyer.operation(quote.operation_key)
    check(purchase.spent == credit(0), "Charged before delivery")
    return purchase


def resume_purchase(buyer, address, offer, purchase):
    """The buyer uses its own stored question. No second acceptance, booking or charge."""
    result = buyer.ask(address, purchase.service_id, offer.request)
    retry = buyer.ask(address, purchase.service_id, offer.request)
    check(result.continued and retry.continued and result.operation.operation_key == purchase.operation_key
          and result.operation.acceptance_digest == purchase.acceptance_digest, "Another purchase")
    check(result.content == retry.content, "Another reservation")
    check(result.paid == credit(offer.units) and buyer.wallet.available == credit(BUDGET) - result.paid,
          "Incorrect buyer balance")
    check(len(buyer.history()) == 1 and not buyer.open_operations(), "Unfinished purchase")
    return result


def check_purchase(net, buyer, seller, keeper, inventory, offer, purchase, original):
    key, price = purchase.operation_key, credit(offer.units)
    result = resume_purchase(buyer, net.locator("seller"), offer, purchase)
    check(json.loads(result.content) == original, "Different inventory decision")
    calls = [m.operation for m in net.messages if m.sender == "customer" and m.to == "seller"]
    check(calls.count("accept") == calls.count("lookup") == 1, "Expected one acceptance and one lookup")
    sale, = seller.desk.sales()
    check(sale.operation_key == key and sale.charged == result.paid == price, "Unexpected charge")
    check(digest(result.receipt) == digest(sale.receipt) and result.receipt["issuer"] == keeper.identity,
          "The parties have different receipts")
    check(book.count_bookings(inventory, seller.identity) == 1
          and not book.available(inventory, seller.identity, offer), "Inventory changed")
    customer = keeper.accounts.balance(buyer.identity, "test:credit")
    provider = keeper.accounts.balance(seller.identity, "test:credit")
    check(customer.free == buyer.wallet.available == credit(BUDGET) - price and provider.free == price
          and customer.held == provider.held == credit(0), "The accounts do not balance")
    return {"app": offer.name, "bookings": 1, "paid": str(price), "buyer_left": str(customer.free),
            "seller_received": str(provider.free), "lookups": calls.count("lookup")}


def exercise(offer, *, interruptions=False):
    with LocalNetwork() as net, TemporaryDirectory() as outside, net.agent("keeper") as bank:
        inventory = Path(outside) / "book.db"
        backup, quotes = Path(outside) / "owner", Path(outside) / "quotes"
        book.create(inventory)
        buyer = net.agent("customer", limit=credit(BUDGET))
        keeper = accounts(net, bank, buyer)
        address = net.locator("seller")
        settings = dict(passphrase=secrets.token_urlsafe(), locator=address, quick=True,
                        clock=net.clock_of("seller"), transport=net.transport("seller"))

        def prepare(agent, *, lose=False):
            agent.desk.add_rail(Clearing(keeper.identity, net.locator("keeper"), ["test:credit"]))
            offer_services(agent, inventory, offer, lose=lose)

        # The owner's export predates the sale. Neither it nor the quote history
        # can say whether the last unit went to this customer.
        with TemporaryDirectory() as old, Store.create(quotes, clock=net.clock_of("witness")) as history:
            with Agent.create(Path(old) / "desk", "seller", **settings) as seller:
                seller.keys.export(backup)
                prepare(seller, lose=True)
                provider = seller.identity
                net.attach("seller", CheckedOffers(seller, history.evidence))
                purchase = first_attempt(buyer, address, offer, keeper.identity)
                balance = keeper.accounts.balance(buyer.identity, "test:credit")
                price = credit(offer.units)
                check(balance.held == price and balance.free == credit(BUDGET) - price, "Incorrect hold")
                net.stop("seller")
        check(not Path(old).exists(), "Original seller folder still exists")
        original = book.lookup(inventory, (provider, buyer.identity, purchase.operation_key),
                               purchase.service_id, offer.request)
        check(original and original["state"] == offer.initial, "No committed reservation")
        net.advance(4)
        buyer = net.restart("customer")
        with Agent.move_from_lost_host(Path(outside) / "replacement", "seller", backup, **settings) as replacement:
            check(replacement.identity == provider, "Seller changed")
            prepare(replacement)
            net.attach("seller", replacement)
            with Store.look(quotes, clock=net.clock_of("witness")) as history:
                if interruptions:
                    check(not replacement.desk.recover().complete, "No historical quote")
                    net.drop_reply(sender="seller", to="keeper", operation="open-operations")
                    incomplete = replacement.desk.recover(prior_quotes=history.evidence)
                    check(not incomplete.complete and not replacement.desk.sales(), "Incomplete keeper history")
                report = replacement.desk.recover(prior_quotes=history.evidence)
            check(report.complete and report.found == 1, "Expected exactly one recovered sale")
            sale, = replacement.desk.sales()
            check(sale.caller == buyer.identity and sale.operation_key == purchase.operation_key
                  and sale.service_id == purchase.service_id and sale.state == "unknown"
                  and sale.receipt["acceptance_digest"] == purchase.acceptance_digest, "Different sale")
            check(replacement.desk.recover().found == 0, "A second recovery found another sale")
            delivered = reconcile(inventory, replacement, sale, offer.request)
            check(delivered and delivered.state == "ready", "Missing inventory decision")
            return check_purchase(net, buyer, replacement, keeper, inventory, offer, purchase, original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", nargs="?", choices=EXAMPLES)
    args = parser.parse_args()
    for item in [EXAMPLES[args.app]] if args.app else EXAMPLES.values():
        print(json.dumps(exercise(item)), flush=True)
