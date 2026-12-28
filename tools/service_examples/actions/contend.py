"""Two valid quotes, one remaining unit, both replies lost. Use synthetic credits only."""
import argparse
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from urllib.parse import urlsplit

import book
from catalog import EXAMPLES
from example import BUDGET, check, credit, offer_services
from live import Connection, serve
from wwaa import Agent, OutcomeUnknown, StillWorking
from wwaa.errors import NoReply, NotDelivered


class Interrupt(Connection):
    """Wait for both signed acceptances and omit each response before it reaches its buyer."""

    def __init__(self, invitation, gate):
        super().__init__(invitation)
        self.gate = gate
        self.dropped = False

    def send(self, locator, operation, body, **options):
        if operation == "accept":
            self.gate.wait(timeout=45)
            super().send(locator, operation, body, **options)
            self.dropped = True
            raise NoReply("Lost the reply after the seller decided")
        return super().send(locator, operation, body, **options)


def compete(store, password, invitation, offer, gate):
    link = Interrupt(invitation, gate)
    with Agent.create(store, store.name, passphrase=password, transport=link, limit=credit(BUDGET)) as buyer:
        url = invitation["url"]
        check(buyer.add_provider(url) == invitation["identity"], "Unexpected provider")
        quote = buyer.quote(url, "reserve-" + offer.service, offer.request)
        check(quote.price == credit(offer.units), "Unexpected quote")
        check("subject-to-availability/1" in quote.record.get("critical_extensions", ()),
              "The quote promised to hold the item")
        try:
            buyer.accept(quote, limit=quote.price, wait=0)
        except (NoReply, OutcomeUnknown, StillWorking):
            pass
        else:
            raise RuntimeError("The interrupted purchase returned an answer")
        check(link.dropped and link.calls == ["manifest", "quote", "accept"], "Expected one lost reply")
        check(buyer.operation(quote.operation_key).spent == credit(0), "Unconfirmed charge")
        check(buyer.wallet.available == credit(BUDGET) - quote.price, "Expected a temporary hold")
        return buyer.identity, quote.operation_key


def recover(store, password, invitation, purchase, offer, booking):
    identity, key = purchase
    link = Connection(invitation)
    with Agent.open(store, passphrase=password, transport=link) as buyer:
        check(identity == buyer.identity, "Different customer")
        buyer.recover()
        for _ in range(2):
            try:
                answer = buyer.result(key)
            except NotDelivered:
                check(booking is None, "The worker reserved the item for the losing buyer")
                check(buyer.operation(key).state in ("failed", "refused"), "Unresolved decision")
                paid = credit(0)
            else:
                check(booking and json.loads(answer.content) == booking, "Answer differs from inventory")
                check(answer.operation.operation_key == key and answer.paid == credit(offer.units), "Wrong sale")
                paid = answer.paid
            check(buyer.wallet.available == credit(BUDGET) - paid, "Buyer balance changed")
        check(link.calls == ["lookup"], f"Expected just one lookup, saw {link.calls}")
        check(len(buyer.history()) == 1 and not buyer.open_operations(), "Unfinished purchase")
        return buyer.operation(key).state, paid


def exercise(offer):
    with TemporaryDirectory() as folder:
        root = Path(folder)
        path, store, password = root / "inventory.db", root / "seller", secrets.token_urlsafe()
        book.create(path)
        customers = [(root / name, secrets.token_urlsafe()) for name in ("customer-a", "customer-b")]
        host = "127.0.0.1"
        with Agent.create(store, "seller", passphrase=password) as seller, serve(seller, host) as first:
            offer_services(seller, path, offer)
            gate = Barrier(2)
            with ThreadPoolExecutor(max_workers=2) as pool:
                tasks = [pool.submit(compete, *customer, first, offer, gate) for customer in customers]
                purchases = [task.result() for task in tasks]
            check(len({key for _, key in purchases}) == 2, "Operation keys collided")

        with Agent.open(store, passphrase=password) as seller:
            check(book.count_bookings(path, seller.identity) == 1, "Expected one booking")
            check(not book.available(path, seller.identity, offer), "Inventory still available")
            with serve(seller, host, urlsplit(first["url"]).port) as second:
                check(second["identity"] == first["identity"] and second["url"] == first["url"], "Seller changed")
                results = []
                for customer, purchase in zip(customers, purchases, strict=True):
                    booking = book.lookup(path, (seller.identity, *purchase), "reserve-" + offer.service, offer.request)
                    results.append(recover(*customer, second, purchase, offer, booking))

            sales = {(s.caller, s.operation_key): s for s in seller.desk.sales()}
            check(set(sales) == set(purchases), "Seller and buyers disagree on purchases")
            for purchase, (state, paid) in zip(purchases, results, strict=True):
                sale = sales[purchase]
                check(sale.state == state and (sale.charged or credit(0)) == paid, "Settlement mismatch")
                check(all(value in (None, credit(0)) for value in (sale.still_chargeable, sale.returned)),
                      "Expected a final charge or no charge")
            check(sum((paid for _, paid in results), credit(0)) == credit(offer.units), "Wrong total")
            check(book.count_bookings(path, seller.identity) == 1, "A lookup created another booking")
            return {"app": offer.name, "states": sorted(state for state, _ in results), "bookings": 1,
                    "charges": sorted(str(paid) for _, paid in results)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", nargs="?", choices=EXAMPLES)
    args = parser.parse_args()
    for name in [args.app] if args.app else EXAMPLES:
        print(json.dumps(exercise(EXAMPLES[name])))
