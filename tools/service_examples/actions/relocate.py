"""A paid reservation when the entire seller machine disappears. Synthetic credits only."""
import argparse
import json
import secrets
import threading
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import book
from catalog import EXAMPLES, TASK
from example import (BUDGET, check, check_outcome, credit, decisions, offer_follow_up,
                     return_due, run_worker)
from live import Connection, serve, until_exit
from replacement import CheckedOffers, first_attempt, resume_purchase
from wwaa import Agent, Context
from wwaa.net.local import Crashed
from wwaa.rails import Clearing
from wwaa.service import RecordKeeper
from wwaa.signing import SystemClock
from wwaa.standard.encoding import digest, new_identifier
from wwaa.standard.identity import gather
from wwaa.store import Store


class Routes:
    """Use only the two invitations supplied by the test owner."""

    def __init__(self, keeper, seller):
        self.keeper, self.seller = Connection(keeper), Connection(seller)

    def send(self, locator, operation, body, **options):
        target = self.keeper if locator == self.keeper.url else self.seller
        return target.send(locator, operation, body, **options)


def offer_at(agent, offer, keeper, inventory):
    agent.desk.add_rail(Clearing(keeper["identity"], keeper["url"], ["test:credit"]))

    @agent.service("reserve-" + offer.service, kind="action", quote_seconds=60, price=credit(offer.units),
                   available=lambda: inventory("available", provider=agent.identity))
    def reserve(request: dict, context: Context) -> dict:
        scope = [agent.identity, context.caller, context.operation_key]
        result = inventory("reserve", scope=scope, service=context.service_id, request=request)
        if result is None:
            raise Crashed("The inventory worker did not answer")
        return result


def read_decision(agent, sale, request, inventory):
    """A replacement can look up the reservation. It cannot order a new one."""
    scope = [agent.identity, sale.caller, sale.operation_key]
    result = inventory("lookup", scope=scope, service=sale.service_id, request=request)
    if result is None:
        return None
    return agent.desk.deliver(sale.caller, sale.operation_key, result)


@contextmanager
def first_seller(home, owner, password, keeper, offer, inventory, host):
    with Agent.create(home, "seller", passphrase=password, transport=Connection(keeper)) as seller:
        seller.keys.export(owner / "export")
        with Store.create(owner / "quotes", clock=SystemClock()) as history:
            endpoint = CheckedOffers(seller, history.evidence)
            with serve(endpoint, host, lose=True) as address:
                offer_at(seller, offer, keeper, inventory)
                yield address


@contextmanager
def new_seller(home, owner, password, keeper, offer, inventory, first):
    url = urlsplit(first["url"])
    with Agent.move_from_lost_host(home, "seller", owner / "export", passphrase=password,
                                   transport=Connection(keeper)) as seller:
        check(seller.identity == first["identity"], "Changed seller")
        with serve(seller, url.hostname, url.port) as second:
            check(second["url"] == first["url"], "Changed address")
            offer_at(seller, offer, keeper, inventory)
            with Store.look(owner / "quotes", clock=SystemClock()) as history:
                report = seller.desk.recover(prior_quotes=history.evidence)
            check(report.complete and report.found == 1, "Expected the keeper's one unresolved sale")
            sale, = seller.desk.sales()
            check(sale.state == "unknown" and not sale.charged, "Charged before inventory answered")
            check(sale.service_id == "reserve-" + offer.service, "Unexpected service")
            delivered = read_decision(seller, sale, offer.request, inventory)
            check(delivered and delivered.state == "ready", "No matching inventory decision")
            yield second, seller


def buy(buyer, keeper, first, offer):
    buyer.add_account(keeper["url"])
    check({"record_keeper": keeper["identity"], "rail": "clearing"} in buyer.accounts,
          "Unexpected record keeper")
    check(buyer.add_provider(first["url"]) == first["identity"], "Unexpected seller")
    purchase = first_attempt(buyer, first["url"], offer, keeper["identity"])
    check(buyer.transport.seller.calls.count("accept") == 1, "Unexpected acceptance count")
    return purchase


def resume(buyer, second, offer, purchase):
    result = resume_purchase(buyer, second["url"], offer, purchase)
    calls = buyer.transport.seller.calls
    check("accept" not in calls and calls.count("lookup") == 1, "Expected one lookup")
    return json.loads(result.content), digest(result.receipt)


def interrupted(home, owner, password, keeper, offer, path, pipe):
    """The worker exits after its commit. The HTTPS seller exits before replying."""
    def inventory(command, **values):
        if command == "available":
            return book.available(path, values["provider"], offer)
        check(command == "reserve", "Unexpected inventory command")
        return run_worker(path, values, lose=True)

    with first_seller(home, owner, password, keeper, offer, inventory, "127.0.0.1") as invitation:
        pipe.send(invitation)
        threading.Event().wait(180)


def confirm_buyer(store, caller, ask_owner):
    """WIR-021. Use a direct, authenticated channel to the buyer's owner after the loss."""
    nonce = new_identifier()
    asked = store.clock.now()
    reply, keys = ask_owner(nonce)
    check(reply == nonce, "Stale reply from the buyer's owner")
    fresh = gather(keys)
    check(set(fresh.states) == {caller}, "Wrong buyer")
    current = store.evidence.learn(keys).state(caller)
    current.require_usable()
    check(current.sequence == fresh.state(caller).sequence, "Older buyer keys")
    store.evidence.confirm(caller, asked_at=asked)


def finish_booking(path, keeper, seller, buyer, address, offer, purchase, booking, dispute):
    """The reservation is settled. Give the app access to its normal follow-up services."""
    # This driver can ask the test owner directly. A nonce alone would not authenticate a remote owner.
    confirm_buyer(seller.store, buyer.identity, lambda nonce: (nonce, buyer.keys.evidence()))
    offer_follow_up(seller, path, offer)
    states, returned = decisions(path, seller.identity, offer, booking,
                                 lambda *args: buyer.ask(address, *args), dispute=dispute)
    if returned:
        return_due(path, seller, lose_confirmation=True)
        check(len(book.due(path, seller.identity)) == 1, "Expected an unconfirmed refund")
        return_due(path, seller)
        buyer.refresh_payment(purchase)
    reply = buyer.ask(address, "status-" + offer.service, {"booking": booking["booking"]}, new=True)
    state = json.loads(reply.content)
    check(state["id"] == booking["booking"], "Another booking")
    net = check_outcome(path, seller.identity, offer, buyer, purchase, states, returned, state)
    sale, = (s for s in seller.desk.sales() if s.charged)
    check(sale.caller == buyer.identity and sale.operation_key == purchase.operation_key
          and sale.charged == credit(offer.units) and sale.charged - sale.returned == net
          and digest(sale.receipt) == digest(buyer.result(purchase).receipt), "Final receipt mismatch")
    paid = keeper.accounts.balance(seller.identity, "test:credit")
    left = keeper.accounts.balance(buyer.identity, "test:credit")
    check(paid.held == left.held == credit(0) and paid.free == net and left.free == buyer.wallet.available,
          "Final balances disagree")
    return {"states": states, "refund": state["refund"], "net": str(net), "left": str(left.free)}


def lose_host(root, keeper, card, offer, *, finish=False, dispute=False):
    password, buyer_key = secrets.token_urlsafe(), secrets.token_urlsafe()
    path, owner = root / "stock.db", root / "owner"
    owner.mkdir()
    book.create(path)
    with TemporaryDirectory() as lost:
        with until_exit(interrupted, Path(lost) / "desk", owner, password, card, offer, path) as first:
            with Agent.create(root / "buyer", "buyer", passphrase=buyer_key, limit=credit(BUDGET),
                              transport=Routes(card, first)) as buyer:
                keeper.accounts.pay_in(buyer.identity, credit(BUDGET), name="initial")
                purchase = buy(buyer, card, first, offer)
                caller = buyer.identity
    check(not Path(lost).exists(), "Original seller folder survived")
    check(keeper.accounts.balance(caller, "test:credit").held == credit(offer.units), "Missing hold")
    scope = [first["identity"], caller, purchase.operation_key]
    original = book.lookup(path, scope, purchase.service_id, offer.request)
    check(original and original["state"] == offer.initial, "Missing reservation")
    reads = []

    def read_only(command, **values):
        check(command == "lookup" and values["scope"] == scope, "Unexpected inventory command")
        reads.append(command)
        return book.lookup(path, **values)

    with new_seller(root / "new", owner, password, card, offer, read_only, first) as (second, seller):
        with Agent.open(root / "buyer", passphrase=buyer_key, transport=Routes(card, second)) as buyer:
            content, receipt = resume(buyer, second, offer, purchase)
            sale, = seller.desk.sales()
            check(receipt == digest(sale.receipt) and sale.charged == credit(offer.units)
                  and sale.operation_key == purchase.operation_key and sale.receipt["issuer"] == keeper.identity,
                  "Different receipt or charge")
            check(reads == ["lookup"] and content == original and book.count_bookings(path, seller.identity) == 1
                  and not book.available(path, seller.identity, offer), "Different reservation")
            paid = keeper.accounts.balance(seller.identity, "test:credit")
            left = keeper.accounts.balance(caller, "test:credit")
            check(left.held == paid.held == credit(0) and paid.free == sale.charged
                  and left.free == buyer.wallet.available, "Balances disagree")
            result = {"app": offer.name, "bookings": 1, "paid": str(paid.free), "left": str(left.free),
                      "lookups": buyer.transport.seller.calls.count("lookup")}
            if finish or dispute:
                result["outcome"] = finish_booking(path, keeper, seller, buyer, second["url"],
                                                   offer, purchase, content, dispute)
                check(reads == ["lookup"], "Reopened the original reservation")
            return result


def exercise(offer, *, finish=False, dispute=False):
    with TemporaryDirectory() as folder:
        root = Path(folder)
        with Agent.create(root / "bank", "keeper", passphrase=secrets.token_urlsafe()) as bank:
            keeper = RecordKeeper(name="keeper", store=bank.store, signer=bank.signer,
                                  assets={"test:credit": 2}, terms="Synthetic credits only.")
            with serve(keeper, "127.0.0.1") as card:
                return lose_host(root, keeper, card, offer, finish=finish, dispute=dispute)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", choices=EXAMPLES, nargs="?")
    parser.add_argument("--finish", action="store_true", help="Follow the recovered booking to its final outcome")
    parser.add_argument("--dispute", action="store_true", help="Finish OpenWork with a disputed submission")
    args = parser.parse_args()
    if args.dispute and args.app != TASK.name:
        parser.error("Use --dispute with OpenWork")
    for item in [EXAMPLES[args.app]] if args.app else EXAMPLES.values():
        print(json.dumps(exercise(item, finish=args.finish, dispute=args.dispute)), flush=True)
