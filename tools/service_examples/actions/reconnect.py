"""Recover four orders when the two sets of sellers and keepers are never reachable together."""
import argparse
import json
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory

import book
from catalog import LAMP, RIDE, ROOM, TASK
from example import BUDGET, check, credit, offer_services
from replacement import accounts
from shared import request
from wwaa import Agent, FileOwnerLog, LocalNetwork, OutcomeUnknown
from wwaa.errors import RecoverFirst
from wwaa.rails import Clearing

SIDES = {"east": (RIDE, ROOM), "west": (LAMP, TASK)}
DEPOSIT = BUDGET // 2  # hundredths of a test credit


def reserve_once(net, buyer, seller, offer):
    """Lose the last reply after the service accepts the order."""
    if offer != TASK:
        return request(buyer, seller, offer).operation.operation_key
    net.drop_reply(sender="customer", to=offer.service, operation="accept")
    net.drop_reply(sender="customer", operation="lookup", times=10)
    try:
        request(buyer, seller, offer)
    except OutcomeUnknown as lost:
        return lost.operation.operation_key
    finally:
        net.heal()
    raise RuntimeError("The missing reply reached the customer")


def exercise(first="east"):
    with TemporaryDirectory() as folder, LocalNetwork() as net:
        home = Path(folder)
        inventory = home / "inventory.db"
        book.create(inventory)
        password = secrets.token_urlsafe()
        buyer = net.agent("customer", passphrase=password, owner_log=FileOwnerLog(home / "owner"), limit=credit(BUDGET))
        buyer.keys.export(home / "export")
        owner = buyer.identity
        keepers, orders = {}, {}
        for side, offers in SIDES.items():
            keeper = accounts(net, net.agent(side), buyer, name=side, units=DEPOSIT)
            keepers[side] = keeper
            rail = Clearing(keeper.identity, net.locator(side), ["test:credit"])
            for offer in offers:
                seller = net.agent(offer.service)
                seller.desk.add_rail(rail)
                offer_services(seller, inventory, offer)
                key = reserve_once(net, buyer, seller, offer)
                orders[key] = (side, seller, offer)
        check(len(orders) == 4, "Expected four distinct purchases")
        buyer.close()
        net.stop("customer")

        def hide(side):
            net.heal()
            net.partition(["new"], [side, *(offer.service for offer in SIDES[side])])

        def settings():
            return {"passphrase": password, "owner_log": FileOwnerLog(home / "owner"), "clock": net.clock_of("new"),
                    "transport": net.transport("new"), "quick": True}

        def cost(side):
            return sum(offer.units for offer in SIDES[side])

        second, = SIDES.keys() - {first}
        hide(second)
        missing = {keepers[second].identity}
        missing.update(seller.identity for side, seller, _ in orders.values() if side == second)
        pending = {key for key, (side, _, _) in orders.items() if side == second}
        with Agent.move_from_lost_host(home / "new", "customer", home / "export", **settings()) as moved:
            check(moved.identity == owner and set(moved.missing()) == missing, "Wrong partners outstanding")
            check({p.operation_key for p in moved.open_operations()} == pending, "Wrong purchases outstanding")
            spent = moved.wallet.spent["test:credit"]
            reserved = moved.wallet.reserved["test:credit"]
            check((spent, reserved) == (credit(cost(first)), credit(cost(second))), "Wrong amounts at first contact")
            try:
                offer = SIDES[first][0]
                request(moved, net.locator(offer.service), offer)
            except RecoverFirst:
                pass
            else:
                raise RuntimeError("A purchase began while other orders were unresolved")

        # Keep the first answers on disk. Only the other two sellers and their keeper can answer now.
        previous = net.count("open-operations", sender="new", to=first)
        hide(first)
        with Agent.open(home / "new", **settings()) as moved:
            check(set(moved.missing()) == missing, "Forgot partial recovery after restart")
            report = moved.recover(wait=0)
            check(not report.silent and not moved.missing() and not moved.open_operations(), "Still incomplete")
            check(previous > 0 and net.count("open-operations", sender="new", to=first) == previous,
                  "Asked the first keeper for its completed list again")
            check({p.operation_key for p in moved.history()} == set(orders), "Different purchases after recovery")
            moved.set_limit(credit(BUDGET), credit(BUDGET), passphrase=password)
            payments, balances = {}, {}
            for key, (side, seller, offer) in orders.items():
                result = moved.result(key)
                original = book.lookup(inventory, (seller.identity, owner, key), "reserve-" + offer.service, offer.request)
                check(original and json.loads(result.content) == original, "Changed reservation")
                check(book.count_bookings(inventory, seller.identity) == 1, "Duplicate reservation")
                account = keepers[side].accounts.balance(seller.identity, "test:credit")
                check(account.free == result.paid == credit(offer.units) and account.held == credit(0), "Wrong charge")
                payments[offer.name] = str(result.paid)
            for side, keeper in keepers.items():
                account = keeper.accounts.balance(owner, "test:credit")
                check(account.free == credit(DEPOSIT - cost(side)) and account.held == credit(0), "Incorrect balance")
                balances[side] = str(account.free)
            total = cost(first) + cost(second)
            wallet = moved.wallet
            check(wallet.spent["test:credit"] == credit(total) and wallet.reserved["test:credit"] == credit(0)
                  and wallet.available["test:credit"] == credit(BUDGET - total), "Wallet did not reconcile")
            check(net.count("accept", sender="customer") == 4 and net.count("accept", sender="new") == 0,
                  "Expected one original acceptance per service")
            return {"first": first, "before_restart": {"spent": str(spent), "reserved": str(reserved)},
                    "orders": payments, "balances": balances, "available": str(wallet.available["test:credit"])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first", choices=SIDES, default="east")
    print(json.dumps(exercise(parser.parse_args().first)))
