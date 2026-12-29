"""One spending limit across four independent sellers. Local test credits only."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import book
from catalog import EXAMPLES, LAMP, RIDE, ROOM, TASK
from example import check, credit, decisions, offer_services, reconcile, return_due
from wwaa import LocalNetwork, OutcomeUnknown, StillWorking
from wwaa.errors import ApprovalNeeded, NoReply, Unreachable
from wwaa.rails import Clearing
from wwaa.service import RecordKeeper

LIMIT = RIDE.units + LAMP.units + TASK.units


def request(buyer, seller, offer):
    # ask follows the standing limit. Explicit owner approval would override it.
    return buyer.ask(seller, "reserve-" + offer.service, offer.request, wait=0)


def accepts(net, offer):
    return sum(m.sender == "buyer" and m.to == offer.service and m.operation == "accept" for m in net.messages)


def check_limit(buyer, seller, net, path):
    try:
        request(buyer, seller, TASK)
    except ApprovalNeeded as error:
        check(error.quote.price == credit(TASK.units), "Unexpected job price")
    else:
        raise RuntimeError("The job exceeded the shared budget")
    check(accepts(net, TASK) == 0, "An acceptance was sent before the refund")
    check(book.count_bookings(path, seller.identity) == 0, "The job started too early")


def lose_refresh(net, buyer, key):
    net.drop_reply(sender="buyer", to="bank", operation="lookup")
    try:
        buyer.refresh_payment(key)
    except NoReply:
        return net.restart("buyer")
    raise RuntimeError("Expected a lost payment reply")


def exercise(*, dispute=False):
    with TemporaryDirectory() as folder, LocalNetwork() as net:
        buyer = net.agent("buyer", limit=credit(LIMIT))
        bank = net.agent("bank")
        keeper = RecordKeeper(name="bank", store=bank.store, signer=bank.signer, endpoints=bank.endpoints,
                              transport=net.transport("bank"), terms="Synthetic credits only.", assets={"test:credit": 2})
        net.attach("bank", keeper)
        keeper.accounts.pay_in(buyer.identity, credit(LIMIT), name="initial")
        buyer.add_account(net.locator("bank"))
        paths, sellers, bookings, available = {}, {}, {}, {}

        def seller_for(offer, *, reopen=False):
            name = offer.service
            seller = net.restart(name) if reopen else net.agent(name)
            seller.desk.add_rail(Clearing(keeper.identity, net.locator("bank"), ["test:credit"]))
            offer_services(seller, paths[name], offer, lose=not reopen and offer != TASK)
            sellers[name] = seller
            return seller

        def balance(stage, held, spent):
            account = keeper.accounts.balance(buyer.identity, "test:credit")
            free = credit(LIMIT - held - spent)
            check(account.held == buyer.wallet.reserved["test:credit"] == credit(held), "Different holds")
            check(buyer.wallet.spent["test:credit"] == credit(spent), "Different charges")
            check(account.free == buyer.wallet.available["test:credit"] == free, "Different available balances")
            available[stage] = str(free)

        for offer in EXAMPLES.values():
            paths[offer.service] = Path(folder) / (offer.service + ".db")
            book.create(paths[offer.service])
            seller_for(offer)
        interrupted = (RIDE, ROOM, LAMP)
        for offer in interrupted:
            try:
                request(buyer, sellers[offer.service], offer)
            except (NoReply, Unreachable, StillWorking, OutcomeUnknown):
                continue
            raise RuntimeError("Expected a lost reservation reply")

        buyer = net.restart("buyer")
        total = sum(o.units for o in interrupted)
        check(len(buyer.open_operations()) == len(interrupted), "Missing pending reservation")
        balance("after_restart", total, 0)
        check_limit(buyer, sellers[TASK.service], net, paths[TASK.service])
        for offer in reversed(interrupted):
            seller = seller_for(offer, reopen=True)
            sale, = seller.desk.sales("unknown")
            check(reconcile(paths[offer.service], seller, sale, offer.request), "Missing reservation")
            result = request(buyer, seller, offer)
            check(result.continued and result.operation.operation_key == sale.operation_key
                  and accepts(net, offer) == 1, "Another purchase")
            bookings[offer.service] = result
        balance("after_lookups", 0, total)
        check(not buyer.open_operations(), "A lookup left an unknown booking")

        def finish(offer):
            nonlocal buyer
            path, seller, paid = paths[offer.service], sellers[offer.service], bookings[offer.service]
            key = paid.operation.operation_key
            states, refund = decisions(path, seller.identity, offer, json.loads(paid.content),
                                       lambda *args: buyer.ask(seller, *args), dispute=dispute and offer == TASK)
            if refund:
                return_due(path, seller, lose_confirmation=True)
                if offer == ROOM:
                    seller = seller_for(offer, reopen=True)
                    pending, = book.due(path, seller.identity)
                    check(pending["purchase"] == key, "Lost the outstanding refund")
                    free = keeper.accounts.balance(buyer.identity, "test:credit").free
                    check(free == credit(TASK.units), "The keeper did not return the stay price")
                    available["seller_restarted"] = str(buyer.wallet.available["test:credit"])
                return_due(path, seller)
                check(not book.due(path, seller.identity), "Refund still pending")
                if offer == ROOM:
                    # Reopen with only the last receipt the buyer actually received.
                    buyer = lose_refresh(net, buyer, key)
                    check(buyer.result(key).paid == credit(offer.units), "Lost the old receipt")
                    before = buyer.wallet.available["test:credit"]
                    check(before == credit(LIMIT - total), "Released an unobserved refund")
                    check(keeper.accounts.balance(buyer.identity, "test:credit").free == free,
                          "Retrying the refund changed the balance")
                    available["before_refresh"] = str(before)
                    check_limit(buyer, sellers[TASK.service], net, paths[TASK.service])
                buyer.refresh_payment(key)
            result = buyer.result(key)
            reservations = [sale.operation_key for sale in seller.desk.sales()
                            if sale.service_id == "reserve-" + offer.service]
            check(reservations == [key], "Expected only the original purchase")
            check(result.receipt["issuer"] == keeper.identity, "Unexpected record keeper")
            net_cost = result.paid
            check(net_cost == credit(0 if refund else offer.units), "Unexpected net cost")
            check(keeper.accounts.balance(seller.identity, "test:credit").free == net_cost, "Different seller balance")
            check(book.count_bookings(path, seller.identity) == 1, "Expected one reservation")
            return states[-1]

        outcomes = {ROOM.name: finish(ROOM)}
        balance("stay_refunded", 0, total - ROOM.units)
        bookings[TASK.service] = request(buyer, sellers[TASK.service], TASK)
        check(accepts(net, TASK) == 1, "Expected one job acceptance")
        balance("job_booked", 0, LIMIT)
        for offer in (RIDE, LAMP, TASK):
            outcomes[offer.name] = finish(offer)
        balance("finished", 0, RIDE.units + (0 if dispute else TASK.units))
        check(not buyer.open_operations(), "An operation stayed open")
        return {"limit": str(credit(LIMIT)), "available": available, "bookings": outcomes}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dispute", action="store_true")
    print(json.dumps(exercise(dispute=parser.parse_args().dispute)))
