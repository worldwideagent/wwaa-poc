"""Synthetic commitments over signed WWAP Core operations. Only test credits exist."""
import argparse
import json
import os
import secrets
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory

import book
import discovery
from catalog import EXAMPLES, LAMP, RIDE, ROOM, TASK, evidence, refund_units, releases
from wwaa import Context, LocalNetwork, Money, OutcomeUnknown, StillWorking
from wwaa.errors import NoReply, Unreachable
from wwaa.net.local import Crashed
from wwaa.service import CouldNotComplete

BUDGET = 2000
WORK = b"Sample illustration for the cover"


def credit(units):
    return Money.units(units, "test:credit", exponent=2)


def save_order(path, buyer, provider, offer):
    """One explicit customer decision. Write it before asking for a quote."""
    order = {"buyer": buyer.identity, "provider": provider, "service": "reserve-" + offer.service,
             "request": offer.request, "maximum": offer.units, "tag": secrets.token_hex(16)}
    with open(path, "x", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)) as file:
        json.dump(order, file, allow_nan=False)
        file.flush()
        os.fsync(file.fileno())


def place_order(path, buyer):
    """Use only the customer's saved choice, even after a restart or a listing change."""
    order = json.loads(path.read_bytes())
    if order["buyer"] != buyer.identity or not order["tag"]:
        raise ValueError("Choose a saved order for this buyer")
    return buyer.ask(order["provider"], order["service"], order["request"],
                     tag=order["tag"], limit=credit(order["maximum"]))


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def dispatch(path, provider, context, request, *, lose=False):
    call = {"scope": [provider, context.caller, context.operation_key],
            "service": context.service_id, "request": request}
    return run_worker(path, call, lose=lose)


def run_worker(path, call, *, lose=False):
    process = subprocess.run([sys.executable, "-E", "-s", "-B", book.__file__, str(path),
                              "lose-reply" if lose else "send"],
                             input=book.encode(call).encode(), stdout=subprocess.PIPE, timeout=15)
    if process.returncode == book.REFUSED:
        raise CouldNotComplete("The application declined this action")
    if process.returncode == book.LOST and lose:
        # The worker really exited. The local transport now simulates a provider outage too.
        raise Crashed("No response after the worker committed")
    process.check_returncode()
    return json.loads(process.stdout)


def offer_services(agent, path, offer, *, lose=False):
    """Only the verified buyer identity and operation key enter the application from Context."""
    name = offer.service

    @agent.service("reserve-" + name, kind="action", quote_seconds=60, price=credit(offer.units),
                   available=lambda: book.available(path, agent.identity, offer))
    def reserve(request: dict, context: Context) -> dict:
        return dispatch(path, agent.identity, context, request, lose=lose)

    offer_follow_up(agent, path, offer)


def offer_follow_up(agent, path, offer):
    """Use the existing decision store for customer actions and status."""
    name = offer.service

    @agent.service("manage-" + name, kind="action")
    def manage(request: dict, context: Context) -> dict:
        return dispatch(path, agent.identity, context, request)

    @agent.service("status-" + name)
    def status(request: dict, context: Context) -> dict:
        try:
            return book.status(path, agent.identity, context.caller, name, request.get("booking"))
        except book.Declined as error:
            raise CouldNotComplete("Booking unavailable") from error


def reconcile(path, seller, sale, request):
    """Only a known committed effect permits delivery. An absent row leaves the purchase unresolved."""
    scope = (seller.identity, sale.caller, sale.operation_key)
    result = book.lookup(path, scope, sale.service_id, request)
    if result is None:
        return None
    return seller.desk.deliver(sale.caller, sale.operation_key, result)


def return_due(path, seller, *, lose_confirmation=False):
    """The signed return target is cumulative. A crash can leave the same target outstanding."""
    for row in book.due(path, seller.identity):
        units = refund_units(row["service"], row["state"], json.loads(row["request"]))
        total = None if units is None else credit(units)
        sale = seller.desk.refund(row["customer"], row["purchase"], total=total)
        if lose_confirmation:
            return
        # Use the recorded sale even if the listing has vanished or its price changed.
        if (sale.service_id == "reserve-" + row["service"] and sale.charged
                and sale.charged == sale.price and sale.returned == (sale.price if total is None else total)
                and not sale.to_return):
            book.confirmed(path, seller.identity, row["id"])


def reserve_after_loss(net, path, offer, directories=None):
    roles = ("mesh", "offer", "serve", "record-payment")
    seller = net.agent("seller", purposes=roles) if directories else net.agent("seller")
    buyer = net.agent("customer", limit=credit(BUDGET))
    offer_services(seller, path, offer, lose=True)
    service = "reserve-" + offer.service
    provider = directories.discover(seller, buyer, offer, service) if directories else seller
    quote = buyer.quote(provider, service, offer.request)
    check(quote.price == credit(offer.units), "Different price")
    try:
        buyer.accept(quote, limit=quote.price, wait=0)
    except (NoReply, Unreachable, StillWorking, OutcomeUnknown):
        pass
    else:
        raise RuntimeError("The lost reply reached the customer")
    key = quote.operation_key
    check(buyer.operation(key).spent == credit(0), "Charged before delivery")
    check(not book.available(path, seller.identity, offer), "The worker did not reserve the item")

    seller = net.restart("seller")
    buyer = net.restart("customer")
    offer_services(seller, path, offer)
    observed = {}
    if directories:
        observed = directories.withdraw(seller)
        check(not any(m.operation == "lookup" for m in net.messages), "The buyer already looked up the result")
    pending = seller.desk.sales("unknown")
    check(len(pending) == 1 and pending[0].operation_key == key, "Expected one interrupted action")
    check(pending[0].caller == buyer.identity and not pending[0].charged, "Wrong caller or premature charge")
    sale = reconcile(path, seller, pending[0], offer.request)
    check(sale and sale.state == "ready", "There is no confirmed application result")
    received = buyer.ask(seller, service, offer.request)
    replay = buyer.ask(seller, service, offer.request)
    check(received.continued and replay.continued and received.operation.operation_key == key,
          "Recovery bought a second reservation")
    check(received.paid == quote.price and received.content == replay.content, "Recovery changed the answer")
    check(len(buyer.history()) == 1 and len(seller.desk.sales()) == 1, "More than one purchase")
    check(any(m.operation == "lookup" for m in net.messages), "The buyer did not ask for the outcome")
    return seller, buyer, received, observed


def decisions(path, provider, offer, booking, ask, *, dispute=False, complete_stay=False):
    """Provider steps happen locally. The buyer sends only customer requests."""
    reference = booking["booking"]
    states = [booking["state"]]
    check(states[0] == offer.initial, "Wrong initial decision")

    def customer(action, **details):
        request = {"booking": reference, "action": action, **details}
        result = ask("manage-" + offer.service, request)
        replay = ask("manage-" + offer.service, request)
        check(replay.continued and result.operation.operation_key == replay.operation.operation_key
              and result.content == replay.content and not result.paid,
              "A customer decision was repeated")
        states.append(json.loads(result.content)["state"])

    def operator(action, content=None):
        row = book.fulfil(path, provider, reference, action, content)
        states.append(row["state"])

    if offer == RIDE:
        operator("pickup")
        operator("finish")
    elif offer == ROOM and complete_stay:
        operator("check-in")
        operator("check-out")
    elif offer == ROOM:
        customer("cancel")
    elif offer == LAMP:
        operator("ship")
        customer("return")
    elif offer == TASK:
        operator("submit", WORK)
        status = ask("status-work", {"booking": reference})
        proof = json.loads(status.content)["proof"]
        check(proof == evidence(WORK), "The submitted work differs")
        customer("dispute" if dispute else "approve", proof=proof)
        if dispute:
            operator("grant-refund")

    target = refund_units(offer.service, states[-1], booking["details"])
    return states, offer.units if target is None else target


def check_outcome(path, provider, offer, buyer, operation, states, returned, state):
    check(state["state"] == states[-1], "Old status after a lost reply")
    check(state["refund"] == ("confirmed" if returned else "none"), "Wrong refund status")
    check(book.available(path, provider, offer) == releases(offer.service, state["state"]),
          "Availability disagrees with the final decision")
    check(book.count_bookings(path, provider) == 1, "Expected one booking")
    spent = buyer.result(operation).paid
    check(spent == credit(offer.units - returned), "Wrong net charge")
    check(buyer.wallet.available == credit(BUDGET) - spent, "The wallet does not balance")
    check(not buyer.open_operations(), "A purchase stayed open")
    return spent


def exercise(offer, *, dispute=False, mesh=False, complete_stay=False):
    with TemporaryDirectory() as folder, LocalNetwork() as net:
        path = Path(folder) / "business.db"
        book.create(path)
        with discovery.directories(net) if mesh else nullcontext() as directories:
            seller, buyer, paid, observed = reserve_after_loss(net, path, offer, directories)
        booking = json.loads(paid.content)
        states, returned = decisions(path, seller.identity, offer, booking,
                                     lambda *args: buyer.ask(seller, *args), dispute=dispute, complete_stay=complete_stay)
        if returned:
            return_due(path, seller, lose_confirmation=True)
            check(len(book.due(path, seller.identity)) == 1, "The local confirmation should still be missing")
            seller = net.restart("seller")
            offer_services(seller, path, offer)
            return_due(path, seller)
            check(not book.due(path, seller.identity), "Refund still outstanding")
            buyer.refresh_payment(paid.operation)

        net.drop_reply(operation="accept")
        final = buyer.ask(seller, "status-" + offer.service, {"booking": booking["booking"]}, new=True)
        state = json.loads(final.content)
        net.stop("seller")
        spent = check_outcome(path, seller.identity, offer, buyer, paid.operation, states, returned, state)
        return {"app": offer.name, **observed, "after_loss": "unknown", "recovered_by": "lookup",
                "states": states, "bookings": 1, "test_credit": {"charged": str(paid.paid),
                "refund": state["refund"], "net": str(spent)}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", nargs="?", choices=EXAMPLES)
    parser.add_argument("--dispute", action="store_true", help="Dispute the OpenWork submission")
    parser.add_argument("--complete-stay", action="store_true", help="Check out of OpenStay and recover the deposit")
    parser.add_argument("--mesh", action="store_true", help="Check two temporary directories on loopback")
    options = parser.parse_args()
    if options.dispute and options.app != TASK.name:
        parser.error("Use --dispute with OpenWork")
    if options.complete_stay and options.app != ROOM.name:
        parser.error("Use --complete-stay with OpenStay")
    apps = [EXAMPLES[options.app]] if options.app else EXAMPLES.values()
    for item in apps:
        result = exercise(item, dispute=options.dispute, mesh=options.mesh, complete_stay=options.complete_stay)
        print(json.dumps(result, indent=2))
