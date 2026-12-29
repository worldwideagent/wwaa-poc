"""Recover one reservation over HTTPS after the inventory worker and seller both exit."""
import argparse
import base64
import json
import multiprocessing
import os
import secrets
import ssl
import threading
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import book
from catalog import EXAMPLES
from example import BUDGET, check, credit, offer_services, reconcile
from wwaa import Agent, OutcomeUnknown, StillWorking
from wwaa.errors import NoReply, Unreachable
from wwaa.net import Internet
from wwaa.net.http_server import HttpServer
from wwaa.net.local import Crashed
from wwaa.testing import make_certificate


@contextmanager
def serve(seller, host, port=0, *, lose=False):
    class Endpoint:
        def handle(self, operation, body):
            try:
                return seller.handle(operation, body)
            except Crashed:
                if lose:
                    os._exit(book.LOST)  # Child only. The inventory worker has already exited.
                raise

    cert = make_certificate(host)
    with HttpServer(Endpoint(), host=host, port=port, tls=cert.server) as server:
        seller.endpoints["https"] = [server.locator]
        root, = cert.client.get_ca_certs(binary_form=True)
        yield {"url": server.locator, "identity": seller.identity,
               "ca": base64.b64encode(root).decode("ascii")}


def interrupted(store, password, path, offer, host, pipe):
    with Agent.create(store, "seller", passphrase=password) as seller:
        with serve(seller, host, lose=True) as invitation:
            offer_services(seller, path, offer, lose=True)
            pipe.send(invitation)
            threading.Event().wait(180)


@contextmanager
def until_exit(target, *args):
    """The original seller sends its invitation on a private pipe and exits after the commit."""
    ctx = multiprocessing.get_context("spawn")
    reader, writer = ctx.Pipe(duplex=False)
    worker = ctx.Process(target=target, args=(*args, writer))
    with reader, writer:
        worker.start()
        writer.close()
        try:
            check(reader.poll(90), "Seller startup timed out")
            yield reader.recv()
            worker.join(90)
            check(worker.exitcode == book.LOST, "Seller did not exit after the worker")
        finally:
            if worker.is_alive():
                worker.terminate()
            worker.join()


def provider(offer, host="127.0.0.1"):
    """Give the test driver a trusted invitation before and after the interruption."""
    with TemporaryDirectory() as folder:
        path, store = Path(folder) / "business.db", Path(folder) / "seller"
        book.create(path)
        password = secrets.token_urlsafe()
        with until_exit(interrupted, store, password, path, offer, host) as first:
            yield first

        with Agent.open(store, passphrase=password) as seller:
            check(not book.available(path, seller.identity, offer), "Still available after restart")
            sale, = seller.desk.sales()
            check(sale.state == "unknown" and not sale.charged, "Expected one unresolved sale")
            with serve(seller, host, urlsplit(first["url"]).port) as address:
                offer_services(seller, path, offer)
                decision = reconcile(path, seller, sale, offer.request)
                check(decision and decision.state == "ready", "Missing inventory decision")
                yield address
            settled, = seller.desk.sales()
            check(settled.operation_key == sale.operation_key and settled.charged == credit(offer.units),
                  "The seller recorded a different purchase")
            check(book.count_bookings(path, seller.identity) == 1, "Expected one reservation")
            scope = (seller.identity, settled.caller, settled.operation_key)
            result = book.lookup(path, scope, "reserve-" + offer.service, offer.request)
            yield {"bookings": 1, "seller_charge": str(settled.charged),
                   "seller_operation": settled.operation_key, "seller_booking": result["booking"]}


class Connection(Internet):
    def __init__(self, invitation):
        root = base64.b64decode(invitation["ca"], validate=True)
        super().__init__(tls=ssl.create_default_context(cadata=root), private=True)
        self.url = invitation["url"]
        self.calls = []

    def send(self, locator, operation, body, **options):
        check(locator == self.url, "Unexpected route")
        self.calls.append(operation)
        return super().send(locator, operation, body, **options)


def purchase(offer, first, restart):
    service = "reserve-" + offer.service
    url = first["url"]
    with TemporaryDirectory() as folder:
        store, password = Path(folder) / "buyer", secrets.token_urlsafe()
        before = Connection(first)
        with Agent.create(store, "customer", passphrase=password, transport=before,
                          limit=credit(BUDGET)) as buyer:
            check(buyer.add_provider(url) == first["identity"], "Unexpected seller")
            quote = buyer.quote(url, service, offer.request)
            check(quote.price == credit(offer.units), "Unexpected price")
            try:
                buyer.accept(quote, limit=quote.price, wait=0)
            except (NoReply, Unreachable, OutcomeUnknown, StillWorking):
                pass
            else:
                raise RuntimeError("The interrupted call returned an answer")
            key = quote.operation_key
            check(buyer.operation(key).spent == credit(0), "Charged before delivery")

        second = restart()
        check(second["identity"] == first["identity"] and second["url"] == url, "Seller changed")
        after = Connection(second)
        with Agent.open(store, passphrase=password, transport=after) as buyer:
            result = buyer.ask(url, service, offer.request)
            replay = buyer.ask(url, service, offer.request)
            check(result.continued and replay.continued and result.operation.operation_key == key,
                  "Recovery started a different purchase")
            check(result.content == replay.content and json.loads(result.content)["state"] == offer.initial,
                  "Reservation changed")
            check(before.calls.count("accept") == 1 and "accept" not in after.calls
                  and after.calls.count("lookup") == 1, "Expected one acceptance and one lookup")
            check(len(buyer.history()) == 1 and not buyer.open_operations(), "Wrong purchase history")
            check(result.paid == quote.price and buyer.wallet.available == credit(BUDGET) - quote.price,
                  "Wrong buyer balance")
            return {"app": offer.name, "before": before.calls, "after": after.calls, "buyer_paid": str(result.paid)}


def exercise(offer):
    with closing(provider(offer)) as seller:
        result = purchase(offer, next(seller), lambda: next(seller))
        return {**result, **next(seller)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", nargs="?", choices=EXAMPLES)
    args = parser.parse_args()
    for item in [EXAMPLES[args.app]] if args.app else EXAMPLES.values():
        print(json.dumps(exercise(item)), flush=True)
