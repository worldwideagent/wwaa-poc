"""A Node.js buyer, an SDK seller and a reservation that survives a lost HTTPS reply."""
import base64
import json
import secrets
import ssl
import subprocess
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import book
from catalog import EXAMPLES
from example import credit, offer_services
from live import provider, serve, until_exit
from wwaa import Agent
from wwaa.net.local import Crashed


def run_buyer(folder, address, order, action="exchange", *arguments):
    (folder / "order.json").write_text(json.dumps(order))
    port = 0
    if address:
        port = urlsplit(address["url"]).port
        cert = ssl.DER_cert_to_PEM_cert(base64.b64decode(address["ca"]))
        (folder / "ca.pem").write_text(cert)
    command = ["node", str(Path(__file__).with_name("buyer.mjs")), str(folder), str(port), action, *arguments]
    return subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)


def last_place(store, password, path, offer, pipe):
    """Let both customers accept before deciding either order. Drop both replies."""
    gate = threading.Barrier(2, timeout=45)
    turn = threading.Lock()
    with Agent.create(store, "seller", passphrase=password) as seller:
        class Counter:
            identity = seller.identity
            endpoints = seller.endpoints

            def handle(self, operation, body):
                if operation != "accept":
                    return seller.handle(operation, body)
                gate.wait()
                # The first decision takes the last place. The next sees it gone.
                with turn:
                    seller.handle(operation, body)
                gate.wait()
                raise Crashed("Both decisions are on disk")

        with serve(Counter(), "127.0.0.1", lose=True) as first:
            offer_services(seller, path, offer)
            pipe.send(first)
            threading.Event().wait(180)


class Booking(unittest.TestCase):
    def exchange(self, offer):
        with TemporaryDirectory() as work, closing(provider(offer)) as seller:
            folder = Path(work)
            pending = folder / "pending"
            result = folder / "result"

            def call(address, choice, *, success):
                run = run_buyer(folder, address, choice)
                if success:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    return json.loads(run.stdout)
                self.assertNotEqual(run.returncode, 0)
                self.assertFalse(result.exists())
                return run.stderr

            first = next(seller)
            order = {"provider": first["identity"], "service": "reserve-" + offer.service,
                     "request": offer.request, "maximum": offer.units, "allowConditional": True}
            # One unit too little. Nothing is signed for acceptance or sent to the worker.
            call(first, {**order, "maximum": offer.units - 1}, success=False)
            self.assertFalse(pending.exists())

            # The customer agrees to the full price. The inventory worker commits and exits.
            diagnostic = call(first, order, success=False)
            self.assertTrue(pending.exists(), diagnostic)
            original = pending.read_bytes()
            reopened = next(seller)
            self.assertEqual(reopened["identity"], first["identity"])
            other_service = "reserve-stay" if offer.service == "ride" else "reserve-ride"
            for different in ({"maximum": offer.units + 1}, {"request": {}}, {"service": other_service},
                              {"provider": "shake256-512:" + "0" * 128}):
                call(reopened, {**order, **different}, success=False)
                self.assertEqual(pending.read_bytes(), original)

            report = call(reopened, order, success=True)
            self.assertEqual(report["from"], "lookup")
            self.assertEqual(report["acceptance"], json.loads(original)["acceptance_digest"])
            self.assertTrue(report["receipt"])
            self.assertEqual(report["amount"], str(offer.units))
            self.assertEqual(report["charged"], str(offer.units))
            proof = next(seller)
            self.assertEqual(proof["bookings"], 1)
            self.assertEqual(report["operation"], proof["seller_operation"])
            self.assertEqual(report["reservation"], {"booking": proof["seller_booking"],
                                                     "details": offer.request, "state": offer.initial})

            # Server closed. A third process checks the purchase and the reply on disk.
            self.assertEqual(call(None, order, success=True), {**report, "from": "disk"})
            self.assertEqual(pending.read_bytes(), original)

    def test_ride(self):
        self.exchange(EXAMPLES["OpenRide"])

    def test_stay(self):
        self.exchange(EXAMPLES["OpenStay"])

    def test_market(self):
        self.exchange(EXAMPLES["OpenMarket"])

    def test_work(self):
        self.exchange(EXAMPLES["OpenWork"])


class LastPlace(unittest.TestCase):
    def test_both_customers_can_check_the_decision_after_the_seller_stops(self):
        for app, offer in EXAMPLES.items():
            with self.subTest(app=app), TemporaryDirectory() as work:
                self.compete(Path(work), offer)

    def compete(self, root, offer):
        path, store = root / "business.db", root / "seller"
        book.create(path)
        password = secrets.token_urlsafe()
        customers = (root / "a", root / "b")
        with until_exit(last_place, store, password, path, offer) as first:
            order = {"provider": first["identity"], "service": "reserve-" + offer.service,
                     "request": offer.request, "maximum": offer.units, "allowConditional": True}
            for folder in customers:
                folder.mkdir()
            with ThreadPoolExecutor(max_workers=2) as pool:
                calls = [pool.submit(run_buyer, folder, first, order) for folder in customers]
                for folder, call in zip(customers, calls, strict=True):
                    self.assertNotEqual(call.result().returncode, 0)
                    self.assertTrue((folder / "pending").exists(), call.result().stderr)
                    self.assertFalse((folder / "result").exists())

        def recover(folder, address):
            run = run_buyer(folder, address, order)
            self.assertEqual(run.returncode, 0, run.stderr)
            result = json.loads(run.stdout)
            saved = json.loads((folder / "pending").read_bytes())
            self.assertEqual(result["acceptance"], saved["acceptance_digest"])
            return result

        with Agent.open(store, passphrase=password) as seller:
            self.assertEqual(book.count_bookings(path, seller.identity), 1)
            with serve(seller, "127.0.0.1", urlsplit(first["url"]).port) as second:
                reports = [recover(folder, second) for folder in customers]
            sales = {s.operation_key: s for s in seller.desk.sales()}
            self.assertEqual(len(sales), 2)
            self.assertEqual(set(sales), {r["operation"] for r in reports})
            self.assertEqual(sorted(s.state for s in sales.values()), ["ready", "refused"])
            for folder, result in zip(customers, reports, strict=True):
                self.assertEqual(result["from"], "lookup")
                sale = sales[result["operation"]]
                booking = book.lookup(path, (seller.identity, sale.caller, sale.operation_key),
                                      order["service"], offer.request)
                if sale.state == "ready":
                    self.assertIsNotNone(booking)
                    self.assertEqual(result["reservation"], booking)
                    self.assertEqual(result["charged"], str(offer.units))
                    self.assertEqual(sale.charged, credit(offer.units))
                else:
                    self.assertIsNone(booking)
                    self.assertEqual(result["state"], "refused")
                    self.assertIsNone(result["reservation"])
                    self.assertEqual(result["charged"], "0")
                    self.assertFalse(sale.charged or sale.still_chargeable)
                self.assertEqual(recover(folder, None), {**result, "from": "disk"})
            self.assertEqual(book.count_bookings(path, seller.identity), 1)


class Adjustments(unittest.TestCase):
    def test_a_later_receipt_changes_the_payment_for_one_stay(self):
        offer = EXAMPLES["OpenStay"]
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            path = folder / "business.db"
            book.create(path)
            with Agent.create(folder / "seller", "seller", passphrase=secrets.token_urlsafe()) as seller:
                order = {"provider": seller.identity, "service": "reserve-stay", "request": offer.request,
                         "maximum": offer.units, "allowConditional": True}
                offer_services(seller, path, offer)
                calls = []

                class Counter:
                    identity = seller.identity
                    endpoints = seller.endpoints

                    def handle(self, operation, body):
                        calls.append(operation)
                        return seller.handle(operation, body)

                def read(address=None, action="exchange"):
                    run = run_buyer(folder, address, order, action)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    return json.loads(run.stdout)

                with serve(Counter(), "127.0.0.1") as address:
                    empty = run_buyer(folder, address, order, "refresh")
                    self.assertNotEqual(empty.returncode, 0)
                    self.assertEqual(calls, [])
                    self.assertFalse((folder / "pending").exists())
                    paid = read(address)
                    self.assertEqual(paid["charged"], "500")
                    self.assertEqual(paid["from"], "accept")
                    original = (folder / "result").read_bytes()
                    pending = (folder / "pending").read_bytes()
                    sale, = seller.desk.sales()
                    who = sale.caller, sale.operation_key
                    self.assertEqual(paid["operation"], sale.operation_key)
                    calls.clear()
                    seller.desk.refund(*who, total=credit(125))
                    part = read(address, "refresh")
                    self.assertEqual(part["from"], "lookup")
                    self.assertEqual((part["charged"], part["returned"], part["net"]), ("500", "125", "375"))
                    self.assertEqual(read(), {**part, "from": "disk"})
                    self.assertEqual(read(address, "refresh"), part)
                    self.assertFalse((folder / "result.2").exists())
                    seller.desk.refund(*who)
                    sale = seller.desk.refund(*who)
                    self.assertEqual(sale.returned, credit(500))
                    full = read(address, "refresh")
                    self.assertEqual((full["charged"], full["returned"], full["net"]), ("500", "500", "0"))
                    self.assertEqual(calls, ["lookup"] * 3)

                self.assertEqual(read(), {**full, "from": "disk"})
                self.assertEqual((folder / "result").read_bytes(), original)
                self.assertEqual((folder / "pending").read_bytes(), pending)
                self.assertEqual(len(list(folder.glob("result.*"))), 2)
                for key in ("operation", "answer", "acceptance", "reservation"):
                    self.assertEqual(paid[key], part[key])
                    self.assertEqual(part[key], full[key])
                self.assertEqual(len({paid["receipt"], part["receipt"], full["receipt"]}), 3)
                self.assertEqual(book.count_bookings(path, seller.identity), 1)
                self.assertFalse(book.available(path, seller.identity, offer))


if __name__ == "__main__":
    unittest.main()
