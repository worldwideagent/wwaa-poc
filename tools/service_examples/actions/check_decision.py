"""One paid booking, then a separate free decision by the same JavaScript buyer."""
import json
import secrets
import threading
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import book
from catalog import LAMP, RIDE, ROOM, TASK
from check_buyer import run_buyer
from example import WORK, credit, offer_follow_up, offer_services, return_due
from live import serve, until_exit
from wwaa import Agent
from wwaa.net.local import Crashed


def interrupt(store, password, path, offer, pipe):
    """This seller exits after recording the customer's decision but before returning it."""
    with Agent.open(store, passphrase=password) as seller:
        class Endpoint:
            identity = seller.identity
            endpoints = seller.endpoints

            def handle(self, operation, body):
                response = seller.handle(operation, body)
                if operation == "accept":
                    raise Crashed("Lost customer decision")
                return response

        with serve(Endpoint(), "127.0.0.1", lose=True) as address:
            offer_follow_up(seller, path, offer)
            pipe.send(address)
            threading.Event().wait(180)


class Decision(unittest.TestCase):
    def exercise(self, offer, action, expected):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            password = secrets.token_urlsafe()
            store, path = folder / "seller", folder / "business.db"
            book.create(path)
            change = folder / "choice.json"

            def ask(address, command):
                run = run_buyer(folder, address, order, command)
                self.assertEqual(run.returncode, 0, run.stderr)
                return json.loads(run.stdout)

            with Agent.create(store, "seller", passphrase=password) as seller:
                order = {"provider": seller.identity, "service": "reserve-" + offer.service,
                         "request": offer.request, "maximum": offer.units, "allowConditional": True}
                with serve(seller, "127.0.0.1") as address:
                    offer_services(seller, path, offer)
                    change.write_text(json.dumps({"booking": "0" * 24, "action": action}))
                    empty = run_buyer(folder, address, order, "manage")
                    self.assertNotEqual(empty.returncode, 0)
                    self.assertFalse((folder / "pending").exists())
                    paid = ask(address, "exchange")
                booking = paid["reservation"]["booking"]
                choice = {"booking": booking, "action": action}
                if offer == LAMP:
                    book.fulfil(path, seller.identity, booking, "ship")
                if offer == TASK:
                    book.fulfil(path, seller.identity, booking, "submit", WORK)
                    choice["proof"] = sha256(WORK).hexdigest()

            change.write_text(json.dumps(choice))
            child = folder / "decision"
            if offer == TASK:
                # A digest supplied by the seller cannot stand in for the file the buyer reviewed.
                submission = folder / "submission"
                submission.write_bytes(WORK + b"!")
                with Agent.open(store, passphrase=password) as seller, serve(seller, "127.0.0.1") as address:
                    offer_follow_up(seller, path, offer)
                    mismatch = run_buyer(folder, address, order, "manage")
                    self.assertNotEqual(mismatch.returncode, 0)
                    self.assertFalse(child.exists())
                    self.assertEqual(len(seller.desk.sales()), 1)
                submission.write_bytes(WORK)
            with until_exit(interrupt, store, password, path, offer) as invitation:
                run = run_buyer(folder, invitation, order, "manage")
                self.assertNotEqual(run.returncode, 0)
                self.assertTrue((child / "pending").exists(), run.stderr)
                self.assertFalse((child / "result").exists())
            pending = (child / "pending").read_bytes()
            self.assertNotIn("pem", json.loads(pending))
            if offer == TASK:
                # The signed choice is enough to look up the lost reply.
                submission.unlink()

            with Agent.open(store, passphrase=password) as seller:
                sales = {s.operation_key: s for s in seller.desk.sales()}
                self.assertEqual(len(sales), 2)
                original = sales.pop(paid["operation"])
                decision, = sales.values()
                self.assertEqual(decision.caller, original.caller)
                self.assertEqual(decision.service_id, "manage-" + offer.service)
                self.assertEqual(decision.state, "ready")
                self.assertFalse(decision.charged)
                self.assertEqual(original.charged, credit(offer.units))
                status = book.status(path, seller.identity, original.caller, offer.service, booking)
                self.assertEqual(status["state"], expected)
                if action == "dispute":
                    book.fulfil(path, seller.identity, booking, "grant-refund")
                return_due(path, seller, lose_confirmation=True)
                return_due(path, seller)
                status = book.status(path, seller.identity, original.caller, offer.service, booking)
                self.assertEqual(status["refund"], "none" if action == "approve" else "confirmed")
                # Both lookups work without offering either service again.
                with serve(seller, "127.0.0.1") as address:
                    if offer == TASK:
                        other = "approve" if action == "dispute" else "dispute"
                        change.write_text(json.dumps({**choice, "action": other}))
                        wrong = run_buyer(folder, address, order, "manage")
                        self.assertNotEqual(wrong.returncode, 0)
                        self.assertFalse((child / "result").exists())
                        change.write_text(json.dumps(choice))
                    report = ask(address, "manage")
                    self.assertEqual(report["from"], "lookup")
                    self.assertEqual(report["operation"], decision.operation_key)
                    self.assertEqual(report["charged"], "0")
                    self.assertEqual(report["decision"], {
                        "booking": booking, "state": expected, "proof": choice.get("proof"),
                    })
                    final = ask(address, "refresh")
                    self.assertEqual(final["operation"], original.operation_key)
                    self.assertEqual(final["returned"], "0" if action == "approve" else str(offer.units))
                    self.assertEqual(final["net"], str(offer.units if action == "approve" else 0))
                self.assertEqual(len(seller.desk.sales()), 2)
                self.assertEqual(book.count_bookings(path, seller.identity), 1)
                self.assertEqual(book.available(path, seller.identity, offer), action != "approve")

            self.assertEqual(ask(None, "manage"), {**report, "from": "disk"})
            self.assertEqual(ask(None, "exchange"), {**final, "from": "disk"})
            self.assertEqual((child / "pending").read_bytes(), pending)

    def test_ride(self):
        self.exercise(RIDE, "cancel", "cancelled")

    def test_stay(self):
        self.exercise(ROOM, "cancel", "cancelled")

    def test_market(self):
        self.exercise(LAMP, "return", "returned")

    def test_work(self):
        self.exercise(TASK, "approve", "approved")

    def test_dispute(self):
        self.exercise(TASK, "dispute", "disputed")


if __name__ == "__main__":
    unittest.main()
