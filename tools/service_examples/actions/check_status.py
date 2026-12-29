"""A lost status answer stays recoverable after the seller advances the booking."""
import json
import secrets
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import book
from catalog import LAMP, RIDE, ROOM, TASK
from check_buyer import run_buyer
from check_decision import interrupt
from example import WORK, offer_follow_up, offer_services, return_due
from live import serve, until_exit
from wwaa import Agent


class Status(unittest.TestCase):
    def exercise(self, offer):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            password = secrets.token_urlsafe()
            store, path = folder / "seller", folder / "business.db"
            book.create(path)

            def ask(address, *args):
                result = run_buyer(folder, address, order, *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout)

            with Agent.create(store, "seller", passphrase=password) as seller:
                provider = seller.identity
                order = {"provider": provider, "service": "reserve-" + offer.service, "request": offer.request,
                         "maximum": offer.units, "allowConditional": True}
                with serve(seller, "127.0.0.1") as address:
                    offer_services(seller, path, offer)
                    missing = run_buyer(folder, address, order, "status", "1")
                    self.assertNotEqual(missing.returncode, 0)
                    self.assertFalse((folder / "pending").exists())
                    paid = ask(address)
                    if offer == RIDE:
                        for args in ((), ("0",), ("01",), ("-1",), ("1000000000",), ("1", "2")):
                            bad = run_buyer(folder, address, order, "status", *args)
                            self.assertNotEqual(bad.returncode, 0, args)
                        self.assertFalse(list(folder.glob("status-*")))
            booking = paid["reservation"]["booking"]
            first = folder / "status-1"
            # The free observation completed. Only its reply was lost.
            with until_exit(interrupt, store, password, path, offer) as address:
                lost = run_buyer(folder, address, order, "status", "1")
                self.assertNotEqual(lost.returncode, 0)
            pending = (first / "pending").read_bytes()
            self.assertFalse((first / "result").exists())

            observations = []

            def read(state, refund="none", proof=None):
                result = ask(address, "status", str(len(observations) + 1))
                self.assertEqual(result["from"], "accept" if observations else "lookup")
                self.assertEqual(result["charged"], "0")
                self.assertEqual(result["status"], {"id": booking, "service": offer.service, "state": state,
                                                    "proof": proof, "refund": refund})
                observations.append(result)
                return result["status"]

            def decide(action, proof=None):
                choice = {"booking": booking, "action": action}
                if proof is not None:
                    choice["proof"] = proof
                (folder / "choice.json").write_text(json.dumps(choice))
                return ask(address, "manage")["decision"]["state"]

            with Agent.open(store, passphrase=password) as seller, serve(seller, "127.0.0.1") as address:
                offer_follow_up(seller, path, offer)
                # Change the underlying booking before retrying the interrupted observation.
                if offer == ROOM:
                    self.assertEqual(decide("cancel"), "cancelled")
                elif offer == TASK:
                    book.fulfil(path, provider, booking, "submit", WORK)
                else:
                    book.fulfil(path, provider, booking, "pickup" if offer == RIDE else "ship")
                read(offer.initial)
                self.assertEqual((first / "pending").read_bytes(), pending)
                proof = None
                if offer == RIDE:
                    read("riding")
                    book.fulfil(path, provider, booking, "finish")
                    read("completed")
                elif offer == TASK:
                    submitted = read("submitted", proof=sha256(WORK).hexdigest())
                    proof = submitted["proof"]
                    self.assertEqual(decide("dispute", proof), "disputed")
                    read("disputed", proof=proof)
                    book.fulfil(path, provider, booking, "grant-refund")
                elif offer == LAMP:
                    read("shipped")
                    self.assertEqual(decide("return"), "returned")
                if offer != RIDE:
                    state = {ROOM.service: "cancelled", LAMP.service: "returned",
                             TASK.service: "refund-granted"}[offer.service]
                    read(state, "due", proof)
                    return_due(path, seller, lose_confirmation=True)
                    read(state, "due", proof)
                    # The separate signed payment can already show a full refund.
                    self.assertEqual(ask(address, "refresh")["returned"], str(offer.units))
                    return_due(path, seller)
                    read(state, "confirmed", proof)
                self.assertEqual(book.count_bookings(path, provider), 1)
                status_sales = [s for s in seller.desk.sales() if s.service_id == "status-" + offer.service]
                self.assertEqual(len(status_sales), len(observations))
                self.assertEqual({s.operation_key for s in status_sales}, {s["operation"] for s in observations})
                self.assertTrue(all(not s.charged for s in status_sales))

            # Each saved answer can be checked offline, even after later state changes.
            for i, saved in enumerate(observations, 1):
                self.assertEqual(ask(None, "status", str(i)), {**saved, "from": "disk"})
            self.assertEqual(ask(None)["reservation"], paid["reservation"])
            self.assertEqual(ask(None)["net"], str(offer.units) if offer == RIDE else "0")

    def test_ride(self):
        self.exercise(RIDE)

    def test_stay(self):
        self.exercise(ROOM)

    def test_market(self):
        self.exercise(LAMP)

    def test_work(self):
        self.exercise(TASK)


if __name__ == "__main__":
    unittest.main()
