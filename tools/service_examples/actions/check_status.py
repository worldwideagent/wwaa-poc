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


def check_history(case, folder, path, password, offer, order, paid, *, complete_stay=False):
    """Continue a direct or discovered purchase using the original buyer's signed result."""
    store, provider = folder / "seller", order["provider"]
    accepted = (folder / "pending").read_bytes()

    def ask(address, *args):
        result = run_buyer(folder, address, order, *args)
        case.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    booking = paid["reservation"]["booking"]
    first = folder / "status-1"
    # The free observation completed. Only its reply was lost.
    with until_exit(interrupt, store, password, path, offer) as address:
        lost = run_buyer(folder, address, order, "status", "1")
        case.assertNotEqual(lost.returncode, 0)
    pending = (first / "pending").read_bytes()
    case.assertFalse((first / "result").exists())

    observations = []

    def read(state, refund="none", proof=None):
        result = ask(address, "status", str(len(observations) + 1))
        case.assertEqual(result["from"], "accept" if observations else "lookup")
        case.assertEqual(result["charged"], "0")
        case.assertEqual(result["status"], {"id": booking, "service": offer.service, "state": state,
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
        services = {s["service_id"] for s in seller.desk.manifest()["services"]}
        case.assertNotIn(order["service"], services)
        # Change the underlying booking before retrying the interrupted observation.
        if complete_stay:
            case.assertEqual(offer, ROOM)
            book.fulfil(path, provider, booking, "check-in")
        elif offer == ROOM:
            case.assertEqual(decide("cancel"), "cancelled")
        elif offer == TASK:
            book.fulfil(path, provider, booking, "submit", WORK)
        else:
            book.fulfil(path, provider, booking, "pickup" if offer == RIDE else "ship")
        read(offer.initial)
        case.assertEqual((first / "pending").read_bytes(), pending)
        proof = None
        if complete_stay:
            read("occupied")
            book.fulfil(path, provider, booking, "check-out")
        elif offer == RIDE:
            read("riding")
            book.fulfil(path, provider, booking, "finish")
            read("completed")
        elif offer == TASK:
            submitted = read("submitted", proof=sha256(WORK).hexdigest())
            proof = submitted["proof"]
            (folder / "submission").write_bytes(WORK)
            case.assertEqual(decide("dispute", proof), "disputed")
            read("disputed", proof=proof)
            book.fulfil(path, provider, booking, "grant-refund")
        elif offer == LAMP:
            read("shipped")
            case.assertEqual(decide("return"), "returned")
        returned = 0
        if offer != RIDE:
            returned = 100 if complete_stay else offer.units
            state = {ROOM.service: "completed" if complete_stay else "cancelled", LAMP.service: "returned",
                     TASK.service: "refund-granted"}[offer.service]
            read(state, "due", proof)
            return_due(path, seller, lose_confirmation=True)
            read(state, "due", proof)
            # The signed payment already shows the return while status still says due.
            receipt = ask(address, "refresh")
            case.assertEqual(receipt["operation"], paid["operation"])
            case.assertEqual(receipt["returned"], str(returned))
            return_due(path, seller)
            read(state, "confirmed", proof)
            case.assertEqual(ask(address, "refresh"), receipt)
        case.assertEqual(book.count_bookings(path, provider), 1)
        sales = seller.desk.sales()
        original, = [s for s in sales if s.service_id == order["service"]]
        case.assertEqual(original.operation_key, paid["operation"])
        case.assertEqual({s.caller for s in sales}, {original.caller})
        status_sales = [s for s in sales if s.service_id == "status-" + offer.service]
        case.assertEqual(len(status_sales), len(observations))
        case.assertEqual({s.operation_key for s in status_sales}, {s["operation"] for s in observations})
        case.assertTrue(all(not s.charged for s in status_sales))

    # Each saved answer can be checked offline, even after later state changes.
    for i, saved in enumerate(observations, 1):
        case.assertEqual(ask(None, "status", str(i)), {**saved, "from": "disk"})
    case.assertEqual(ask(None)["reservation"], paid["reservation"])
    case.assertEqual(ask(None)["net"], str(offer.units - returned))
    case.assertEqual((folder / "pending").read_bytes(), accepted)


class Status(unittest.TestCase):
    def exercise(self, offer, *, complete_stay=False):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            password = secrets.token_urlsafe()
            store, path = folder / "seller", folder / "business.db"
            book.create(path)

            with Agent.create(store, "seller", passphrase=password) as seller:
                provider = seller.identity
                order = {"provider": provider, "service": "reserve-" + offer.service, "request": offer.request,
                         "maximum": offer.units, "allowConditional": True}
                with serve(seller, "127.0.0.1") as address:
                    offer_services(seller, path, offer)
                    missing = run_buyer(folder, address, order, "status", "1")
                    self.assertNotEqual(missing.returncode, 0)
                    self.assertFalse((folder / "pending").exists())
                    run = run_buyer(folder, address, order)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    paid = json.loads(run.stdout)
                    if offer == RIDE:
                        for args in ((), ("0",), ("01",), ("-1",), ("1000000000",), ("1", "2")):
                            bad = run_buyer(folder, address, order, "status", *args)
                            self.assertNotEqual(bad.returncode, 0, args)
                        self.assertFalse(list(folder.glob("status-*")))
            check_history(self, folder, path, password, offer, order, paid, complete_stay=complete_stay)

    def test_ride(self):
        self.exercise(RIDE)

    def test_stay(self):
        self.exercise(ROOM)

    def test_deposit_after_checkout(self):
        self.exercise(ROOM, complete_stay=True)

    def test_market(self):
        self.exercise(LAMP)

    def test_work(self):
        self.exercise(TASK)


if __name__ == "__main__":
    unittest.main()
