"""Book the exact offer selected by two directories. Recover after it disappears."""
import json
import secrets
import subprocess
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import book
import discovery
from catalog import EXAMPLES
from check_buyer import run_buyer
from check_status import check_history
from example import credit, offer_services, reconcile
from live import serve, until_exit
from wwaa import Agent, LocalNetwork
from wwaa.standard.encoding import digest


class Observed:
    def __init__(self, seller):
        self.seller, self.calls = seller, []
        # The existing service desk took a copy of the agent's initial addresses.
        self.identity, self.endpoints = seller.identity, seller.desk.endpoints

    def handle(self, operation, body):
        self.calls.append(operation)
        return self.seller.handle(operation, body)


def lose_reply(store, password, path, offer, port, pipe):
    with Agent.open(store, passphrase=password) as seller:
        with serve(seller, discovery.HOST, port, lose=True) as address:
            offer_services(seller, path, offer, lose=True)
            pipe.send(address)
            threading.Event().wait(180)


class Discovery(unittest.TestCase):
    def exchange(self, offer, *, complete_stay=False):
        root = Path(self.enterContext(TemporaryDirectory()))
        with LocalNetwork() as net, discovery.directories(net) as directories:
            store, path = root / "seller", root / "book.db"
            book.create(path)
            password = secrets.token_urlsafe()
            pending = root / "pending"
            service = "reserve-" + offer.service
            choices = {"request": offer.request, "maximum": offer.units, "allowConditional": True}

            def directory(holder, reader):
                node = holder.agent.identity
                record = reader.find_node(node)
                self.assertIn("directory", record["roles"])
                listings = reader.look_up("id", node, ["wwap.listing"])
                self.assertTrue(listings.report.answers)
                self.assertFalse(listings.incomplete or listings.contradictions)
                policy, = [p for p in listings.records if p["issuer"] == node and p["listing_id"] == "policy"]
                self.assertEqual(policy["summary"], "No discretionary refusals. No refusal lists.")
                place = next(p for p in record["at"] if p["binding"] == "https" and p["pins"])
                return dict(node=node, address=place["address"], pins=place["pins"])

            peers = [directory(*pair) for pair in directories.pairs]

            def ask():
                invite = dict(directories=peers, mesh=directories.mesh, topic="/demo/" + offer.service,
                              service=service, provider=seller.identity)
                result = subprocess.run(
                    ["node", str(Path(__file__).with_name("directory.mjs")), str(root)], input=json.dumps(invite),
                    capture_output=True, text=True, timeout=90, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr.count("TLSv1.3"), 2)
                return json.loads(result.stdout)

            def select():
                record = directories.publish(seller, offer, service)
                found = ask()
                self.assertEqual(found, {"listing": digest(record), "order": discovery.invitation(record)})
                return {**found["order"], **choices}

            def check_withdrawal(record):
                self.assertEqual(ask(), {"listing": digest(record), "withdrawn": True})
                self.assertEqual(json.loads((root / "listing-mark").read_bytes()), {"records": [record]})

            roles = ("mesh", "offer", "serve", "record-payment")
            with Agent.create(store, "seller", passphrase=password, purposes=roles) as seller:
                # Keep both ports allocated. One seller now advertises a new address.
                with serve(seller, discovery.HOST):
                    offer_services(seller, path, offer)
                    older = select()
                    observed = Observed(seller)
                    with serve(observed, discovery.HOST) as moved:
                        self.assertNotEqual(older["manifest"], digest(seller.desk.manifest()))
                        stale = run_buyer(root, moved, older)
                        self.assertNotEqual(stale.returncode, 0)
                        self.assertEqual(observed.calls, ["manifest"])
                        self.assertFalse(pending.exists())
                        self.assertFalse(seller.desk.sales())
                        order = select()
                        self.assertNotEqual(older["manifest"], order["manifest"])
                        self.assertEqual({**older, "manifest": order["manifest"]}, order)

            port = urlsplit(moved["url"]).port
            with until_exit(lose_reply, store, password, path, offer, port) as address:
                lost = run_buyer(root, address, order)
                self.assertNotEqual(lost.returncode, 0)
                self.assertTrue(pending.exists(), lost.stderr)
                original = pending.read_bytes()
                self.assertFalse((root / "result").exists())

            with Agent.open(store, passphrase=password) as seller:
                sale, = seller.desk.sales()
                self.assertEqual(sale.state, "unknown")
                self.assertFalse(sale.charged)
                self.assertFalse(book.available(path, seller.identity, offer))
                # Restore the handler for the committed action without advertising it again.
                offer_services(seller, path, offer)
                self.assertEqual(reconcile(path, seller, sale, offer.request).state, "ready")
                directories.withdraw(seller, after_one=check_withdrawal)
                latest = directories._current()
                check_withdrawal(latest)
                with self.assertRaises(discovery.Unavailable):
                    discovery.invitation(latest)
                # The original purchase can still be checked after the withdrawal.
                reopened = Observed(seller)
                direct = {k: v for k, v in order.items() if k != "manifest"}
                with serve(reopened, discovery.HOST) as address:
                    for changed in (older, direct):
                        self.assertNotEqual(run_buyer(root, address, changed).returncode, 0)
                    self.assertEqual(reopened.calls, [])
                    run = run_buyer(root, address, order)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(reopened.calls, ["lookup"])
                result = json.loads(run.stdout)
                self.assertEqual(result["from"], "lookup")
                self.assertEqual(result["acceptance"], json.loads(original)["acceptance_digest"])
                self.assertEqual(result["operation"], sale.operation_key)
                self.assertEqual(result["charged"], str(offer.units))
                self.assertTrue(result["receipt"])
                self.assertEqual(book.count_bookings(path, seller.identity), 1)
                scope = (seller.identity, sale.caller, sale.operation_key)
                self.assertEqual(result["reservation"], book.lookup(path, scope, service, offer.request))
                settled, = seller.desk.sales()
                self.assertEqual(settled.charged, credit(offer.units))

            replay = run_buyer(root, None, order)
            self.assertEqual(replay.returncode, 0, replay.stderr)
            self.assertEqual(json.loads(replay.stdout), {**result, "from": "disk"})
            self.assertEqual(pending.read_bytes(), original)

        # The directories are gone. The seller now offers only follow-up services.
        mark = (root / "listing-mark").read_bytes()
        check_history(self, root, path, password, offer, order, result, complete_stay=complete_stay)
        self.assertEqual((root / "listing-mark").read_bytes(), mark)
        self.assertEqual(pending.read_bytes(), original)

    def test_ride(self):
        self.exchange(EXAMPLES["OpenRide"])

    def test_stay(self):
        self.exchange(EXAMPLES["OpenStay"])

    def test_stay_deposit(self):
        self.exchange(EXAMPLES["OpenStay"], complete_stay=True)

    def test_market(self):
        self.exchange(EXAMPLES["OpenMarket"])

    def test_work(self):
        self.exchange(EXAMPLES["OpenWork"])


if __name__ == "__main__":
    unittest.main()
