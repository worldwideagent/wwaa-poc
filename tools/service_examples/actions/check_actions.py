"""Run with the installed draft SDK, offline. All databases are temporary."""
import json
import secrets
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

import book
import discovery
from catalog import LAMP, RIDE, ROOM, TASK, evidence, nights
from example import (
    BUDGET,
    WORK,
    credit,
    decisions,
    exercise,
    offer_services,
    place_order,
    reconcile,
    return_due,
    save_order,
)
from reconnect import exercise as reconnect
from reconnect import reserve_once
from relocate import confirm_buyer, read_decision
from replacement import accounts
from replacement import exercise as replace_seller
from shared import exercise as shared_budget
from shared import request
from wwaa import Agent, ApprovalNeeded, FileOwnerLog, LocalNetwork, OutcomeUnknown, StillOpen, StillWorking
from wwaa.errors import NoReply, NotDelivered, QuoteExpired, RecoverFirst, Unreachable
from wwaa.mesh import MeshNode
from wwaa.net.local import Crashed
from wwaa.rails import Clearing
from wwaa.standard.encoding import digest


class Business(unittest.TestCase):
    def test_replacement_reads_only_the_original_operation_and_waits_without_a_reply(self):
        sale = SimpleNamespace(caller="alice", service_id="reserve-market", operation_key="order")
        calls, delivered = [], []
        seller = SimpleNamespace(identity="lamp-shop", desk=SimpleNamespace(deliver=lambda *a: delivered.append(a)))

        def lookup(action, **values):
            self.assertEqual(action, "lookup")
            self.assertEqual(values, {"scope": ["lamp-shop", "alice", "order"],
                                      "request": LAMP.request, "service": "reserve-market"})
            calls.append(action)
            if len(calls) == 1:
                raise OSError("Inventory offline")
            return None if len(calls) == 2 else {"booking": "first"}

        with self.assertRaises(OSError):
            read_decision(seller, sale, LAMP.request, lookup)
        self.assertIsNone(read_decision(seller, sale, LAMP.request, lookup))
        self.assertEqual(delivered, [])
        read_decision(seller, sale, LAMP.request, lookup)
        self.assertEqual(delivered, [("alice", "order", {"booking": "first"})])

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "business.db"
        book.create(self.path)

    def purchase(self, offer, customer="c", operation="key"):
        return book.decide(self.path, ("p", customer, operation), "reserve-" + offer.service, offer.request)

    def test_two_checkouts_contend_for_one_lamp(self):
        start = Barrier(2)

        def checkout(customer):
            start.wait(timeout=10)
            try:
                return self.purchase(LAMP, customer)
            except book.Declined:
                return None

        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(checkout, ["one", "two"]))
        self.assertEqual(results.count(None), 1)
        self.assertEqual(book.count_bookings(self.path, "p"), 1)
        self.assertFalse(book.available(self.path, "p", LAMP))

    def test_duplicate_processing_commits_one_ride(self):
        start = Barrier(2)

        def reserve(_):
            start.wait(timeout=10)
            return self.purchase(RIDE)

        with ThreadPoolExecutor(max_workers=2) as workers:
            first, second = workers.map(reserve, [1, 2])
        self.assertEqual(first, second)
        self.assertEqual(book.count_bookings(self.path, "p"), 1)

    def test_partial_stay_cannot_survive_a_rollback(self):
        self.assertEqual(len(ROOM.slots), 3)
        self.assertEqual(ROOM.slots[-1], "spruce/2031-01-14")
        with self.assertRaises(ValueError):
            nights("spruce", "2031-01-12", "2031-01-12")
        with book.connection(self.path) as db:
            db.execute("""CREATE TRIGGER fail_second BEFORE INSERT ON occupied
                          WHEN (SELECT count(*) FROM occupied)=1
                          BEGIN SELECT RAISE(ABORT, 'second night'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "second night"):
            self.purchase(ROOM)
        self.assertTrue(book.available(self.path, "p", ROOM))
        self.assertEqual(book.count_bookings(self.path, "p"), 0)
        self.assertIsNone(book.lookup(self.path, ("p", "c", "key"), "reserve-stay", ROOM.request))

    def test_stay_terms_and_provider_only_checkout(self):
        request = dict(ROOM.request, deposit_units=499)
        with self.assertRaises(book.Declined):
            book.decide(self.path, ("p", "c", "key"), "reserve-stay", request)
        reserved = self.purchase(ROOM)
        ref = reserved["booking"]
        self.assertEqual(reserved["details"]["deposit_units"], 100)
        with self.assertRaises(book.Declined):
            book.fulfil(self.path, "p", ref, "check-out")
        book.fulfil(self.path, "p", ref, "check-in")
        for action in ("cancel", "check-out"):
            with self.assertRaises(book.Declined):
                book.decide(self.path, ("p", "c", action), "manage-stay", {"booking": ref, "action": action})
        self.assertFalse(book.due(self.path, "p"))
        book.fulfil(self.path, "p", ref, "check-out")
        with self.assertRaises(book.Declined):
            book.fulfil(self.path, "p", ref, "check-out")
        self.assertEqual(self.purchase(ROOM), reserved)
        with self.assertRaises(book.Declined):
            self.purchase(ROOM, "other")
        self.assertEqual(book.count_bookings(self.path, "p"), 1)

    def test_replay_of_cancel_preserves_a_new_booking(self):
        original = self.purchase(ROOM)
        args = (self.path, ("p", "c", "cancel"), "manage-stay",
                {"booking": original["booking"], "action": "cancel"})
        cancelled = book.decide(*args)
        self.assertTrue(book.available(self.path, "p", ROOM))
        other = self.purchase(ROOM, "other")
        self.assertNotEqual(other["booking"], original["booking"])
        self.assertEqual(book.decide(*args), cancelled)
        self.assertEqual(self.purchase(ROOM), original)
        self.assertFalse(book.available(self.path, "p", ROOM))
        self.assertEqual([d["customer"] for d in book.due(self.path, "p")], ["c"])

    def test_commands_match_the_caller_provider_service_and_original_terms(self):
        ref = self.purchase(RIDE)["booking"]
        for provider, caller, name in [("other", "c", "ride"), ("p", "other", "ride"), ("p", "c", "stay")]:
            with self.assertRaises(book.Declined):
                book.status(self.path, provider, caller, name, ref)
            with self.assertRaises(book.Declined):
                book.decide(self.path, (provider, caller, "new"), "manage-" + name,
                            {"booking": ref, "action": "cancel"})
        with self.assertRaises(book.Declined):
            self.purchase(ROOM)
        with self.assertRaises(book.Declined):
            book.decide(self.path, ("p", "c", "key"), "reserve-ride", dict(RIDE.request, seats=1))
        with self.assertRaises(book.Declined):
            book.decide(self.path, ("p", "c", "operator"), "manage-ride", {"booking": ref, "action": "pickup"})
        self.assertEqual(book.status(self.path, "p", "c", "ride", ref)["state"], "booked")

    def test_approved_work_cannot_be_bought_or_decided_again(self):
        ref = self.purchase(TASK)["booking"]
        book.fulfil(self.path, "p", ref, "submit", WORK)

        def decide(action, proof):
            return book.decide(self.path, ("p", "c", action), "manage-work",
                               {"booking": ref, "action": action, "proof": proof})

        with self.assertRaises(book.Declined):
            decide("approve", evidence(b"earlier draft"))
        self.assertEqual(decide("approve", evidence(WORK))["state"], "approved")
        with self.assertRaises(book.Declined):
            decide("dispute", evidence(WORK))
        with self.assertRaises(book.Declined):
            self.purchase(TASK, operation="second")

    def test_missing_store_is_not_empty_stock(self):
        missing = self.path.parent / "missing.db"
        with self.assertRaises(sqlite3.OperationalError):
            book.available(missing, "p", ROOM)
        self.assertFalse(missing.exists())


class DirectoryPolicy(unittest.TestCase):
    """Exercise only the app's choices after the SDK has verified a lookup."""

    def setUp(self):
        self.topic = "/demo/ride"
        self.service = "reserve-ride"
        self.live = {"type": "wwap.listing", "version": 1, "issuer": "driver", "listing_id": self.service,
                     "topics": [self.topic], "revision": "9", "withdrawn": False}

    @staticmethod
    def answer(*records, answers=1, conflicts=(), incomplete=False):
        return SimpleNamespace(report=SimpleNamespace(answers=answers), contradictions=conflicts, incomplete=incomplete,
                               records=[r for r in records if not r["withdrawn"]],
                               withdrawals=[r for r in records if r["withdrawn"]])

    def choose(self, *results):
        return discovery.select(results, self.topic, self.service)

    def test_a_miss_or_ambiguous_result_cannot_start_a_purchase(self):
        live = self.answer(self.live)
        other = dict(self.live, issuer="another")
        for result in [self.answer(), self.answer(answers=0), self.answer(other),
                       self.answer(self.live, other), self.answer(conflicts=[(self.live, self.live)]),
                       self.answer(dict(self.live, topics=["/demo/other"])),
                       self.answer(dict(self.live, listing_id="another")),
                       self.answer(dict(self.live, withdrawn=True))]:
            with self.subTest(result=result), self.assertRaises(discovery.Unavailable):
                self.choose(live, result)

    def test_one_newer_withdrawal_wins_in_either_order_and_a_later_offer_reopens(self):
        live = self.answer(self.live)
        gone = self.answer(dict(self.live, withdrawn=True, revision="10"))
        newer = self.answer(dict(self.live, revision="11"))
        for first, second in [(live, gone), (gone, live)]:
            selected = self.choose(first, second)
            self.assertTrue(selected["withdrawn"])
            with self.assertRaises(discovery.Unavailable):
                discovery.bind(None, selected, {})
        self.assertEqual(self.choose(gone, newer)["revision"], "11")

    def test_a_partial_search_cannot_confirm_an_old_offer(self):
        complete = self.answer(self.live)
        partial = self.answer(self.live, incomplete=True)
        for results in [(partial, complete), (complete, partial), (partial, partial)]:
            with self.assertRaises(discovery.Unavailable):
                self.choose(*results)
        self.assertEqual(self.choose(complete, complete), self.live)


class LostReceipt(unittest.TestCase):
    def test_the_buyer_can_finish_a_booking_when_only_it_can_reach_the_keeper(self):
        for offer in (RIDE, ROOM, LAMP, TASK):
            with (
                self.subTest(app=offer.name),
                TemporaryDirectory() as folder,
                LocalNetwork() as net,
                net.agent("keeper") as bank,
            ):
                path = Path(folder) / "book.db"
                book.create(path)
                buyer = net.agent("customer", limit=credit(BUDGET))
                keeper = accounts(net, bank, buyer)
                seller = net.agent("seller")
                rail = Clearing(keeper.identity, net.locator("keeper"), ["test:credit"])
                seller.desk.add_rail(rail)
                offer_services(seller, path, offer)
                net.drop_reply(sender="seller", to="keeper", operation="submit")
                service = "reserve-" + offer.service
                with self.assertRaises(OutcomeUnknown) as waiting:
                    buyer.ask(seller, service, offer.request, wait=0)
                key = waiting.exception.operation.operation_key
                seller_id = seller.identity
                original = book.lookup(path, (seller_id, buyer.identity, key), service, offer.request)
                self.assertEqual(keeper.accounts.balance(seller_id, "test:credit").free, credit(offer.units))
                self.assertEqual(book.count_bookings(path, seller_id), 1)

                seller = net.restart("seller")
                seller.desk.add_rail(rail)
                offer_services(seller, path, offer)
                net.partition(["seller"], ["keeper"])
                net.drop_reply(sender="customer", to="seller", operation="submit")
                buyer = net.restart("customer")
                found, = buyer.recover(wait=0)
                self.assertEqual((found.state, found.operation_key), ("ready", key))
                result = buyer.result(key)
                self.assertEqual(json.loads(result.content), original)
                self.assertEqual(result.paid, credit(offer.units))
                self.assertFalse(buyer.recover(wait=0))
                balance = keeper.accounts.balance(buyer.identity, "test:credit")
                self.assertEqual((balance.free, balance.held), (credit(BUDGET - offer.units), credit(0)))
                self.assertEqual(buyer.wallet.available["test:credit"], balance.free)
                self.assertEqual(keeper.accounts.balance(seller_id, "test:credit").free, result.paid)
                self.assertEqual(net.count("submit", sender="customer", to="seller"), 1)
                self.assertEqual(net.count("accept", sender="customer", to="seller"), 1)
                self.assertEqual(book.count_bookings(path, seller_id), 1)
                self.assertFalse(book.available(path, seller_id, offer))
                self.assertFalse(buyer.open_operations())


class LostBuyer(unittest.TestCase):
    def test_one_owner_finds_four_bookings_without_the_original_wallet(self):
        with TemporaryDirectory() as folder, LocalNetwork() as net, net.agent("keeper") as bank:
            home = Path(folder)
            path = home / "inventory.db"
            book.create(path)
            password = secrets.token_urlsafe()
            log = home / "owner"
            buyer = net.agent("customer", passphrase=password, owner_log=FileOwnerLog(log), limit=credit(BUDGET))
            buyer.keys.export(home / "export")
            owner = buyer.identity
            keeper = accounts(net, bank, buyer)
            rail = Clearing(keeper.identity, net.locator("keeper"), ["test:credit"])
            bookings = {}
            for offer in (RIDE, ROOM, LAMP, TASK):
                seller = net.agent(offer.service)
                seller.desk.add_rail(rail)
                offer_services(seller, path, offer)
                key = reserve_once(net, buyer, seller, offer)
                bookings[key] = (seller, offer)
            self.assertEqual(len(bookings), 4)
            buyer.close()
            net.stop("customer")
            net.partition(["new"], ["keeper"])
            with Agent.move_from_lost_host(
                home / "new", "customer", home / "export", owner_log=FileOwnerLog(log), passphrase=password,
                clock=net.clock_of("new"), transport=net.transport("new"), quick=True,
            ) as restored:
                self.assertEqual(restored.identity, owner)
                self.assertEqual(restored.missing(), [keeper.identity])
                with self.assertRaises(RecoverFirst):
                    request(restored, net.locator(TASK.service), TASK)
                net.heal()
                self.assertFalse(restored.recover(wait=0).silent)
                self.assertFalse(restored.missing())
                restored.set_limit(credit(BUDGET), credit(BUDGET), passphrase=password)
                self.assertEqual({p.operation_key for p in restored.history()}, set(bookings))
                for key, (seller, offer) in bookings.items():
                    result = restored.result(key)
                    original = book.lookup(path, (seller.identity, owner, key), "reserve-" + offer.service, offer.request)
                    self.assertEqual(json.loads(result.content), original)
                    self.assertEqual(result.paid, credit(offer.units))
                    self.assertEqual(book.count_bookings(path, seller.identity), 1)
                    self.assertEqual(keeper.accounts.balance(seller.identity, "test:credit").free, result.paid)
                    # The papers identify a purchase but do not restore the original question.
                    with self.assertRaises(StillOpen):
                        request(restored, seller, offer)
                spent = sum(offer.units for _, offer in bookings.values())
                account = keeper.accounts.balance(owner, "test:credit")
                self.assertEqual((account.free, account.held), (credit(BUDGET - spent), credit(0)))
                self.assertEqual(restored.wallet.spent["test:credit"], credit(spent))
                self.assertEqual(restored.wallet.available["test:credit"], account.free)
                self.assertFalse(restored.open_operations())
                self.assertEqual(net.count("accept", sender="customer"), 4)
                self.assertEqual(net.count("accept", sender="new"), 0)

    def test_the_two_keepers_and_their_sellers_can_answer_in_either_order(self):
        for first, spent, reserved in (("east", 825, 840), ("west", 840, 825)):
            with self.subTest(first=first):
                result = reconnect(first)
                self.assertEqual(result["before_restart"], {"spent": str(credit(spent)),
                                                             "reserved": str(credit(reserved))})
                self.assertEqual(result["orders"], {offer.name: str(credit(offer.units))
                                                    for offer in (RIDE, ROOM, LAMP, TASK)})
                self.assertEqual(result["balances"], {"east": str(credit(175)), "west": str(credit(160))})
                self.assertEqual(result["available"], str(credit(335)))

    def test_a_replacement_learns_of_an_offline_refund_only_from_a_new_receipt(self):
        for first, cancelled, east, west in (("east", ROOM, 675, 160), ("west", LAMP, 175, 400)):
            with self.subTest(first=first):
                result = reconnect(first, cancel=True)
                self.assertEqual(result["before_refresh"], str(credit(335)))
                self.assertEqual(result["orders"], {o.name: str(credit(0 if o == cancelled else o.units))
                                                    for o in (RIDE, ROOM, LAMP, TASK)})
                self.assertEqual(result["balances"], {"east": str(credit(east)), "west": str(credit(west))})
                self.assertEqual(result["available"], str(credit(east + west)))


class SharedBudget(unittest.TestCase):
    def test_one_limit_across_four_providers(self):
        for dispute in (False, True):
            with self.subTest(dispute=dispute):
                result = shared_budget(dispute=dispute)
                self.assertEqual(result["limit"], "11.65 test:credit")
                self.assertEqual(result["available"], {
                    "after_restart": "1.00 test:credit", "after_lookups": "1.00 test:credit",
                    "seller_restarted": "1.00 test:credit",
                    "before_refresh": "1.00 test:credit", "stay_refunded": "6.00 test:credit",
                    "job_booked": "0.00 test:credit", "finished": "8.40 test:credit" if dispute else "2.40 test:credit",
                })
                self.assertEqual(result["bookings"], {
                    "OpenRide": "completed", "OpenStay": "cancelled", "OpenMarket": "returned",
                    "OpenWork": "refund-granted" if dispute else "approved",
                })


class Reopening(unittest.TestCase):
    def test_missing_or_different_approval_cannot_start_a_purchase(self):
        with TemporaryDirectory() as folder, LocalNetwork() as net:
            path, order = Path(folder) / "business.db", Path(folder) / "order.json"
            book.create(path)
            seller = net.agent("seller", purposes=("offer", "serve", "record-payment"))
            offer_services(seller, path, RIDE)
            buyer = net.agent("customer", limit=credit(BUDGET))
            self.assertEqual(buyer.add_provider(net.locator(seller)), seller.identity)
            with self.assertRaises(FileNotFoundError):
                place_order(order, buyer)
            save_order(order, buyer, seller.identity, replace(RIDE, units=RIDE.units - 1))
            with self.assertRaises(FileExistsError):
                save_order(order, buyer, seller.identity, RIDE)
            with self.assertRaises(ValueError):
                place_order(order, net.agent("other", limit=credit(BUDGET)))
            net.crash_sender("customer", operation="quote", when="after")
            with self.assertRaises(Crashed):
                place_order(order, buyer)
            net.advance(60)
            with self.assertRaises(ApprovalNeeded):
                place_order(order, net.restart("customer"))
            self.assertEqual(net.count("accept"), 0)
            self.assertEqual(book.count_bookings(path, seller.identity), 0)

    def test_offline_readers_remember_a_withdrawal_without_losing_the_booking(self):
        for offer in (RIDE, ROOM, LAMP, TASK):
            with self.subTest(app=offer.name), TemporaryDirectory() as folder, LocalNetwork() as net:
                path = Path(folder) / "business.db"
                book.create(path)
                seller = net.agent("seller", purposes=("mesh", "offer", "serve", "record-payment"))
                offer_services(seller, path, offer)
                service = "reserve-" + offer.service
                buyer = net.agent("first", limit=credit(BUDGET))
                with discovery.directories(net) as directories:
                    provider = directories.discover(seller, buyer, offer, service)
                    # Each reader also has the live offer on disk, from an earlier file exchange.
                    for _, reader in directories.pairs:
                        discovery.ingest(reader, directories.original, provider)
                    paid = buyer.ask(provider, service, offer.request)
                    accepts = net.count("accept")
                    directories.withdraw(seller)
                    last = directories._current()

                # The directories are gone. Only the previously verified withdrawal can be shown.
                offline = []
                for _, previous in directories.pairs:
                    with MeshNode(net.restart(previous.agent), mesh=directories.mesh) as reader:
                        result = reader.find(directories.topic)
                        self.assertFalse(result.report.answers)
                        self.assertEqual(len(result.records), 0)
                        self.assertEqual([digest(w) for w in result.withdrawals], [digest(last)])
                        offline.append(result)
                with self.assertRaises(discovery.Unavailable):
                    discovery.select(offline, directories.topic, service)
                again = net.restart("first").ask(provider, service, offer.request)
                self.assertTrue(again.continued)
                self.assertEqual((again.operation, again.content), (paid.operation, paid.content))
                self.assertEqual(net.count("accept"), accepts)
                self.assertEqual(book.count_bookings(path, provider), 1)

    def test_reopening_preserves_the_original_booking(self):
        for offer in (RIDE, ROOM, LAMP, TASK):
            for returning in (False, True):
                with self.subTest(app=offer.name, returning=returning), TemporaryDirectory() as folder:
                    path = Path(folder) / "business.db"
                    book.create(path)
                    with LocalNetwork() as net, discovery.directories(net) as directories:
                        self.reopen(net, path, offer, directories, returning)

    def reopen(self, net, path, offer, directories, returning):
        seller = net.agent("seller", purposes=("mesh", "offer", "serve", "record-payment"))
        offer_services(seller, path, offer)
        service = "reserve-" + offer.service
        first = net.agent("first", limit=credit(BUDGET))
        provider = directories.discover(seller, first, offer, service)
        first_order = path.with_name("original-order.json")
        save_order(first_order, first, provider, offer)
        paid = place_order(first_order, first)
        original = json.loads(paid.content)
        self.assertFalse(book.available(path, provider, offer))
        directories.withdraw(seller)
        withdrawn = directories._current()
        self.assertTrue(withdrawn["withdrawn"])

        # A finished ride, cancelled stay, returned lamp and refunded dispute all free capacity.
        states, refund = decisions(path, provider, offer, original,
                                   lambda *args: first.ask(provider, *args), dispute=offer == TASK)
        if refund:
            return_due(path, seller)
            first.refresh_payment(paid.operation)
        self.assertTrue(book.available(path, provider, offer))
        first = net.restart("first")
        second = first if returning else net.agent("second", limit=credit(BUDGET))
        routes = {provider: net.locator(seller)}
        with self.assertRaises(discovery.Unavailable):
            discovery.bind(second, directories._current(), routes)

        # Only one directory has the new offer. The other still reports the withdrawal.
        pack = directories.announce(seller, offer, service)
        discovery.ingest(directories.pairs[0][0], pack, provider)
        reopened = directories._current()
        self.assertGreater(int(reopened["revision"]), int(withdrawn["revision"]))
        self.assertEqual(discovery.bind(second, reopened, routes), provider)
        if returning:
            # Record a separate purchase. The restarted app has only the file and its buyer.
            order = path.with_name("next-order.json")
            save_order(order, first, provider, offer)
            accepts, lookups = net.count("accept"), net.count("lookup")
            net.crash_sender("first", operation="accept", when="after")
            with self.assertRaises(Crashed):
                place_order(order, first)
            self.assertEqual(book.count_bookings(path, provider), 2)
            first = second = net.restart("first")
            current = place_order(order, first)
            self.assertTrue(current.continued)
            replay = place_order(order, first)
            self.assertTrue(replay.continued)
            self.assertEqual((replay.operation, replay.content, replay.paid),
                             (current.operation, current.content, current.paid))
            self.assertEqual(net.count("accept"), accepts + 1)
            self.assertEqual(net.count("lookup"), lookups + 1)
        else:
            current = second.ask(provider, service, offer.request)
        self.assertNotEqual(paid.operation.operation_key, current.operation.operation_key)
        self.assertEqual(current.paid, credit(offer.units))
        new_booking = json.loads(current.content)["booking"]
        self.assertNotEqual(new_booking, original["booking"])

        again = place_order(first_order, first)
        self.assertTrue(again.continued)
        self.assertEqual(again.operation.operation_key, paid.operation.operation_key)
        self.assertEqual(again.content, paid.content)
        self.assertEqual(again.paid, credit(offer.units - refund))
        self.assertEqual(book.status(path, provider, first.identity, offer.service,
                                     original["booking"])["state"], states[-1])
        self.assertEqual(book.status(path, provider, second.identity, offer.service,
                                     new_booking)["state"], offer.initial)
        self.assertFalse(book.available(path, provider, offer))
        self.assertEqual(book.count_bookings(path, provider), 2)
        self.assertCountEqual([(s.caller, s.operation_key) for s in seller.desk.sales() if s.service_id == service],
                              [(first.identity, paid.operation.operation_key),
                               (second.identity, current.operation.operation_key)])


class SignedActions(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "business.db"
        book.create(self.path)
        self.net = LocalNetwork()
        self.addCleanup(self.net.close)

    def test_only_the_buyers_fresh_reply_confirms_its_keys(self):
        seller = self.net.agent("seller")
        buyer = self.net.agent("customer")
        keys = buyer.keys.evidence()
        old = []

        def remember(nonce):
            old.append(nonce)
            return nonce, keys

        with patch.object(seller.store.evidence, "confirm", wraps=seller.store.evidence.confirm) as confirm:
            confirm_buyer(seller.store, buyer.identity, remember)
            confirm.assert_called_once()
            with self.assertRaisesRegex(RuntimeError, "Stale reply"):
                confirm_buyer(seller.store, buyer.identity, lambda nonce: (old[0], keys))
            with self.assertRaisesRegex(RuntimeError, "Wrong buyer"):
                confirm_buyer(seller.store, buyer.identity, lambda nonce: (nonce, seller.keys.evidence()))
            confirm.assert_called_once()

    def test_a_partial_search_waits_before_booking_but_does_not_erase_a_purchase(self):
        seller = self.net.agent("seller", purposes=("mesh", "offer", "serve", "record-payment"))
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        offer_services(seller, self.path, RIDE)
        service = "reserve-ride"
        routes = {seller.identity: self.net.locator(seller)}
        with discovery.directories(self.net) as directories:
            reader = directories.pairs[1][1]
            find = reader.find

            def partial(topic):
                # The listing and the HTTPS lookup are real. Simulate one other unread name.
                result = find(topic)
                self.assertEqual(len(result.records), 1)
                self.assertFalse(result.incomplete)
                return replace(result, incomplete=True)

            with patch.object(reader, "find", side_effect=partial):
                with self.assertRaises(discovery.Unavailable):
                    directories.discover(seller, buyer, RIDE, service)
            self.assertFalse(buyer.providers())
            self.assertFalse(buyer.history())
            self.assertTrue(book.available(self.path, seller.identity, RIDE))
            self.assertFalse(seller.desk.sales())

            provider = discovery.bind(buyer, directories._current(), routes)
            paid = buyer.ask(provider, service, RIDE.request)
            directories.withdraw(seller)
            with self.assertRaises(discovery.Unavailable):
                discovery.bind(buyer, directories._current(), routes)
        buyer = self.net.restart("customer")
        again = buyer.ask(provider, service, RIDE.request)
        self.assertTrue(again.continued)
        self.assertEqual(again.operation.operation_key, paid.operation.operation_key)
        self.assertEqual(again.paid, credit(RIDE.units))
        self.assertEqual(book.count_bookings(self.path, seller.identity), 1)
        self.assertEqual(len(seller.desk.sales()), 1)

    def test_seller_manifest_and_service_must_all_match_before_checkout(self):
        seller = self.net.agent("seller")
        other = self.net.agent("other")
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        offer_services(seller, self.path, RIDE)
        offer_services(other, self.path, RIDE)
        live = {"issuer": seller.identity, "nodes": [seller.identity], "listing_id": "reserve-ride",
                "kind": "action", "manifest": digest(seller.desk.manifest()),
                "availability": "open", "withdrawn": False}
        routes = {seller.identity: self.net.locator(seller)}
        for route, record in [
            ({}, live),
            ({seller.identity: self.net.locator(other)}, live),
            (routes, dict(live, nodes=[other.identity])),
            (routes, dict(live, manifest=None)),
            (routes, dict(live, manifest=digest(other.desk.manifest()))),
            (routes, dict(live, listing_id="reserve-stay")),
            (routes, dict(live, listing_id="status-ride")),
            (routes, dict(live, availability="closed")),
        ]:
            with self.subTest(record=record), self.assertRaises(discovery.Unavailable):
                discovery.bind(buyer, record, route)
        self.assertEqual(discovery.bind(buyer, live, routes), seller.identity)
        self.assertEqual(buyer.history(), [])
        self.assertTrue(book.available(self.path, seller.identity, RIDE))

    def test_each_example_finishes_once_and_balances(self):
        for offer, dispute, states, cost in [
            (RIDE, False, ["booked", "riding", "completed"], "3.25"),
            (ROOM, False, ["reserved", "cancelled"], "0.00"),
            (LAMP, False, ["reserved", "shipped", "returned"], "0.00"),
            (TASK, False, ["commissioned", "submitted", "approved"], "6.00"),
            (TASK, True, ["commissioned", "submitted", "disputed", "refund-granted"], "0.00"),
        ]:
            with self.subTest(offer=offer.name, dispute=dispute):
                result = exercise(offer, dispute=dispute)
                self.assertEqual(result["bookings"], 1)
                self.assertEqual(result["states"], states)
                self.assertEqual(result["test_credit"]["net"], cost + " test:credit")
                self.assertEqual(result["test_credit"]["refund"], "confirmed" if cost == "0.00" else "none")

    def test_replacement_waits_for_quote_history_and_a_keeper_reply(self):
        result = replace_seller(LAMP, interruptions=True)
        self.assertEqual(result["bookings"], 1)
        self.assertEqual(result["lookups"], 1)
        self.assertEqual(result["paid"], "2.40 test:credit")
        self.assertEqual(result["seller_received"], result["paid"])
        self.assertEqual(result["buyer_left"], "17.60 test:credit")

    def test_completed_stay_keeps_the_nights_and_returns_only_the_agreed_deposit(self):
        seller = self.net.agent("seller")
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        offer_services(seller, self.path, ROOM)
        paid = buyer.ask(seller, "reserve-stay", ROOM.request)
        booking = json.loads(paid.content)["booking"]
        for step in ("check-in", "check-out"):
            book.fulfil(self.path, seller.identity, booking, step)
        changed = replace(ROOM, request=dict(ROOM.request, deposit_units=250))
        with patch.dict(book.BY_SERVICE, {"stay": changed}):
            return_due(self.path, seller, lose_confirmation=True)
            self.assertEqual(len(book.due(self.path, seller.identity)), 1)
            sale, = seller.desk.sales()
            self.assertEqual((sale.charged, sale.returned), (credit(500), credit(100)))
        seller = self.net.restart("seller")
        with patch.dict(book.BY_SERVICE, clear=True):
            return_due(self.path, seller)
        self.assertFalse(book.due(self.path, seller.identity))
        self.assertFalse(book.available(self.path, seller.identity, ROOM))
        buyer.refresh_payment(paid.operation)
        self.assertEqual(buyer.result(paid.operation).paid, credit(400))
        self.assertEqual(buyer.wallet.available, credit(BUDGET - 400))

    def test_complete_stay_after_a_lost_booking_and_refund_confirmation(self):
        result = exercise(ROOM, complete_stay=True)
        self.assertEqual(result["states"], ["reserved", "occupied", "completed"])
        self.assertEqual(result["test_credit"], {"charged": "5.00 test:credit", "refund": "confirmed",
                                                 "net": "4.00 test:credit"})

    def test_a_late_return_does_not_release_the_next_buyers_lamp(self):
        seller = self.net.agent("seller")
        first = self.net.agent("first", limit=credit(BUDGET))
        second = self.net.agent("second", limit=credit(BUDGET))
        offer_services(seller, self.path, LAMP)
        sale = first.ask(seller, "reserve-market", LAMP.request)
        booking = json.loads(sale.content)["booking"]
        book.fulfil(self.path, seller.identity, booking, "ship")
        request = {"booking": booking, "action": "return"}
        returned = first.ask(seller, "manage-market", request)
        return_due(self.path, seller, lose_confirmation=True)
        self.assertEqual(len(book.due(self.path, seller.identity)), 1)

        next_sale = second.ask(seller, "reserve-market", LAMP.request)
        # The old worker repeats the exact command while the refund still looks due.
        scope = seller.identity, first.identity, returned.operation.operation_key
        self.assertEqual(book.decide(self.path, scope, "manage-market", request), json.loads(returned.content))
        return_due(self.path, seller)
        self.assertFalse(book.due(self.path, seller.identity))
        self.assertFalse(book.available(self.path, seller.identity, LAMP))
        self.assertEqual(book.count_bookings(self.path, seller.identity), 2)
        first.refresh_payment(sale.operation)
        second.refresh_payment(next_sale.operation)
        self.assertEqual(first.result(sale.operation).paid, credit(0))
        self.assertEqual(first.wallet.available, credit(BUDGET))
        self.assertEqual(second.result(next_sale.operation).paid, credit(LAMP.units))
        self.assertEqual(second.wallet.available, credit(BUDGET - LAMP.units))

    def test_return_uses_the_recorded_charge_after_the_offer_disappears(self):
        seller = self.net.agent("seller")
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        offer_services(seller, self.path, ROOM)
        paid = buyer.ask(seller, "reserve-stay", ROOM.request)
        booking = json.loads(paid.content)["booking"]
        buyer.ask(seller, "manage-stay", {"booking": booking, "action": "cancel"})
        with patch.dict(book.BY_SERVICE, clear=True):
            return_due(self.path, seller)
        self.assertFalse(book.due(self.path, seller.identity))
        buyer.refresh_payment(paid.operation)
        self.assertEqual(buyer.result(paid.operation).paid, credit(0))
        self.assertEqual(buyer.wallet.available, credit(BUDGET))

    def test_unconfirmed_action_waits_for_the_worker(self):
        seller = self.net.agent("seller")
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        offer_services(seller, self.path, LAMP)
        quote = buyer.quote(seller, "reserve-market", LAMP.request)
        # The application call is still in flight when the provider stops.
        with patch("example.dispatch", side_effect=Crashed("waiting for worker")):
            with self.assertRaises((NoReply, Unreachable, StillWorking, OutcomeUnknown)):
                buyer.accept(quote, wait=0)

        seller = self.net.restart("seller")
        offer_services(seller, self.path, LAMP)
        pending, = seller.desk.sales("unknown")
        self.assertIsNone(reconcile(self.path, seller, pending, LAMP.request))
        self.assertEqual(seller.desk.sales()[0].state, "unknown")
        self.assertEqual(book.count_bookings(self.path, seller.identity), 0)
        self.assertEqual(buyer.operation(quote.operation_key).spent, credit(0))

        # The original worker finishes. A different response cannot settle this order.
        scope = (seller.identity, buyer.identity, quote.operation_key)
        book.decide(self.path, scope, "reserve-market", LAMP.request)
        with self.assertRaises(book.Declined):
            reconcile(self.path, seller, pending, dict(LAMP.request, quantity=2))
        self.assertEqual(reconcile(self.path, seller, pending, LAMP.request).state, "ready")
        self.assertEqual(buyer.ask(seller, "reserve-market", LAMP.request).paid, credit(LAMP.units))
        self.assertEqual(book.count_bookings(self.path, seller.identity), 1)

    def test_restart_after_losing_a_short_ride_quote(self):
        seller = self.net.agent("seller")
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        offer_services(seller, self.path, RIDE)
        provider = buyer.add_provider(self.net.locator(seller))
        order = self.path.with_name("ride.json")
        save_order(order, buyer, provider, RIDE)
        self.net.crash_sender("customer", operation="quote", when="after")
        with self.assertRaises(Crashed):
            place_order(order, buyer)
        self.assertEqual(self.net.count("accept"), 0)
        self.assertEqual(book.count_bookings(self.path, provider), 0)
        self.net.advance(60)
        buyer = self.net.restart("customer")
        paid = place_order(order, buyer)
        repeat = place_order(order, buyer)
        self.assertEqual((repeat.operation, repeat.content), (paid.operation, paid.content))
        self.assertEqual(self.net.count("accept"), 1)
        self.assertEqual(book.count_bookings(self.path, provider), 1)
        self.assertEqual(paid.paid, credit(RIDE.units))
        self.assertEqual(buyer.wallet.available, credit(BUDGET - RIDE.units))

    def test_partition_before_sending_resumes_the_same_purchase(self):
        seller = self.net.agent("seller")
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        offer_services(seller, self.path, RIDE)
        quote = buyer.quote(seller, "reserve-ride", RIDE.request)
        self.net.partition([buyer], [seller])
        with self.assertRaises(Unreachable):
            buyer.accept(quote, wait=0)
        self.assertEqual(buyer.wallet.available, credit(BUDGET - RIDE.units))
        self.assertEqual(book.count_bookings(self.path, seller.identity), 0)
        self.net.heal()
        answer = buyer.ask(seller, "reserve-ride", RIDE.request)
        self.assertEqual(answer.operation.operation_key, quote.operation_key)
        self.assertEqual(answer.paid, credit(RIDE.units))
        self.assertEqual(book.count_bookings(self.path, seller.identity), 1)

    def test_competing_quote_can_be_refused_without_a_charge(self):
        seller = self.net.agent("seller")
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        other = self.net.agent("other", limit=credit(BUDGET))
        offer_services(seller, self.path, RIDE)
        quote = other.quote(seller, "reserve-ride", RIDE.request)
        buyer.ask(seller, "reserve-ride", RIDE.request)
        with self.assertRaises(NotDelivered):
            other.accept(quote)
        self.assertEqual(other.operation(quote.operation_key).state, "refused")
        self.assertEqual(other.wallet.available, credit(BUDGET))
        self.assertEqual(book.count_bookings(self.path, seller.identity), 1)

    def test_quote_expires_at_sixty_seconds(self):
        seller = self.net.agent("seller")
        buyer = self.net.agent("customer", limit=credit(BUDGET))
        offer_services(seller, self.path, RIDE)
        quote = buyer.quote(seller, "reserve-ride", RIDE.request)
        self.net.advance(60)
        with self.assertRaises(QuoteExpired):
            buyer.accept(quote)
        self.assertEqual(buyer.wallet.available, credit(BUDGET))
        self.assertEqual(book.count_bookings(self.path, seller.identity), 0)


if __name__ == "__main__":
    unittest.main()
