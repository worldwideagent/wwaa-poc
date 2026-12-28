"""Run in the SDK and draft reference environment described in README.md."""

import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import Mock, patch

import offers
import recover
import witness
from preview_store import database, exchange, initialize
from recover import EXAMPLES, LATER, NOW, core


class RecoveryExamples(unittest.TestCase):
    def test_one_result_after_restart_and_duplicate_delivery(self):
        for app, (service, preview) in EXAMPLES.items():
            with self.subTest(app=app):
                with patch.object(recover, "read_result", wraps=recover.read_result) as read:
                    result = recover.exercise(app)
                self.assertEqual(result, {"service": service, "after_loss": "unknown",
                                          "lookup": "ready", "preview": preview,
                                          "operations": 1, "calculations": 1})
                seller, quote, acceptance, reply = read.call_args.args
                # The correct signatures do not authorize changed content.
                body = recover.read_frame(reply, 35, reply=True)
                body["content"] = core.b64(b'{"unexpected":true}')
                with self.assertRaisesRegex(core.Refused, "BINDING_MISMATCH"):
                    recover.read_result(seller, quote, acceptance, core.frame(35, body, response=True))
                # A valid result for one operation cannot close a different one.
                other = dict(acceptance, operation_key=recover.identifier())
                with self.assertRaisesRegex(core.Refused, "BINDING_MISMATCH"):
                    recover.read_result(seller, quote, other, reply)

    @unittest.skipUnless(os.name == "posix", "the pipe example uses POSIX descriptors")
    def test_a_fresh_seller_recovers_the_same_decision(self):
        for app, (service, preview) in EXAMPLES.items():
            with self.subTest(app=app):
                result = recover.exercise(app, deliver=witness.replace_seller)
                self.assertEqual(result, {"service": service, "after_loss": "unknown",
                                          "lookup": "ready", "preview": preview,
                                          "operations": 1, "calculations": 1})

    def test_wait_prevents_request(self):
        discovery = offers.exercise("OpenRide")
        for stage in ("key_accepted", "mirror_only", "all_sources", "old_offer_replayed"):
            with self.subTest(stage=stage), patch.object(recover, "trial", return_value=discovery[stage]):
                with self.assertRaisesRegex(RuntimeError, "no free trial"):
                    recover.exercise("OpenRide")


class ProviderStorage(unittest.TestCase):
    """Short records isolate storage after verification. The four demos use real signed frames."""

    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.quote = {"type": "wwap.quote", "version": 1, "issuer": "shop", "caller": "visitor"}
        scope = {"version": 1, "caller": "visitor", "audience": "shop", "operation_key": "one"}
        self.acceptance = dict(scope, type="wwap.acceptance", quote_digest=core.digest(self.quote))
        self.question = dict(scope, type="wwap.lookup", nonce="fresh", issued_at=LATER,
                             acceptance_digest=core.digest(self.acceptance))
        initialize(self.folder, self.quote)
        self.calculate = Mock(return_value={"content": core.b64(b"one preview")})

    def send(self, record):
        return exchange(self.folder, record, LATER, self.calculate)

    def test_a_seller_lost_before_commit_can_start_over(self):
        source, sink = BytesIO(), BytesIO()
        witness.send(source, verified=self.acceptance, at=LATER)
        source.seek(0)
        witness.store(self.folder, source, sink)  # Seller disconnects before sending its decision.
        sink.seek(0)
        self.assertEqual(witness.receive(sink), {"quote": self.quote})
        self.assertFalse(sink.read())
        with database(self.folder) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM effects").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM decisions").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT number FROM note.latest").fetchone(), (0,))
        self.assertEqual(self.send(self.acceptance), self.calculate.return_value)

    def test_a_new_seller_cannot_decide_without_its_store(self):
        sink = BytesIO()
        with self.assertRaisesRegex(core.Refused, "BUSY"):
            witness.remote((BytesIO(), sink), self.acceptance, LATER, self.calculate)
        self.calculate.assert_not_called()
        sink.seek(0)
        self.assertEqual(witness.receive(sink)["verified"], self.acceptance)

    def test_a_missing_store_never_opens_as_empty(self):
        missing = self.folder / "missing"
        missing.mkdir()
        source, sink = BytesIO(), BytesIO()
        witness.send(source, verified=self.acceptance, at=LATER)
        source.seek(0)
        witness.store(missing, source, sink)
        sink.seek(0)
        with self.assertRaisesRegex(core.Refused, "BUSY"):
            witness.receive(sink)
        self.assertFalse(list(missing.iterdir()))

    def test_two_deliveries_and_repeated_question(self):
        ready = Barrier(2)

        def deliver():
            ready.wait(timeout=10)
            return self.send(self.acceptance)

        with ThreadPoolExecutor(2) as workers:
            requests = [workers.submit(deliver) for _ in range(2)]
            answers = [request.result() for request in requests]
        self.assertEqual(answers, [self.calculate.return_value] * 2)
        self.assertEqual(self.send(self.question), answers[0])
        with self.assertRaisesRegex(core.Refused, "NOT_CURRENT"):
            self.send(self.question)
        self.calculate.assert_called_once_with(self.quote)

    def test_scope_and_digest_conflicts_leave_the_decision_intact(self):
        result = self.send(self.acceptance)
        for field in ("caller", "audience"):
            with self.assertRaisesRegex(core.Refused, "BINDING_MISMATCH"):
                self.send(dict(self.question, **{field: "someone-else"}))
        for other in (dict(self.acceptance, issued_at=NOW), dict(self.acceptance, operation_key="two"),
                      dict(self.question, acceptance_digest="different")):
            with self.assertRaisesRegex(core.Refused, "OPERATION_KEY_CONFLICT"):
                self.send(other)
        with self.assertRaisesRegex(core.Refused, "NOT_CURRENT"):
            self.send(self.question)  # The conflicting lookup already used this nonce.
        self.assertEqual(self.send(dict(self.question, nonce="another")), result)
        self.calculate.assert_called_once()

    def test_missing_or_stale_history_cannot_repeat_work(self):
        book = self.folder / "book.db"
        note = self.folder / "note.db"
        earlier = book.read_bytes()  # Database closed, before the first decision.
        result = self.send(self.acceptance)
        current = book.read_bytes()
        for path in (book, note):
            saved = path.rename(path.with_suffix(".saved"))
            for record in (self.question, self.acceptance):
                with self.assertRaisesRegex(core.Refused, "BUSY"):
                    self.send(record)
            self.assertFalse(path.exists(), "must not provision an empty store on restart")
            saved.rename(path)
        book.write_bytes(earlier)
        with self.assertRaisesRegex(core.Refused, "BUSY"):
            self.send(self.question)
        with self.assertRaisesRegex(core.Refused, "QUOTE_EXPIRED"):
            self.send(self.acceptance)
        book.write_bytes(current)
        self.assertEqual(self.send(dict(self.question, nonce="later")), result)
        self.calculate.assert_called_once()

    def test_failed_commit_leaves_no_effect(self):
        with database(self.folder) as db:
            db.execute("""CREATE TRIGGER stop BEFORE INSERT ON decisions
                          BEGIN SELECT RAISE(ABORT, 'injected failure'); END""")
        with self.assertRaisesRegex(core.Refused, "BUSY"):
            self.send(self.acceptance)
        with database(self.folder) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM effects").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT count(*) FROM decisions").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT number FROM note.latest").fetchone(), (0,))
            db.execute("DROP TRIGGER stop")
        self.assertEqual(self.send(self.acceptance), self.calculate.return_value)


if __name__ == "__main__":
    unittest.main()
