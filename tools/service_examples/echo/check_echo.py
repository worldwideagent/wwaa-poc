"""A Python SDK fixture for a JavaScript caller. All stores and credentials are disposable."""
import json
import multiprocessing
import os
import secrets
import ssl
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from wwaa import Agent, Money
from wwaa.net.frame import FrameServer
from wwaa.net.http_server import HttpServer
from wwaa.service import Source
from wwaa.standard.encoding import digest, raw_digest, unb64
from wwaa.testing import make_certificate

CALLER = Path(__file__).with_name("caller.mjs")
MESSAGE = "snow 雪 ☃"
LOST = 73
PRICE = "0.40"
ABOVE_LIMIT = "0.41"


def serve(folder, password, first, drop, channel, mode, amount, unused):
    """Run in a child so a simulated loss can stop the seller before it sends a reply."""
    store = folder / "seller"
    price = Money(amount, "test:credit") if amount else None
    share = Money(unused, "test:credit") if unused else None
    seller = Agent.create(store, "seller", passphrase=password, quick=True) if first else Agent.open(
        store, passphrase=password)

    class Endpoint:
        def handle(self, operation, body):
            with (folder / "requests").open("a") as log:
                print(operation, file=log)
            response = seller.handle(operation, body)
            if operation in ("accept", "lookup"):
                # The test observes the seller's result before any simulated loss.
                record = body["record"]
                decision = response["operation"]
                view = {"operation": decision["operation_key"], "acceptance": decision["acceptance_digest"],
                        "answer": digest(response["answer"]), "content": raw_digest(unb64(response["content"]))}
                view["receipt"] = digest(response["receipt"]) if response["receipt"] else None
                view["receipt_revision"] = response["receipt"]["revision"] if response["receipt"] else None
                if operation == "accept":
                    view["quote"] = record["quote_digest"]
                else:
                    view["nonce"] = record["nonce"]
                with (folder / "decisions").open("a") as log:
                    print(json.dumps(view), file=log)
            if operation == drop and response["operation"]["state"] == "ready":
                os._exit(LOST)
            return response

    with seller:
        cert = make_certificate("127.0.0.1")
        listener, endpoint = (HttpServer, "https") if mode == "https" else (FrameServer, "tls")
        with listener(Endpoint(), port=0, tls=cert.server) as server:
            seller.endpoints[endpoint] = [server.locator]
            if first:
                # After restart, the application no longer offers this service.
                # An echo never consults the optional glossary, so its share stays with the buyer.
                sources = [Source("Glossary", raw_digest(b"glossary"), seller.identity, share)] if share else []

                @seller.service("echo", price=price, sources=sources)
                def echo(text: str) -> str:
                    with (folder / "executions").open("ab") as log:
                        log.write(text.encode() + b"\n")
                    return text

            root, = cert.client.get_ca_certs(binary_form=True)
            (folder / "buyer" / "ca.pem").write_text(ssl.DER_cert_to_PEM_cert(root))
            channel.send((seller.identity, urlsplit(server.locator).port))
            if not channel.poll(180):
                raise TimeoutError("Buyer did not finish")
            channel.recv()
            sales = list(seller.desk.sales())
            if not sales:
                channel.send(None)
                return
            sale, = sales
            channel.send((sale.operation_key, sale.state, sale.charged.amount if sale.charged else 0))


class EchoTest(unittest.TestCase):
    def exchange(self, *drops, first="frame-stream", restart="frame-stream", amount=None, unused=None):
        paid = amount is not None
        charged = Money(amount, "test:credit").amount if paid else 0
        if unused:
            charged -= Money(unused, "test:credit").amount
        ctx = multiprocessing.get_context("spawn")
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            store = folder / "buyer"
            store.mkdir(mode=0o700)
            password = secrets.token_urlsafe()
            provider = None

            def call(port, service="echo", text=MESSAGE, credit=paid, action="exchange"):
                rail = "test-credit" if credit else "none"
                return subprocess.run(["node", CALLER, store, str(port), provider, service, text, mode, rail, action],
                                      text=True, capture_output=True, timeout=150)

            for turn, loss in enumerate((*drops, None)):
                parent, child = ctx.Pipe()
                mode = restart if turn else first
                peer = ctx.Process(target=serve, args=(folder, password, not turn, loss, child, mode, amount, unused))
                with parent, child:
                    peer.start()
                    child.close()
                    try:
                        self.assertTrue(parent.poll(90))
                        issuer, port = parent.recv()
                        if not turn:
                            provider = issuer
                        self.assertEqual(provider, issuer)
                        if turn:
                            pending = (store / "pending").read_bytes()
                            page = call(port, action="inspect")
                            self.assertEqual(page.returncode, 0, page.stderr)
                            self.assertTrue((store / "pending").read_bytes() == pending)
                            self.assertFalse((store / "result").exists())
                        reply = call(port)
                        if amount == ABOVE_LIMIT:
                            self.assertEqual(reply.returncode, 1)
                            self.assertFalse(reply.stdout)
                            self.assertNotIn(MESSAGE, reply.stderr)
                            self.assertFalse((store / "pending").exists())
                            self.assertFalse((store / "result").exists())
                            parent.send("stop")
                            self.assertTrue(parent.poll(45))
                            self.assertIsNone(parent.recv())
                            peer.join(20)
                            self.assertEqual(peer.exitcode, 0)
                            self.assertEqual((folder / "requests").read_text().splitlines(), ["manifest", "quote"])
                            self.assertFalse((folder / "executions").exists())
                            return
                        if loss:
                            peer.join(10)
                            self.assertEqual(peer.exitcode, LOST)
                            self.assertNotEqual(reply.returncode, 0)
                            self.assertTrue((store / "pending").is_file())
                            hold = json.loads((store / "pending").read_bytes())["max_total"]
                            self.assertEqual(hold["amount"], "40" if paid else "0")
                            self.assertFalse((store / "result").exists())
                            continue
                        self.assertEqual(reply.returncode, 0, reply.stderr)
                        report = json.loads(reply.stdout)
                        if turn:
                            self.assertEqual(json.loads(page.stdout), {
                                "operation": report["operation"], "acceptance": report["acceptance"],
                                "state": "ready", "still_chargeable": "0",
                            })
                        self.assertEqual(report["from"], "lookup" if turn else "accept")
                        self.assertEqual(report["amount"], "40" if paid else "0")
                        self.assertEqual(report["charged"], str(charged))
                        self.assertEqual(bool(report["receipt"]), paid)
                        self.assertEqual(report["receipt_revision"], "2" if paid else None)
                        self.assertEqual(report["text"], MESSAGE)
                        parent.send("stop")
                        self.assertTrue(parent.poll(45))
                        self.assertEqual(parent.recv(), (report["operation"], "ready", charged))
                        peer.join(20)
                        self.assertEqual(peer.exitcode, 0)
                    finally:
                        if peer.is_alive():
                            peer.terminate()
                        peer.join()

            # All sellers are now offline. A local read must still check the original invitation.
            self.assertEqual(json.loads(call(0).stdout), {**report, "from": "disk"})
            for wrong in (call(0, text="different"), call(0, service="different"), call(0, credit=not paid)):
                self.assertNotEqual(wrong.returncode, 0)
                self.assertFalse(wrong.stdout)
            # A stored charge limit or reply that disagrees with the signed records must fail.
            for filename, key, field, value in (("pending", "max_total", "amount", "1"),
                                               ("result", "reply", "content", "YWJj")):
                path = store / filename
                original = path.read_bytes()
                record = json.loads(original)
                record[key][field] = value
                path.write_bytes(json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode())
                wrong = call(0)
                self.assertNotEqual(wrong.returncode, 0)
                self.assertFalse(wrong.stdout)
                path.write_bytes(original)
            requests = (folder / "requests").read_text().splitlines()
            self.assertEqual(requests, ["manifest", "quote", "accept"] + ["open-operations", "lookup"] * len(drops))
            decisions = [json.loads(row) for row in (folder / "decisions").read_text().splitlines()]
            self.assertEqual(len(decisions), 1 + len(drops))
            self.assertEqual(len({view.pop("nonce") for view in decisions[1:]}), len(drops))
            for view in decisions:
                self.assertEqual(view, {field: report[field] for field in view})
            self.assertEqual((folder / "executions").read_bytes(), MESSAGE.encode() + b"\n")

    def test_delivery(self):
        self.exchange()

    def test_paid_delivery(self):
        self.exchange(amount=PRICE)

    def test_paid_lookup_after_two_lost_replies(self):
        self.exchange("accept", "lookup", first="https", amount=PRICE)

    def test_unused_source_reduces_the_charge(self):
        self.exchange(amount=PRICE, unused="0.25")

    def test_zero_charge_after_a_lost_reply(self):
        self.exchange("accept", first="https", amount=PRICE, unused=PRICE)

    def test_above_limit_stops_before_acceptance(self):
        self.exchange(first="https", amount=ABOVE_LIMIT)

    def test_lost_acceptance_reply(self):
        self.exchange("accept")

    def test_lost_acceptance_and_lookup_replies(self):
        self.exchange("accept", "lookup")

    def test_lookup_over_https_after_a_lost_frame(self):
        self.exchange("accept", restart="https")

    def test_lookup_over_a_stream_after_a_lost_https_reply(self):
        self.exchange("accept", first="https")


if __name__ == "__main__":
    unittest.main()
