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

from wwaa import Agent
from wwaa.net.frame import FrameServer
from wwaa.net.http_server import HttpServer
from wwaa.standard.encoding import digest, raw_digest, unb64
from wwaa.testing import make_certificate

CALLER = Path(__file__).with_name("caller.mjs")
MESSAGE = "snow 雪 ☃"
LOST = 73


def serve(folder, password, first, drop, channel, mode):
    """Run in a child so a simulated loss can stop the seller before it sends a reply."""
    store = folder / "seller"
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
                @seller.service("echo")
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
            sale, = seller.desk.sales()
            channel.send((sale.operation_key, sale.state))


class EchoTest(unittest.TestCase):
    def exchange(self, *drops, first="frame-stream", restart="frame-stream"):
        ctx = multiprocessing.get_context("spawn")
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            store = folder / "buyer"
            store.mkdir(mode=0o700)
            password = secrets.token_urlsafe()
            provider = None

            def call(port, service="echo", text=MESSAGE):
                return subprocess.run(["node", CALLER, store, str(port), provider, service, text, mode],
                                      text=True, capture_output=True, timeout=150)

            for turn, loss in enumerate((*drops, None)):
                parent, child = ctx.Pipe()
                mode = restart if turn else first
                peer = ctx.Process(target=serve, args=(folder, password, not turn, loss, child, mode))
                with parent, child:
                    peer.start()
                    child.close()
                    try:
                        self.assertTrue(parent.poll(90))
                        issuer, port = parent.recv()
                        if not turn:
                            provider = issuer
                        self.assertEqual(provider, issuer)
                        reply = call(port)
                        if loss:
                            peer.join(10)
                            self.assertEqual(peer.exitcode, LOST)
                            self.assertNotEqual(reply.returncode, 0)
                            self.assertTrue((store / "pending").is_file())
                            self.assertFalse((store / "result").exists())
                            continue
                        self.assertEqual(reply.returncode, 0, reply.stderr)
                        report = json.loads(reply.stdout)
                        self.assertEqual(report["from"], "lookup" if turn else "accept")
                        self.assertEqual(report["amount"], "0")
                        self.assertEqual(report["text"], MESSAGE)
                        parent.send("stop")
                        self.assertTrue(parent.poll(45))
                        self.assertEqual(parent.recv(), (report["operation"], "ready"))
                        peer.join(20)
                        self.assertEqual(peer.exitcode, 0)
                    finally:
                        if peer.is_alive():
                            peer.terminate()
                        peer.join()

            # All sellers are now offline. A local read must still check the original invitation.
            self.assertEqual(json.loads(call(0).stdout), {**report, "from": "disk"})
            for wrong in (call(0, text="different"), call(0, service="different")):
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
            self.assertEqual(requests, ["manifest", "quote", "accept"] + ["lookup"] * len(drops))
            decisions = [json.loads(row) for row in (folder / "decisions").read_text().splitlines()]
            self.assertEqual(len(decisions), 1 + len(drops))
            self.assertEqual(len({view.pop("nonce") for view in decisions[1:]}), len(drops))
            for view in decisions:
                self.assertEqual(view, {field: report[field] for field in view})
            self.assertEqual((folder / "executions").read_bytes(), MESSAGE.encode() + b"\n")

    def test_delivery(self):
        self.exchange()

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
