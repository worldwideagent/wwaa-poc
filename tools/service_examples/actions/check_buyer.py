"""A Node.js buyer, an SDK seller and a reservation that survives a lost HTTPS reply."""
import base64
import json
import ssl
import subprocess
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from catalog import EXAMPLES
from live import provider


class Booking(unittest.TestCase):
    def exchange(self, offer):
        with TemporaryDirectory() as work, closing(provider(offer)) as seller:
            folder = Path(work)
            pending = folder / "pending"
            result = folder / "result"

            def call(address, choice, *, success):
                (folder / "order.json").write_text(json.dumps(choice))
                port = 0
                if address:
                    port = urlsplit(address["url"]).port
                    cert = ssl.DER_cert_to_PEM_cert(base64.b64decode(address["ca"]))
                    (folder / "ca.pem").write_text(cert)
                run = subprocess.run(["node", str(Path(__file__).with_name("buyer.mjs")), work, str(port)],
                                     capture_output=True, text=True, timeout=90, check=False)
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


if __name__ == "__main__":
    unittest.main()
