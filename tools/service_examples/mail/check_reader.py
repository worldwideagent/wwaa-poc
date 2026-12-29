"""One offline JavaScript buyer, a Python publisher and an agreed office on loopback."""
import json
import secrets
import socket
import subprocess
import unittest
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from wwaa import Agent
from wwaa.mesh import MeshNode
from wwaa.standard.encoding import b64, digest, parse_time
from wwaa.standard.mesh.carrying import write_pack

HOST = "127.0.0.1"


@contextmanager
def participant(path, password, mesh, boxes=None):
    new = not path.exists()
    agent = (Agent.create(path, path.name, passphrase=password, purposes=("ask", "mesh", "offer", "serve"))
             if new else Agent.open(path, passphrase=password))
    with agent, MeshNode(agent, mesh=mesh) as node:
        if new:
            with socket.socket() as sock:
                sock.bind((HOST, 0))
                port = sock.getsockname()[1]
            node.take_part(HOST, listen=HOST, port=port, agreed=MeshNode.ABOUT_TAKING_PART,
                           keep_records=True, mailboxes=boxes)
        yield node


class Pickup(unittest.TestCase):
    def test_after_restart(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)

            def buyer(action, *args):
                cmd = ["node", str(Path(__file__).with_name("reader.mjs")), temp, action, *args]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=90, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                if action in ("read", "confirm"):
                    self.assertEqual(result.stderr.count("TLSv1.3"), 2 if args == ("0",) else 1)
                else:
                    self.assertEqual(result.stderr, "")
                return json.loads(result.stdout)

            mesh = b64(secrets.token_bytes(16))
            desk = folder / "office", secrets.token_urlsafe(), mesh
            seller = folder / "publisher", secrets.token_urlsafe(), mesh
            recipient = buyer("create")["recipient"]
            with participant(*desk, boxes={recipient: 4_000_000}) as office, participant(*seller) as publisher:
                via = office.agent.identity
                self.assertTrue(publisher.join(office.card()).reached)
                record = publisher.find_node(via)
                self.assertIn("mailbox", record["roles"])
                locator = next(p for p in record["at"] if p["binding"] == "https" and p["pins"])
                invite = dict(office=via, publisher=publisher.agent.identity, mesh=mesh,
                              address=locator["address"], pins=locator["pins"])
                (folder / "invitation").write_text(json.dumps(invite))
                offer = publisher.offer("sample", topics=["/demo/sample"], title="Tomorrow at noon", kind="answer")
                body = dict(records=[offer], objects=[], receipt=False, evidence=publisher.agent.signer.evidence().body())
                frame = next(write_pack([body]))
                before = datetime.now(UTC).replace(microsecond=0)
                name = publisher.send_parcel(recipient, frame, ends=parse_time(offer["expires_at"]),
                                             via=via, readable=True)
                after = datetime.now(UTC)
                custody = publisher.parcel_receipt(name, carrier=True)
                self.assertEqual(custody["issuer"], via)
                self.assertEqual(custody["state"], "held")
                self.assertIsNone(publisher.parcel_receipt(name))

            # Only the office needs to come back for the buyer to collect the offer.
            with participant(*desk):
                pickup = buyer("read", "0")
                # The 90-day listing travels in a parcel that can wait only 30 days.
                expiry = parse_time(pickup["expires"])
                self.assertLess(expiry, parse_time(offer["expires_at"]))
                self.assertLessEqual(before + timedelta(days=30), expiry)
                self.assertLessEqual(expiry, after + timedelta(days=30))
                expected = dict(name=name, expires=pickup["expires"], listing=digest(offer), title=offer["title"])
                self.assertEqual(pickup, dict(saved=True, **expected))
            saved = (folder / "delivery").read_bytes()
            self.assertEqual(buyer("show"), expected)

            with participant(*desk):
                self.assertEqual(buyer("read"), dict(saved=False, **expected))
                # Discard the first successful response. The buyer's files stay unchanged.
                buyer("confirm")
            with participant(*desk):
                self.assertEqual(buyer("confirm"), {"confirmed": name})
                self.assertEqual(buyer("read"), {"empty": True})
            self.assertEqual((folder / "delivery").read_bytes(), saved)
            self.assertEqual(buyer("show"), expected)
            with participant(*seller) as publisher:
                self.assertEqual(publisher.parcel_receipt(name, carrier=True), custody)
                self.assertIsNone(publisher.parcel_receipt(name))


if __name__ == "__main__":
    unittest.main()
