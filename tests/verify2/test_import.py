"""The bundle and Unix framing reject missing evidence and ambiguous inputs."""

import socket
import unittest
from pathlib import Path

from wwaa_verify2.__main__ import NODE_UID, REQUEST_LIMIT, _frame, _handle
from wwaa_verify2.bundle import _check_effects, _check_history, verify_bundle
from wwaa_verify2.jcs import canonicalize
from wwaa_verify2.merkle import merkle_root_text
from wwaa_verify2.wire import Refused, typed_digest, validate


def _manifest():
    summary = {
        "schema": "wwaa-poc/active_state.summary/1",
        "balances": [], "holds": [], "frozen_slices": [], "liabilities": [],
        "pending_operation_ids": [], "unknown_operation_ids": [], "watermark": "0",
    }
    return {
        "schema": "wwaa-poc/bundle.manifest/1",
        "items_root": merkle_root_text([]), "summary": summary,
        "snapshot_watermark": "0", "chain_head": "s512:" + "0" * 128,
        "checkpoint_digest": "s512:" + "0" * 128, "completeness": "COMPLETE",
        "excluded": [{"reason": "SIGNING_KEYS", "count": "1"}],
        "writer_fence": typed_digest("active_state.summary", summary),
    }


def _framed(body):
    wire = canonicalize(body)
    return len(wire).to_bytes(4, "big") + wire


def _request():
    return {"schema": "wwaa-poc/verify.request/1", "type": "VERIFY_IMPORT",
            "req_id": "r1", "v": 1, "manifest": _manifest()}


class Transport(unittest.TestCase):
    def exchange(self, wire, uid=NODE_UID):
        client, server = socket.socketpair()
        with client, server:
            client.settimeout(2)
            server.settimeout(2)
            client.sendall(wire)
            client.shutdown(socket.SHUT_WR)
            _handle(server, uid, Path("/absent-public-directory"))
            if wire in {b"peer\n", b"ping\n"}:
                return client.recv(128)
            response = validate("verify.response", _frame(client, client.recv(4), REQUEST_LIMIT))
            self.assertEqual(response["result"], "REFUSED")
            self.assertIsNone(response["report"])
            return response

    def test_topology_and_peer_denial(self):
        self.assertEqual(self.exchange(b"peer\n"), b"allow 10002\n")
        self.assertEqual(self.exchange(b"peer\n", 10007), b"deny 10007\n")
        self.assertEqual(self.exchange(b"ping\n", 10007), b"pong\n")
        self.assertEqual(self.exchange(_framed(_request()), 10007)["code"], "GRANT_RESTRICTED")

    def test_duplicate_key_noncanonical_and_overlength(self):
        for raw in (b'{"v":1,"v":1}', b'{"v": 1}'):
            response = self.exchange(len(raw).to_bytes(4, "big") + raw)
            self.assertEqual(response["code"], "UNTYPED_PROPOSAL")
        self.assertEqual(self.exchange((REQUEST_LIMIT + 1).to_bytes(4, "big"))["code"], "UNTYPED_PROPOSAL")

    def test_missing_second_frame_and_missing_trust_directory(self):
        request = _framed(_request())
        failed = self.exchange(request)
        self.assertEqual(failed["req_id"], "r1")
        self.assertEqual(failed["code"], "EXTENSION_MISSING")
        bundle = {"manifest": _manifest(), "items": []}
        self.assertEqual(self.exchange(request + _framed(bundle))["code"], "VERIFICATION_UNAVAILABLE")

    def test_second_frame_must_bind_same_manifest(self):
        reply = self.exchange(_framed(_request()) + _framed({"manifest": {}, "items": []}))
        self.assertEqual(reply["code"], "PAYLOAD_DIGEST_MISMATCH")


class Evidence(unittest.TestCase):
    def test_refuse_partial_and_extended_exports(self):
        with self.assertRaisesRegex(Refused, "EXTENSION_MISSING"):
            verify_bundle({"manifest": _manifest(), "items": [None] * 6}, {})
        with self.assertRaisesRegex(Refused, "UNKNOWN_CRITICAL_EXTENSION"):
            verify_bundle({"manifest": _manifest(), "items": [], "critical": []}, {})
        with self.assertRaisesRegex(Refused, "PAYLOAD_DIGEST_MISMATCH"):
            verify_bundle({"manifest": _manifest(), "items": [None] * 7}, {})

    def test_historical_roots_cover_every_row(self):
        tx = {
            "schema": "wwaa-poc/ledger.transaction/1", "tx_id": "t", "op": "HOLD_OPEN", "postings": [],
            "principal_id": "p", "idem_key": "t", "payload_digest": "s512:" + "2" * 128,
            "decision_ref": None, "reversal_of": None,
        }
        root = merkle_root_text([canonicalize(tx)])
        chain = [{"body": {"history_size": "1", "history_root": root, "epoch": "1"}, "tx_root": root}]
        self.assertEqual(_check_history(chain, [tx])[("HOLD_OPEN", tx["payload_digest"])], ("p", 1))
        with self.assertRaises(Refused):
            _check_history(chain, [{**tx, "principal_id": "other"}])
        with self.assertRaises(Refused):
            _check_history(chain, [])

    def test_disputed_line_must_be_in_authenticated_history(self):
        unit = {"asset_id": "asset", "exponent": 1}
        line = {"hold_id": "h", "amount": "42", "max_hold_epochs": "10"}
        terms = {**unit, "holds": [line]}
        env = {"payload": terms, "att": [{"ctx": {"operation_id": "op"}}]}
        cid = typed_digest("terms", terms)
        frozen = {"hold_id": "h", "slice_id": "s", "amount": "21", "asset_id": "asset"}
        hold = {"schema": "wwaa-poc/ledger.payload.hold_open/1", **unit, **line, "term_cid": cid,
                "dispatch_digest": typed_digest("wwap.envelope", {"payload": terms}),
                "payer_account": "spendable:p", "hold_account": "hold:h"}
        dispute = {"schema": "wwaa-poc/ledger.payload.hold_freeze_slice/1", **unit, **frozen,
                   "hold_account": "hold:h", "frozen_account": "lien:s"}
        effects = {
            ("HOLD_OPEN", typed_digest("ledger.payload.hold_open", hold)): ("p", 0),
            ("HOLD_FREEZE_SLICE", typed_digest("ledger.payload.hold_freeze_slice", dispute)): ("q", 1),
        }
        summary = {"term_cids": [cid], "operations": [{"operation_id": "op"}],
                   "holds": [{**unit, "hold_id": "h", "amount": "42", "state": "FROZEN"}],
                   "frozen_slices": [frozen], "unresolved_effects_digest": typed_digest("ledger.transaction", ["h"])}
        self.assertEqual(_check_effects(summary, terms, env, "p", effects), 0)
        frozen["amount"] = "20"
        with self.assertRaisesRegex(Refused, "PAYLOAD_DIGEST_MISMATCH"):
            _check_effects(summary, terms, env, "p", effects)
