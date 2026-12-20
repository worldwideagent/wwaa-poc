"""Verify the public, signed chain fixture with the independent implementation."""

import json
import unittest
from pathlib import Path

from wwaa_verify2.checkpoints import check_chain
from wwaa_verify2.wire import Refused, validate

FIXTURE = Path(__file__).resolve().parents[1] / "protocol/chain/fixtures/golden_chain_128s.json"


def signed_chain():
    data = json.loads(FIXTURE.read_bytes())
    blocks = data["blocks"]
    anchor = blocks[0]["body"]
    ledger = {k: anchor[k] for k in ("issuer", "log_namespace", "branch_id")}
    ledger["execution_domain_digest"] = data["execution_domain_digest"]
    ids = {
        v["signature"]["key_id"]: v["signature"]["ctx"]["account_id"]
        for b in blocks
        for v in b["signatures"]
    }
    return blocks, {
        "ledger": ledger,
        "validators": {
            "signing_profile": "production-128s",
            "threshold": 2,
            "validator_set": data["validator_set"],
            "validator_set_digest": anchor["validator_set_digest"],
            "members": [
                {"validator_id": vid, "key_id": kid, "key": data["key_records"][kid]}
                for kid, vid in ids.items()
            ],
        },
    }


class Checkpoints(unittest.TestCase):
    def test_production_chain(self):
        blocks, roots = signed_chain()
        self.assertEqual(check_chain(blocks, roots), blocks[-1])

    def test_detect_reordering_and_missing_link(self):
        blocks, roots = signed_chain()
        with self.assertRaises(Refused):
            check_chain([blocks[0], blocks[2]], roots)
        with self.assertRaises(Refused):
            check_chain(blocks[::-1], roots)

    def test_signature_tampering_including_short_signature(self):
        for short in (False, True):
            blocks, roots = signed_chain()
            sig = blocks[0]["signatures"][0]["signature"]
            sig["sig"] = ("00" * 8 if short else
                          f"{int(sig['sig'][:2], 16) ^ 1:02x}" + sig["sig"][2:])
            with self.assertRaises(Refused):
                check_chain(blocks, roots)

    def test_duplicate_vote_never_meets_quorum(self):
        blocks, roots = signed_chain()
        votes = blocks[0]["signatures"]
        votes[1] = votes[0]
        with self.assertRaises(Refused):
            check_chain(blocks, roots)

    def test_wrong_provisioned_domain(self):
        blocks, roots = signed_chain()
        roots["ledger"]["execution_domain_digest"] = blocks[0]["body_digest"]
        with self.assertRaises(Refused):
            check_chain(blocks, roots)

    def test_closed_records_and_exact_types(self):
        block = signed_chain()[0][0]
        with self.assertRaises(Refused):
            validate("finalized.checkpoint", {**block, "extension": {}})
        block["body"]["threshold"] = True
        with self.assertRaises(Refused):
            validate("finalized.checkpoint", block)
