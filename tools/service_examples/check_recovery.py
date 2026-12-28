"""Run in the SDK and draft reference environment described in README.md."""

import unittest
from unittest.mock import patch

import offers
import recover
from recover import EXAMPLES, core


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

    def test_wait_prevents_request(self):
        discovery = offers.exercise("OpenRide")
        for stage in ("key_accepted", "mirror_only", "all_sources", "old_offer_replayed"):
            with self.subTest(stage=stage), patch.object(recover, "trial", return_value=discovery[stage]):
                with self.assertRaisesRegex(RuntimeError, "no free trial"):
                    recover.exercise("OpenRide")


if __name__ == "__main__":
    unittest.main()
