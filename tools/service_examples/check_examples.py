"""Run directly in the public SDK environment. Missing dependencies fail the check."""

import unittest

from offers import EXAMPLES, exercise, search
from wwaa_core.service_starter import demo_callbacks, template
from wwaa_core.services import Directory, publish


class DiscoveryExamples(unittest.TestCase):
    def test_refresh_and_replay(self):
        self.assertEqual(set(EXAMPLES), {"OpenRide", "OpenStay", "OpenMarket", "OpenWork"})
        for name, (capability, preview) in EXAMPLES.items():
            with self.subTest(app=name):
                results = exercise(name)
                self.assertEqual(results["first_search"], {
                    "status": "trial", "capability": capability, "preview": preview,
                })
                for step in ("key_accepted", "mirror_only"):
                    self.assertEqual(results[step], {"status": "wait", "reasons": ["new_key"]})
                for step in ("all_sources", "old_offer_replayed"):
                    self.assertEqual(results[step], {"status": "no_match"})

    def test_preview_requires_the_requested_service(self):
        sign, verify = demo_callbacks()
        directory = Directory(verify)
        offer = template("service", "ride.estimate") | {"issuer": "demo:OpenRide"}
        directory.ingest(publish(offer, lambda message: sign(offer["issuer"], message)))
        self.assertEqual(search(directory, "OpenRide")["preview"]["pickup_minutes"], 7)
        self.assertEqual(search(directory, "OpenStay"), {"status": "no_match"})
        self.assertEqual(search(directory, "OpenRide", audience="elsewhere"), {"status": "no_match"})
        self.assertEqual(search(directory, "OpenRide", now=offer["expires"]), {"status": "no_match"})


if __name__ == "__main__":
    unittest.main()
