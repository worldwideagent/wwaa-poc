"""Fixed Act 1 offer labels. The node binds, hashes and displays them.

The integer strings match the act 1 holds in ``scenarios/fixtures/acts.json``.
The stay line names the checkout slot; the damage line names none (ruling 12).
This module performs no arithmetic and issues no digests.
"""

from typing import Literal

PRICE = "400000000"
STAY_HOLD_ID = "h1"
STAY_AMOUNT = "400000000"
STAY_MAX_HOLD_EPOCHS = "168"
STAY_DEFAULT_ACTION: Literal["settle"] = "settle"
STAY_SLOT = "openstay:checkout_v1"
DAMAGE_HOLD_ID = "h2"
DAMAGE_AMOUNT = "100000000"
DAMAGE_MAX_HOLD_EPOCHS = "168"
DAMAGE_DEFAULT_ACTION: Literal["release"] = "release"
DAMAGE_CLAIM_WINDOW_EPOCHS = "24"
OBSERVATION_SLOTS = ("openstay:checkout_v1",)
# A mandate cap of zero asks the node to bind the caller's own budget (ruling 22).
MANDATE_ASSET_CAP = "0"
DEFAULT_PROVIDER_MANDATE_EPOCHS = "720"
PROVIDER_ACTIONS = (
    "PUBLISH",
    "QUOTE_OFFER",
    "DELIVER_SEALED",
    "OBSERVE",
    "HOLD_RELEASE",
    "DISPUTE_SUBMIT",
)
RULE_SCHEMAS = (
    ("release-rule-v2", "ReleaseRule", "release_rule"),
    ("completion-predicate-v2", "CompletionPredicate", "completion_predicate"),
    ("dispute-policy-v2", "DisputePolicy", "dispute_policy"),
)
