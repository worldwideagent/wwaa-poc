"""SPINE additions awaiting promotion into the frozen contract registry."""

from wwaa_core.dst import TAG_PREFIX

PAYLOAD_TAG = TAG_PREFIX + "spine.payload"
EVENT_EXPORT_SCHEMA = "wwaa-poc/spine.event_export/1"
PROMOTION_REQUESTED = "PROMOTION_REQUESTED"
GENESIS_SEEDED = "GENESIS_SEEDED"
GENESIS_SEEDED_STATUS = "GENESIS_SEEDED"

# The frozen SpineBom dependency ref uses an identifier too short for an s512
# revision id, and has no status-at-declaration field. spine_bom validates those
# extensions locally until the contract adds them.
