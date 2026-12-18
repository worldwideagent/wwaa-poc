"""Event tokens obtained from the frozen SPINE record contract."""

from wwaa_core.types.spine import genesis_seeded_event_example

# Amendment 10 freezes the token and example but exports no standalone constant.
GENESIS_SEEDED: str = genesis_seeded_event_example()["event_type"]
