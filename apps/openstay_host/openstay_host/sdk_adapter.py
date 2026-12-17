"""Extension point for the frozen SDK-backed implementation of HostDataPort.

A later package can implement the port by mapping its methods to wwaa_app_sdk:
terms-drafts, drafts, events, operations/reconcile, sealed, balances and holds.
The listing and calendar methods are application projections over those API reads.
No protocol package, hashing, signing, sealing or amount arithmetic belongs here.
"""

from .ports import HostDataPort


class SdkHostDataPort:
    """Document the future SDK adapter without depending on an unfrozen contract."""

    def __init__(self, node_url: str, app_token: str) -> None:
        self.node_url = node_url
        self.app_token = app_token
        raise NotImplementedError(
            "The SDK-backed HostDataPort will be added after the Local Agent API SDK freezes."
        )


def port_protocol() -> type[HostDataPort]:
    """Expose the port contract to adapter tests without importing protocol code."""
    return HostDataPort
