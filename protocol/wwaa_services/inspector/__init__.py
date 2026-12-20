"""Read-only, keyless browser view of the local protocol services."""

import io
from contextlib import redirect_stdout

from .config import Settings

__all__ = ["Settings", "VerificationAnchors", "create_app"]


def __getattr__(name: str):
    """Allow the CLI to check its configuration before loading the protocol and web stack."""
    # Keep third-party import chatter out of the one-line startup diagnostics.
    with redirect_stdout(io.StringIO()):
        if name == "VerificationAnchors":
            from .anchors import VerificationAnchors

            return VerificationAnchors
        if name == "create_app":
            from .app import create_app

            return create_app
    raise AttributeError(name)
