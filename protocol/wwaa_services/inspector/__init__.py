"""Read-only, keyless browser view of the local protocol services."""

import io
from contextlib import redirect_stdout

# Third-party import chatter would break the process's one-line-per-event stdout contract.
with redirect_stdout(io.StringIO()):
    from .anchors import VerificationAnchors  # noqa: E402
    from .app import create_app  # noqa: E402
    from .config import Settings  # noqa: E402

__all__ = ["Settings", "VerificationAnchors", "create_app"]
