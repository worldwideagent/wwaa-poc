"""Frozen extension points of the agent node.

Later work registers a callable for a port. The node core calls ``call`` and
does not gain a new branch per extension. A port with no registration fails
closed: ``DENY`` / ``EXTENSION_MISSING``.

``EXTENSION_MISSING`` is not in reference C1. C1 has no code for a missing
extension, and the brief requires a reason code.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import Enum
from typing import Any

from wwaa_core.errors import Decision, DecisionError, ReasonCode


class Port(Enum):
    """The only extension points this package freezes."""

    PROMOTION = "PROMOTION"
    BUNDLE_EXPORT = "BUNDLE_EXPORT"
    BUNDLE_IMPORT = "BUNDLE_IMPORT"
    EVIDENCE = "EVIDENCE"


Handler = Callable[[Any], Any]
_TABLE: dict[Port, Handler] = {}


def register(port: Port, handler: Handler) -> None:
    """Register the one handler for ``port``. A second registration is rejected."""
    if not isinstance(port, Port):
        raise TypeError("port must be a Port")
    if not callable(handler):
        raise TypeError("handler must be callable")
    if port in _TABLE:
        raise ValueError(f"handler already registered for {port.value}")
    _TABLE[port] = handler


def call(port: Port, payload: Any) -> Any:
    """Run the handler, or fail closed when none is registered."""
    if not isinstance(port, Port):
        raise TypeError("port must be a Port")
    handler = _TABLE.get(port)
    if handler is None:
        raise DecisionError(
            Decision.DENY,
            (ReasonCode.EXTENSION_MISSING,),
            "no extension is registered for " + port.value,
        )
    return handler(payload)


def reset() -> None:
    """Drop every registration. A node process registers once; tests reset."""
    _TABLE.clear()


__all__ = ["Port", "call", "register", "reset"]
