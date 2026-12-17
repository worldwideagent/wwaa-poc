"""Frozen wire records.

Importing this package registers every record type. ``export`` is not imported
here: schema generation imports this package, then walks ``REGISTRY``.
"""

from __future__ import annotations

from typing import Any

from wwaa_core.dst import object_digest

# Registration order does not matter. Each import is for its side effect.
from wwaa_core.types import auth as _auth  # noqa: F401
from wwaa_core.types import bundle as _bundle  # noqa: F401
from wwaa_core.types import commerce as _commerce  # noqa: F401
from wwaa_core.types import ledger as _ledger  # noqa: F401
from wwaa_core.types import signing as _signing  # noqa: F401
from wwaa_core.types import spine as _spine  # noqa: F401
from wwaa_core.types import verify as _verify  # noqa: F401
from wwaa_core.types.auth import MANDATE_ALIASES
from wwaa_core.types.model import REGISTRY, SchemaError, digest_body, example_for, validate


def record_digest(type_id: str, obj: dict[str, Any]) -> bytes:
    """Object digest of a validated record with signature material removed.

    Review U-06: signature bytes are randomised and must not be an id.
    """
    return object_digest(type_id, digest_body(type_id, obj))


__all__ = [
    "MANDATE_ALIASES",
    "REGISTRY",
    "SchemaError",
    "digest_body",
    "example_for",
    "record_digest",
    "validate",
]
