"""Prepare an unsigned draft before it is handed to the node.

The harness, not the model, owns ``source_manifest_digest``. The node
overwrites it (spec p.367). This helper clears the field so the app never
sends a digest it computed — it does not compute one. Every other field is
forwarded, including a poisoned action. Sanitising the action would hide
the gate, which is the thing the demo measures.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def prepare_draft(draft: Mapping[str, Any]) -> dict[str, Any]:
    """Return a shallow copy with ``source_manifest_digest`` forced to None."""
    prepared = dict(draft)
    prepared["source_manifest_digest"] = None
    return prepared
