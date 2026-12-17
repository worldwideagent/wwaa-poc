"""SQL text for the journal schema.

The schema file is the source of truth. ``SCHEMA_SQL`` is what ``Journal``
executes on an empty database.
"""

from __future__ import annotations

from pathlib import Path

SCHEMA_SQL = (Path(__file__).with_name("schema.sql")).read_text(encoding="utf-8")

__all__ = ["SCHEMA_SQL"]
