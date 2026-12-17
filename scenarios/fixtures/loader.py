"""Read scenario JSON without interpreting or resolving its contents."""

import json
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any

_FIXTURE_DIRECTORY = Path(__file__).resolve().parent


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def load_fixture(name: str) -> Mapping[str, Any]:
    """Return one named JSON fixture as recursively immutable data."""
    with (_FIXTURE_DIRECTORY / f"{name}.json").open(encoding="utf-8") as fixture_file:
        return _freeze(json.load(fixture_file))
