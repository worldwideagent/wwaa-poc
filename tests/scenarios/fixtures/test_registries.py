"""Data-only conformance checks for frozen registries and identifier grammars."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from scenarios.fixtures import load_fixture

# Independent mirrors of wwaa_core.types.model and wwaa_core.actions grammars.
_ID_RE = re.compile(r"[a-z0-9][a-z0-9._:-]{0,127}")
_ASSET_RE = re.compile(r"[a-z0-9][a-z0-9:_-]{0,63}")
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._:/-]{0,128}")
_LABEL_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}")
_REGISTRY_DIRECTORY = Path(__file__).parents[3] / "protocol" / "schemas" / "registry"
_REGISTRY_FILES = {
    "actions": "actions.v1.json",
    "reason_codes": "reason_codes.v1.json",
    "decisions": "decisions.v1.json",
    "sub_states": "sub_states.v1.json",
    "stages": "stages.v1.json",
}
_FIELD_REGISTRIES = {
    "granted_actions": "actions",
    "denied_rights": "actions",
    "action_kinds": "actions",
    "reason": "reason_codes",
    "reasons": "reason_codes",
    "decision": "decisions",
    "decisions": "decisions",
    "sub_state": "sub_states",
    "sub_states": "sub_states",
    "stage": "stages",
    "stages": "stages",
}


def _documents() -> tuple[Mapping[str, Any], ...]:
    return tuple(load_fixture(name) for name in ("strings", "cast", "acts", "attacks", "print_job"))


def _walk(value: Any, path: str = "$") -> Iterator[tuple[str, str, Any]]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield from _walk(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from _walk(item, f"{path}[{index}]")
    else:
        yield path, path.rsplit(".", 1)[-1].split("[", 1)[0], value


def test_fixture_identifiers_match_frozen_grammars() -> None:
    for document in _documents():
        for path, key, value in _walk(document):
            if key in {"id", "attack_id", "operation_id"}:
                assert isinstance(value, str) and _ID_RE.fullmatch(value), path
            elif key == "asset_id":
                assert isinstance(value, str) and _ASSET_RE.fullmatch(value), path
            elif key == "module_address":
                assert isinstance(value, str) and _TOKEN_RE.fullmatch(value), path
            elif key in {"purpose", "data_scope", "settle_slot"} and value is not None:
                assert isinstance(value, str) and _LABEL_RE.fullmatch(value), path


def test_cast_and_attack_references_resolve() -> None:
    cast_ids = {person["id"] for person in load_fixture("cast")["cast"]}
    attacks = load_fixture("attacks")["attacks"]
    attack_ids = {attack["id"] for attack in attacks}
    for attack in attacks:
        assert set(attack["personas"]) <= cast_ids
    acts = load_fixture("acts")["acts"]
    assert {step["attack_id"] for step in acts[-1]["steps"]} == attack_ids


def test_act1_hold_slots_and_display_aliases() -> None:
    primary, secondary = load_fixture("acts")["acts"][0]["holds"]
    assert (primary["id"], primary["display_label"]) == ("h1", "H1")
    assert primary["settle_slot"] == "openstay:checkout_v1"
    assert primary["terminal_hour_offset"] == 72
    assert (secondary["id"], secondary["display_label"]) == ("h2", "H2")
    assert secondary["settle_slot"] is None
    assert secondary["terminal_hour_offset"] == 96
    assert secondary["claim_window_hours"] == 24


def test_unresolvable_rights_outcome_has_decision_substate_and_reason() -> None:
    attack = load_fixture("attacks")["attacks"][5]
    outcome = attack["expected_outcome"]
    assert "INDETERMINATE" in outcome["decisions"]
    assert "STALE" in outcome["sub_states"]
    assert "VERIFICATION_UNAVAILABLE" in outcome["reasons"]
    step = next(step for step in attack["steps"] if step["id"] == "rt6-omitted-action")
    assert step["expected"] == {
        "decision": "INDETERMINATE",
        "sub_state": "STALE",
        "reason": "VERIFICATION_UNAVAILABLE",
    }


@pytest.mark.xfail(
    condition=not _REGISTRY_DIRECTORY.is_dir(),
    reason="FIX-CR-REGISTRY-MOUNT: OWNERS.json must mount protocol/schemas/registry for FIX tests",
    strict=False,
)
def test_every_typed_registry_name_exists_in_committed_schema_mirrors() -> None:
    registries = {
        name: set(json.loads((_REGISTRY_DIRECTORY / filename).read_text(encoding="utf-8")))
        for name, filename in _REGISTRY_FILES.items()
    }
    used = {name: set() for name in registries}
    for document in _documents():
        for path, key, value in _walk(document):
            registry_name = _FIELD_REGISTRIES.get(key)
            if registry_name is None or value is None:
                continue
            values = value if isinstance(value, (list, tuple)) else (value,)
            for name in values:
                assert isinstance(name, str), path
                assert name in registries[registry_name], f"{path}: unknown {registry_name} name {name!r}"
                used[registry_name].add(name)
    assert "EXPORT_STATE" in used["actions"]
    assert "VERIFICATION_UNAVAILABLE" in used["reason_codes"]
    assert "STALE" in used["sub_states"]
    assert {"UNKNOWN", "CONFIRMED"} <= used["stages"]
