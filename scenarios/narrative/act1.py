"""Load Act 1's page-action rows and interpolate only design-brief fixtures.

The story and its amounts are PoC fixtures (PLAN.md, Act 1), not WWAA v5.3
protocol definitions. Display formatting slices micro-unit integer strings; it
performs no arithmetic on amounts.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from scenarios.fixtures import load_fixture

_STEP_FILE = Path(__file__).with_name("act1.json")


def format_micro(micro: str) -> str:
    """Insert the fixture asset's six-place decimal point by slicing text only."""
    sign = "-" if micro.startswith("-") else ""
    digits = micro[1:] if sign else micro
    if not digits or not digits.isdigit():
        raise ValueError(f"not a base-10 micro-unit integer: {micro!r}")
    digits = digits.rjust(7, "0")
    return f"{sign}{digits[:-6]}.{digits[-6:]}"


@dataclass(frozen=True)
class Step:
    """One ``(persona, page, action, expectation)`` row and its action arguments."""

    step_id: str
    persona: str
    page: str
    action: str
    expectation: tuple[str, ...]
    button: str = ""
    label: str = ""
    within: str = ""
    fields: Mapping[str, str] = MappingProxyType({})
    attempts: int = 1
    interval: float = 0.0
    timeout: float = 0.0

    @property
    def target(self) -> str:
        """Return the human-facing button or link used by this row."""
        return self.button or self.label


def fixture_variables(*, region: str, access_code: str) -> dict[str, str]:
    """Build display substitutions from shared fixtures plus non-asserted form inputs."""
    acts = load_fixture("acts")
    act = next(item for item in acts["acts"] if item["id"] == "act1")
    strings = load_fixture("strings")["strings"]
    variables = {name: str(value) for name, value in strings.items()}
    variables.update(
        {name: format_micro(str(value["micro"])) for name, value in act["amounts"].items()}
    )
    variables["operation_id"] = str(act["operation_id"])
    variables["region"] = region
    variables["access_code"] = access_code
    return variables


def load_act1_steps(
    *,
    region: str = "lakes",
    access_code: str = "code-184206",
) -> tuple[Step, ...]:
    """Return the ordered Act 1 script with all expected story strings resolved."""
    document = json.loads(_STEP_FILE.read_text(encoding="utf-8"))
    variables = fixture_variables(region=region, access_code=access_code)

    def expand(value: str) -> str:
        return value.format_map(variables)

    steps: list[Step] = []
    for row in document["steps"]:
        steps.append(
            Step(
                step_id=row["id"],
                persona=row["persona"],
                page=row["page"],
                action=row["action"],
                expectation=tuple(expand(text) for text in row["expectation"]),
                button=expand(row.get("button", "")),
                label=expand(row.get("label", "")),
                within=expand(row.get("within", "")),
                fields=MappingProxyType(
                    {name: expand(value) for name, value in row.get("fields", {}).items()}
                ),
                attempts=int(row.get("attempts", 1)),
                interval=float(row.get("interval", 0.0)),
                timeout=float(row.get("timeout", 0.0)),
            )
        )
    return tuple(steps)
