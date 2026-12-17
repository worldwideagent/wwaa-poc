import json

import pytest

from tools.tier_plan import PlanningError, build_plan, lpt_schedule, matches_pattern


def measurement(packages: dict[str, dict[str, float]], start: float = 0.0) -> dict:
    return {
        "container_start_seconds": start,
        "packages": {
            name: {
                "status": "ok",
                "container_count": 1,
                "tests": tests,
            }
            for name, tests in packages.items()
        },
    }


def test_budget_met_by_demoting_a_while_parametrized_family() -> None:
    source = measurement({
        "PKG": {
            "tests/example.py::test_keep": 1.0,
            "tests/example.py::test_family[slow case]": 10.0,
            "tests/example.py::test_family[other case]": 8.0,
            "tests/example.py::test_small": 2.0,
        }
    })
    plan = build_plan(source, "2026-12-17", target=12, slots=1, always_fast_patterns=["*::test_keep"])
    assert plan["packages"]["PKG"]["slow"] == [
        "tests/example.py::test_family[other case]",
        "tests/example.py::test_family[slow case]",
    ]
    assert plan["packages"]["PKG"]["fast_total_seconds"] == 3.0
    assert plan["predicted_fast_seconds"] <= 12


def test_always_fast_is_never_demoted_and_output_is_deterministic() -> None:
    source = measurement({
        "A": {
            "tests/a.py::test_keep[brackets are literal]": 30.0,
            "tests/a.py::test_drop": 20.0,
            "tests/a.py::test_last": 1.0,
        },
        "B": {"tests/b.py::test_b": 2.0},
    })
    first = build_plan(source, "2026-12-17", target=35, slots=2, always_fast_patterns=["*::test_keep*"])
    second = build_plan(source, "2026-12-17", target=35, slots=2, always_fast_patterns=["*::test_keep*"])
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert "tests/a.py::test_keep[brackets are literal]" not in first["packages"]["A"]["slow"]
    assert first["packages"]["A"]["slow"] == ["tests/a.py::test_drop"]


def test_lpt_packing_includes_container_start_cost() -> None:
    source = measurement({"A": {"tests/a.py::test_a": 8.0}, "B": {"tests/b.py::test_b": 7.0}}, start=0.5)
    predicted, bins = lpt_schedule(source["packages"], {"A": [], "B": []}, 0.5, 2)
    assert predicted == 8.5
    assert [load for load, _packages in bins] == [8.5, 7.5]


def test_cannot_meet_target_refuses_and_names_over_budget_package() -> None:
    source = measurement({"HEAVY": {"tests/heavy.py::test_keep": 50.0}})
    with pytest.raises(PlanningError) as caught:
        build_plan(source, "2026-12-17", target=40, slots=1, always_fast_patterns=["*::test_keep"])
    message = str(caught.value)
    assert "without demoting always-fast tests" in message
    assert "HEAVY=50.0s" in message
    assert "over by 10.0 s" in message


def test_failed_measurement_is_retained_in_the_plan() -> None:
    source = measurement({"BAD": {"tests/bad.py::test_x": 1.0}})
    source["packages"]["BAD"]["status"] = "failed"
    plan = build_plan(source, "2026-12-17", always_fast_patterns=[])
    assert plan["measurement_failures"] == ["BAD"]
    assert plan["packages"]["BAD"]["measurement_status"] == "failed"


def test_pattern_wildcards_do_not_interpret_pytest_brackets() -> None:
    node = "tests/x.py::test_case[a b]"
    assert matches_pattern(node, node)
    assert matches_pattern(node, "tests/*::test_case*")
    assert not matches_pattern(node, "tests/x.py::test_case[ab]")
