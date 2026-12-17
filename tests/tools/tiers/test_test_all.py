import shlex

from tools.test_all import deselect_args, parse_collected_ids, parse_summary_counts
from tools.tier_plan import stale_problems


def test_stale_list_detects_missing_node_id() -> None:
    record = {"slow": ["tests/x.py::test_old[param]"], "collected_count": 2}
    assert stale_problems(record, ["tests/x.py::test_new"]) == [
        "listed node id no longer exists: tests/x.py::test_old[param]"
    ]


def test_stale_count_tolerance_is_exactly_the_slow_list_length() -> None:
    record = {"slow": ["tests/x.py::test_a", "tests/x.py::test_b"], "collected_count": 5}
    within_tolerance = record["slow"] + [f"tests/x.py::test_{number}" for number in range(5)]
    assert stale_problems(record, within_tolerance) == []
    beyond_tolerance = record["slow"] + [f"tests/x.py::test_{number}" for number in range(6)]
    problems = stale_problems(record, beyond_tolerance)
    assert len(problems) == 1
    assert "changed by 3" in problems[0]


def test_collect_parser_preserves_parametrized_ids() -> None:
    output = """
tests/x.py::test_plain
tests/x.py::test_param[spaces and :: and [brackets]]

2 tests collected in 0.01s
"""
    assert parse_collected_ids(output) == [
        "tests/x.py::test_plain",
        "tests/x.py::test_param[spaces and :: and [brackets]]",
    ]


def test_deselect_arguments_round_trip_through_wp_check_shlex() -> None:
    ids = ["tests/x.py::test_param[spaces and ::]", "tests/x.py::test_plain"]
    split = shlex.split(deselect_args(ids))
    assert split == ["--deselect", ids[0], "--deselect", ids[1]]


def test_summary_counts_cover_multiple_checks() -> None:
    output = """
=== 10 passed, 2 skipped, 3 deselected in 1.00s ===
=== 1 failed, 4 passed, 1 xfailed in 2.00s ===
"""
    assert parse_summary_counts(output) == (18, 3)
