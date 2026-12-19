import shlex

import pytest

from tools import test_all
from tools.test_all import deselect_args, parse_collected_ids, parse_summary_counts
from tools.tier_plan import stale_problems


def counts(run: int, failed: int = 0, errors: int = 0, deselected: int = 0, summaries: int = 1) -> dict:
    return {
        "tests_run": run,
        "failed": failed,
        "errors": errors,
        "deselected": deselected,
        "summaries": summaries,
    }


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


def test_real_tier_quiet_summary() -> None:
    output = "14 passed in 2.90s\n"  # make wp WP=TIER
    assert parse_summary_counts(output) == counts(14)


def test_real_y1_coloured_quiet_summary() -> None:
    output = "\x1b[32m\x1b[1m23 passed\x1b[0m\x1b[32m in 2.61s\x1b[0m\x1b[0m\n"
    assert parse_summary_counts(output) == counts(23)


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("23 passed in 63.35s (0:01:03)", counts(23)),
        ("7 failed, 8 passed in 114.02s (0:01:54)", counts(15, failed=7)),
        ("1 passed, 30 deselected in 25.37s", counts(1, deselected=30)),
        ("20 deselected in 1.30s", counts(0, deselected=20)),
        ("83 passed, 1 xfailed in 12.10s", counts(84)),
        ("12 errors in 52.51s", counts(12, errors=12)),
        ("3 passed, 12 errors in 40.00s", counts(15, errors=12)),
    ],
)
def test_plain_quiet_summary_forms(line: str, expected: dict) -> None:
    assert parse_summary_counts(line) == expected


def test_summary_counts_cover_multiple_checks() -> None:
    output = """
3 passed, 12 errors in 40.00s
1 passed, 30 deselected in 25.37s
"""
    assert parse_summary_counts(output) == counts(16, errors=12, deselected=30, summaries=2)


def test_summary_counts_cover_decorated_checks() -> None:
    output = """
=== 10 passed, 2 skipped, 3 deselected in 1.00s ===
=== 1 failed, 4 passed, 1 xfailed in 2.00s ===
"""
    assert parse_summary_counts(output) == counts(18, failed=1, deselected=3, summaries=2)


def test_full_package_with_all_tests_deselected_has_known_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        test_all,
        "run_wp",
        lambda *args: {"package": "X", "returncode": 0, "seconds": 0.1, "output": "20 deselected in 1.30s"},
    )
    result = test_all.run_full_package("X", 3)
    assert result["tests_run"] == 0
    assert result["deselected"] == 20
    assert result["count_unknown"] is False


def test_successful_full_package_without_summary_is_count_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        test_all,
        "run_wp",
        lambda *args: {"package": "X", "returncode": 0, "seconds": 0.1, "output": "tests ok"},
    )
    assert test_all.run_full_package("X", 3)["count_unknown"] is True


def test_fast_package_counts_come_from_the_same_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = iter([
        {
            "package": "X",
            "returncode": 0,
            "seconds": 0.1,
            "output": "tests/x.py::test_a\ntests/x.py::test_b\ntests/x.py::test_c\n",
        },
        {"package": "X", "returncode": 1, "seconds": 0.1, "output": "1 failed, 2 deselected in 1.00s"},
    ])
    monkeypatch.setattr(test_all, "run_wp", lambda *args: next(responses))
    record = {"slow": ["tests/x.py::test_b", "tests/x.py::test_c"], "collected_count": 3}
    result = test_all.run_fast_package("X", record, 4)
    assert (result["tests_run"], result["failed"], result["errors"], result["deselected"]) == (1, 1, 0, 2)


def fake_main_result(unknown: bool = False) -> dict:
    return {
        "package": "X",
        "returncode": 0,
        "seconds": 0.1,
        "output": "",
        "tests_run": 0 if unknown else 1,
        "failed": 0,
        "errors": 0,
        "deselected": 0,
        "stale": [],
        "count_unknown": unknown,
    }


def test_full_tier_omits_remaining_test_command(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setattr(test_all, "package_names", lambda owners: ["X"])
    monkeypatch.setattr(test_all, "run_full_package", lambda package, slots: fake_main_result())
    assert test_all.main(["--tier", "full"]) == 0
    assert "remaining" not in capsys.readouterr().out


def test_unknown_count_fails_main(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setattr(test_all, "package_names", lambda owners: ["X"])
    monkeypatch.setattr(test_all, "run_full_package", lambda package, slots: fake_main_result(unknown=True))
    assert test_all.main(["--tier", "full"]) == 1
    output = capsys.readouterr().out
    assert "count unknown" in output
    assert "1 count unknown" in output


def test_fast_tier_submits_packages_in_the_planner_order(monkeypatch: pytest.MonkeyPatch) -> None:
    plan = {
        "container_start_seconds": 1.0,
        "packages": {
            # By test seconds alone LIGHT_MANY (5 s) comes before HEAVY_ONE (4 s); counting its
            # three containers started twice, HEAVY_ONE costs 10 s and must go first.
            "LIGHT_MANY": {"fast_total_seconds": 5.0, "container_count": 1, "slow": [], "collected_count": 0},
            "HEAVY_ONE": {"fast_total_seconds": 4.0, "container_count": 3, "slow": [], "collected_count": 0},
        },
    }
    order = []
    monkeypatch.setattr(test_all, "package_names", lambda owners: ["LIGHT_MANY", "HEAVY_ONE"])
    monkeypatch.setattr(test_all, "load_plan", lambda: plan)

    def fake_run(package, record, slots):
        order.append(package)
        return dict(fake_main_result(), package=package)

    monkeypatch.setattr(test_all, "run_fast_package", fake_run)
    assert test_all.main(["--tier", "fast", "--slots", "1"]) == 0
    assert order == ["HEAVY_ONE", "LIGHT_MANY"]
