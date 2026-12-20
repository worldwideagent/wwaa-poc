import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tools import test_all, tier_pytest, wp_check
from tools.test_all import parse_stale_problems, parse_summary_counts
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


def test_stale_parser_preserves_parametrized_ids() -> None:
    messages = ["listed node id no longer exists: tests/x.py::test_param[spaces and :: and [brackets]]"]
    assert parse_stale_problems("ERROR: WWAA_STALE " + json.dumps(messages)) == messages
    assert parse_stale_problems("WWAA_STALE " + json.dumps(messages)) == messages


def run_sample(tmp_path: Path, record: dict) -> subprocess.CompletedProcess:
    (tmp_path / "test_sample.py").write_text(
        "import pytest\n"
        "from pathlib import Path\n"
        "def test_same(): assert False\n"
        "def test_same_prefix(): Path('ran').touch()\n"
        "@pytest.mark.parametrize('value', [1], ids=['spaces and ::'])\n"
        "def test_param(value): assert False\n"
    )
    return subprocess.run(
        [sys.executable, "-c", Path(tier_pytest.__file__).read_text(), json.dumps(record),
         "-q", "-p", "no:cacheprovider", "test_sample.py"],
        cwd=tmp_path, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


def test_single_pass_deselects_only_exact_ids(tmp_path: Path) -> None:
    record = {"slow": ["test_sample.py::test_same", "test_sample.py::test_param[spaces and ::]"],
              "collected_count": 3}
    proc = run_sample(tmp_path, record)
    assert proc.returncode == 0, proc.stdout
    assert parse_summary_counts(proc.stdout) == counts(1, deselected=2)
    assert (tmp_path / "ran").exists()


@pytest.mark.parametrize("record", [
    {"slow": ["test_sample.py::test_removed"], "collected_count": 3},
    {"slow": [], "collected_count": 2},
])
def test_stale_plan_stops_before_any_test_runs(tmp_path: Path, record: dict) -> None:
    proc = run_sample(tmp_path, record)
    assert proc.returncode != 0
    assert parse_stale_problems(proc.stdout), proc.stdout
    assert not (tmp_path / "ran").exists()


def test_multi_check_plan_stays_with_its_own_mounts() -> None:
    checks = [{"pytest": ["tests/x"]}, {"pytest": ["tests/xy"]}]
    slow = "tests/xy/test_case.py::test_one"
    record = {"container_count": 2, "collected_count": 5, "slow": [slow],
              "counts_by_file": {"tests/x/test_case.py": 2, "tests/xy/test_case.py": 3}}
    assert wp_check.fast_records(checks, record) == [
        {"collected_count": 2, "slow": []}, {"collected_count": 3, "slow": [slow]},
    ]
    with pytest.raises(ValueError, match="expected one pytest check"):
        wp_check.fast_records([checks[0], checks[0]], record)
    with pytest.raises(ValueError, match="number of pytest checks"):
        wp_check.fast_records(checks[:1], record)
    with pytest.raises(ValueError, match="unknown test file"):
        wp_check.fast_records(checks, dict(record, slow=["tests/y/other.py::test_missing"]))


def test_fast_wp_skips_ownership_scan_and_reuses_check(monkeypatch: pytest.MonkeyPatch) -> None:
    root = Path.cwd()
    runs = []
    expected = json.loads((root / "OWNERS.json").read_text())["packages"]["TIER"]["checks"][0]
    record = {"container_count": 1, "collected_count": 2, "slow": ["tests/a.py::test_slow"]}

    def git(*args, **kwargs):
        assert args in (("rev-parse", "--show-toplevel"), ("rev-parse", "--git-common-dir"))
        return str(root)

    def run(container_root, check, prefix, argv, common):
        assert check == expected
        assert argv[:3] == ["python", "-c", Path(tier_pytest.__file__).read_text()]
        assert json.loads(argv[3]) == {"slow": record["slow"], "collected_count": 2}
        assert argv[4:] == ["-p", "no:cacheprovider", *expected["pytest"]]
        runs.append(check)
        return 0

    monkeypatch.setattr(wp_check, "git", git)
    monkeypatch.setattr(wp_check, "docker_run", run)
    monkeypatch.setattr(sys, "argv", ["wp_check.py", "TIER", "--no-lint", "--no-ownership", "--fast-tier"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(record)))
    assert wp_check.main() == 0
    assert runs == [expected]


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
        {"package": "X", "returncode": 1, "seconds": 0.1, "output": "1 failed, 2 deselected in 1.00s"},
    ])
    monkeypatch.setattr(test_all, "run_wp", lambda *args: next(responses))
    record = {"slow": ["tests/x.py::test_b", "tests/x.py::test_c"], "collected_count": 3, "container_count": 1}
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
            # three containers, HEAVY_ONE costs 7 s and must go first.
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
