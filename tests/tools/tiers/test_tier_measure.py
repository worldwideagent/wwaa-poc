from types import SimpleNamespace

import pytest

from tools.test_all import parse_summary_counts
from tools.tier_measure import measure_package, parse_durations

SAMPLE = """
============================= slowest durations ==============================
0.02s setup    tests/protocol/example.py::test_parametrized[case with spaces]
0.10s call     tests/protocol/example.py::test_parametrized[case with spaces]
0.01s teardown tests/protocol/example.py::test_parametrized[case with spaces]
1.25s call     tests/protocol/example.py::test_brackets[a[b]::c]
0.00s setup    tests/protocol/example.py::test_plain
0.03s call     tests/protocol/example.py::test_plain
0.02s teardown tests/protocol/example.py::test_plain
=================== 3 passed in 1.42s ===================
"""


def test_duration_parser_sums_phases_and_round_trips_exact_node_ids() -> None:
    assert parse_durations(SAMPLE) == {
        "tests/protocol/example.py::test_brackets[a[b]::c]": 1.25,
        "tests/protocol/example.py::test_parametrized[case with spaces]": 0.13,
        "tests/protocol/example.py::test_plain": 0.05,
    }


def test_duration_parser_accepts_partial_phases_and_ansi() -> None:
    output = "\x1b[31m2.50s call     tests/example.py::test_x[ ]\x1b[0m\n"
    assert parse_durations(output) == {"tests/example.py::test_x[ ]": 2.5}


def test_failed_package_is_recorded_with_its_durations() -> None:
    captured = {}

    def fake_runner(*args, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(returncode=1, stdout="0.25s call     tests/x.py::test_failed\n")

    record = measure_package("BAD", 1, runner=fake_runner)
    assert record["status"] == "failed"
    assert record["returncode"] == 1
    assert record["tests"] == {"tests/x.py::test_failed": 0.25}
    assert captured["env"]["WP_TEST_SLOTS"] == "1"
    assert captured["env"]["WP_PYTEST_ARGS"] == "--durations=0 --durations-min=0 -q"


@pytest.mark.xfail(strict=True, reason="measurement and tier runners share summary counts")
def test_measurement_records_shared_summary_counts() -> None:
    output = "0.25s call     tests/x.py::test_failed\n7 failed, 8 passed in 114.02s (0:01:54)\n"

    def fake_runner(*args, **kwargs):
        return SimpleNamespace(returncode=1, stdout=output)

    record = measure_package("BAD", 1, runner=fake_runner)
    assert record["summary_counts"] == parse_summary_counts(output)
