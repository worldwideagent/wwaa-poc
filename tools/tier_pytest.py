"""Single-pass fast-tier runner. Its source is passed to Python inside the existing test container."""
import json
import sys


def stale_problems(record, collected_ids):
    """Validate exact deselection IDs and allow only the documented count drift."""
    collected = set(collected_ids)
    missing = sorted(set(record["slow"]) - collected)
    problems = ["listed node id no longer exists: " + node for node in missing]
    difference = abs(len(collected) - record["collected_count"])
    tolerance = len(record["slow"])
    if difference > tolerance:
        problems.append(
            "collected test count changed by %d (recorded %d, now %d, tolerance %d)"
            % (difference, record["collected_count"], len(collected), tolerance)
        )
    return problems


def run(record, args):
    # Pytest is only imported inside the test image.
    import pytest

    class FastTier:
        @pytest.hookimpl(tryfirst=True)
        def pytest_collection_modifyitems(self, config, items):
            problems = stale_problems(record, [item.nodeid for item in items])
            if problems:
                raise pytest.UsageError("WWAA_STALE " + json.dumps(problems))
            slow = set(record["slow"])
            deselected = [item for item in items if item.nodeid in slow]
            if deselected:
                config.hook.pytest_deselected(items=deselected)
                items[:] = [item for item in items if item.nodeid not in slow]

    return pytest.main(args, plugins=[FastTier()])


if __name__ == "__main__":
    selection = json.loads(sys.argv.pop(1))
    sys.exit(run(selection, sys.argv[1:]))
