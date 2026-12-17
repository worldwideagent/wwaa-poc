#!/usr/bin/env python3
"""Measure every runnable work package through wp_check.py, serially and offline.

The pytest durations report is parsed from stdout because package containers are read-only.
Host-side tool: Python 3.9 standard library and the docker CLI only.
"""
import argparse
import datetime
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from tools.test_all import parse_summary_counts
except ModuleNotFoundError:
    from test_all import parse_summary_counts

DURATION_LINE = re.compile(r"^\s*(\d+(?:\.\d+)?)s\s+(setup|call|teardown)\s+(.+?)\s*$")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def parse_durations(output):
    """Return pytest node id -> setup + call + teardown seconds, preserving exact ids."""
    durations = {}
    for raw_line in ANSI.sub("", output).splitlines():
        match = DURATION_LINE.match(raw_line)
        if not match:
            continue
        seconds, _phase, node_id = match.groups()
        durations[node_id] = durations.get(node_id, 0.0) + float(seconds)
    return {node: round(durations[node], 6) for node in sorted(durations)}


def runnable_checks(package, root=ROOT):
    checks = []
    for check in package.get("checks") or []:
        pytest_args = check.get("pytest") or []
        if not pytest_args or "--collect-only" in pytest_args:
            continue
        if all(os.path.exists(os.path.join(root, path)) for path in pytest_args if not path.startswith("-")):
            checks.append(check)
    return checks


def measure_container_start(image_prefix, samples=3):
    """Measure the same constrained container startup used by wp_check, with no repository mount."""
    command = [
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--tmpfs", "/tmp:exec,mode=1777", "--user", "10001:10001", "--memory", "2g",
        "--cpus", "2", "--pids-limit", "512", "%s/app-test:local" % image_prefix,
        "python", "-c", "pass",
    ]
    timings = []
    for _sample in range(samples):
        started = time.monotonic()
        proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        elapsed = time.monotonic() - started
        if proc.returncode:
            raise RuntimeError("container startup measurement failed: " + proc.stdout[-1000:])
        timings.append(elapsed)
    return statistics.median(timings), timings


def measure_package(name, container_count, runner=subprocess.run):
    env = os.environ.copy()
    env["WP_PYTEST_ARGS"] = "--durations=0 --durations-min=0 -q"
    env["WP_TEST_SLOTS"] = "1"
    started = time.monotonic()
    try:
        proc = runner(
            [sys.executable, os.path.join(ROOT, "tools", "wp_check.py"), name, "--no-lint", "--no-ownership"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        output = proc.stdout
        returncode = proc.returncode
    except OSError as exc:
        output = str(exc)
        returncode = 127
    elapsed = time.monotonic() - started
    tests = parse_durations(output)
    return {
        "status": "ok" if returncode == 0 else "failed",
        "returncode": returncode,
        "wall_seconds": round(elapsed, 6),
        "container_count": container_count,
        "collected_count": len(tests),
        "summary_counts": parse_summary_counts(output),
        "tests": tests,
        "output_tail": output[-4000:],
    }


def default_output_path():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
    return os.path.join(tempfile.gettempdir(), "wwaa-tier-measurement-%s-%d.json" % (stamp, os.getpid()))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", help="comma-separated subset (default: every runnable package)")
    parser.add_argument("--output", help="output path (default: a unique file in the system temp directory)")
    parser.add_argument("--startup-samples", type=int, default=3)
    args = parser.parse_args(argv)
    with open(os.path.join(ROOT, "OWNERS.json"), encoding="utf-8") as handle:
        owners = json.load(handle)
    runnable = {
        name: runnable_checks(package)
        for name, package in owners["packages"].items()
        if runnable_checks(package)
    }
    if args.packages:
        selected = args.packages.split(",")
        unknown = sorted(set(selected) - set(runnable))
        if unknown:
            print("unknown or non-runnable packages: " + ", ".join(unknown), file=sys.stderr)
            return 2
        runnable = {name: runnable[name] for name in selected}
    try:
        start_cost, samples = measure_container_start(owners.get("image_prefix", "wwaa-poc"), args.startup_samples)
    except (OSError, RuntimeError, ValueError) as exc:
        print("measurement failed: %s" % exc, file=sys.stderr)
        return 1
    print("container start: %.3f s median of %s" % (start_cost, ", ".join("%.3f" % value for value in samples)))
    result = {
        "schema_version": 1,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "container_start_seconds": round(start_cost, 6),
        "container_start_samples": samples,
        "packages": {},
    }
    # Deliberately serial: concurrent measurements distort both the ranking and the shared machine slots.
    for name, checks in runnable.items():
        record = measure_package(name, len(checks))
        result["packages"][name] = record
        print("%-8s %-6s %4d tests %8.1f s" % (name, record["status"], len(record["tests"]), record["wall_seconds"]), flush=True)
    output = args.output or default_output_path()
    with open(output, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print("measurement file: %s" % output)
    failed = sorted(name for name, record in result["packages"].items() if record["status"] != "ok")
    if failed:
        print("failed packages (recorded; planning requires a clean re-measurement): " + ", ".join(failed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
