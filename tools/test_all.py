#!/usr/bin/env python3
"""Run package tests in network-less containers, in the fast or full tier.

Fast-tier planning lives in tests/tiers.json. A collect-only pass validates that file before
running each package. Host-side tool: Python 3.9 standard library and the docker CLI only.
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from tools.tier_plan import stale_problems
except ModuleNotFoundError:
    from tier_plan import stale_problems

COLLECTED_ID = re.compile(r"^(tests/.+::.+)$")
SUMMARY_COUNT = re.compile(r"\b(\d+) (passed|failed|skipped|xfailed|xpassed|deselected)\b")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def runnable_checks(package, root=ROOT):
    checks = []
    for check in package.get("checks") or []:
        pytest_args = check.get("pytest") or []
        if not pytest_args or "--collect-only" in pytest_args:
            continue
        if all(os.path.exists(os.path.join(root, path)) for path in pytest_args if not path.startswith("-")):
            checks.append(check)
    return checks


def package_names(owners):
    return [
        name for name, package in owners["packages"].items()
        if runnable_checks(package)
    ]


def parse_collected_ids(output):
    """Parse quiet pytest collection output; spaces, brackets and '::' remain untouched."""
    ids = []
    for raw_line in ANSI.sub("", output).splitlines():
        match = COLLECTED_ID.match(raw_line.strip())
        if match:
            ids.append(match.group(1))
    return ids


def parse_summary_counts(output):
    ran = 0
    deselected = 0
    for raw_line in ANSI.sub("", output).splitlines():
        if " in " not in raw_line or not raw_line.rstrip().endswith("="):
            continue
        for count, label in SUMMARY_COUNT.findall(raw_line):
            if label == "deselected":
                deselected += int(count)
            else:
                ran += int(count)
    return ran, deselected


def deselect_args(node_ids):
    args = []
    for node_id in node_ids:
        args.extend(("--deselect", node_id))
    return shlex.join(args)


def run_wp(package, slots, pytest_args=None):
    env = os.environ.copy()
    env["WP_TEST_SLOTS"] = str(slots)
    if pytest_args is not None:
        env["WP_PYTEST_ARGS"] = pytest_args
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "wp_check.py"), package, "--no-lint", "--no-ownership"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return {
        "package": package,
        "returncode": proc.returncode,
        "seconds": time.monotonic() - started,
        "output": proc.stdout,
    }


def run_fast_package(package, record, slots):
    started = time.monotonic()
    collected = run_wp(package, slots, "--collect-only -q -o addopts=--strict-markers")
    if collected["returncode"]:
        collected.update(tests_run=0, deselected=0, stale=["collection failed"])
        return collected
    ids = parse_collected_ids(collected["output"])
    stale = stale_problems(record, ids)
    if stale:
        collected.update(tests_run=0, deselected=0, stale=stale)
        return collected
    selected = len(ids) - len(record["slow"])
    result = run_wp(package, slots, deselect_args(record["slow"]))
    result.update(tests_run=selected, deselected=len(record["slow"]), stale=[])
    result["seconds"] = time.monotonic() - started
    return result


def run_full_package(package, slots):
    result = run_wp(package, slots)
    ran, deselected = parse_summary_counts(result["output"])
    result.update(tests_run=ran, deselected=deselected, stale=[])
    return result


def load_plan():
    with open(os.path.join(ROOT, "tests", "tiers.json"), encoding="utf-8") as handle:
        return json.load(handle)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", choices=("fast", "full"), default="full")
    parser.add_argument("--slots", type=int, help="machine-wide test containers (1-4; default: fast 4, full 3)")
    args = parser.parse_args(argv)
    slots = args.slots if args.slots is not None else (4 if args.tier == "fast" else 3)
    if slots not in (1, 2, 3, 4):
        parser.error("--slots must be between 1 and 4")
    with open(os.path.join(ROOT, "OWNERS.json"), encoding="utf-8") as handle:
        owners = json.load(handle)
    packages = package_names(owners)
    plan = None
    if args.tier == "fast":
        try:
            plan = load_plan()
        except (OSError, ValueError) as exc:
            print("fast tier requires tests/tiers.json: %s" % exc, file=sys.stderr)
            return 2
        missing = sorted(set(packages) - set(plan["packages"]))
        extra = sorted(set(plan["packages"]) - set(packages))
        if missing or extra:
            print("tests/tiers.json is stale: package set changed (missing=%s, removed=%s)" % (missing, extra), file=sys.stderr)
            return 2
        packages.sort(key=lambda name: (-plan["packages"][name]["fast_total_seconds"], name))

    started = time.monotonic()
    failed = []
    stale_packages = []
    tests_run = 0
    deselected = 0
    with ThreadPoolExecutor(max_workers=slots) as pool:
        if args.tier == "fast":
            futures = [pool.submit(run_fast_package, name, plan["packages"][name], slots) for name in packages]
        else:
            futures = [pool.submit(run_full_package, name, slots) for name in packages]
        for future in futures:
            result = future.result()
            package = result["package"]
            tests_run += result["tests_run"]
            deselected += result["deselected"]
            status = "ok" if result["returncode"] == 0 and not result["stale"] else "FAILED"
            print("%-8s %-6s %4d run, %4d deselected, %6.1f s" % (
                package, status, result["tests_run"], result["deselected"], result["seconds"]), flush=True)
            if result["stale"]:
                stale_packages.append(package)
                for problem in result["stale"]:
                    print("  stale: " + problem)
            if result["returncode"]:
                failed.append(package)
            if status == "FAILED":
                print(result["output"][-3000:])
    elapsed = time.monotonic() - started
    print(
        "%s tier: %d packages, %d tests run, %d deselected, %d failed, %d stale, %.1f s wall clock"
        % (args.tier, len(packages), tests_run, deselected, len(failed), len(stale_packages), elapsed)
    )
    print("run make test-all for the remaining %d tests" % deselected)
    return 1 if failed or stale_packages else 0


if __name__ == "__main__":
    sys.exit(main())
