#!/usr/bin/env python3
"""`make test`: run every work package's tests, each in its own network-less container.

Host-side tool: Python 3.9 standard library and the docker CLI only. Up to three containers at
once (the same machine-wide slots the package done-check uses). Prints one line per package and
the total wall-clock time; exits non-zero if any package fails.
"""
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(package):
    started = time.time()
    proc = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "wp_check.py"), package, "--no-lint", "--no-ownership"],
                          cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    return package, proc.returncode, time.time() - started, proc.stdout


def main():
    owners = json.load(open(os.path.join(ROOT, "OWNERS.json"), encoding="utf-8"))
    packages = [name for name, pk in owners["packages"].items()
                if any(check.get("pytest") and "--collect-only" not in check["pytest"]
                       and all(os.path.exists(os.path.join(ROOT, path)) for path in check["pytest"] if not path.startswith("-"))
                       for check in (pk.get("checks") or []))]
    started = time.time()
    failed = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        for package, code, seconds, output in pool.map(run, packages):
            print("%-8s %-6s %6.1f s" % (package, "ok" if code == 0 else "FAILED", seconds), flush=True)
            if code != 0:
                failed.append(package)
                print(output[-3000:])
    print("fast tier: %d packages, %d failed, %.1f s wall clock" % (len(packages), len(failed), time.time() - started))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
