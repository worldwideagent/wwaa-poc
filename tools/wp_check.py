#!/usr/bin/env python3
"""`make wp WP=<ID>`: the done-check for one work package.

1. Ownership: every file changed on this branch is inside the package's owned paths.
2. Lint: ruff over the owned paths, then the static boundary lints (findings in owned paths only).
3. Tests: pytest in the package's test image with no network and read-only mounts.

Host-side tool: Python 3.9 standard library and the docker CLI only.
Options: --no-tests, --no-lint, K=<pytest -k expression> and WP_PYTEST_ARGS=<extra pytest arguments>
through the environment; WP_TEST_SLOTS=1..4 sets the machine-wide number of test containers at once.
"""
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys
import time


def git(*args, cwd=None):
    return subprocess.check_output(("git",) + args, cwd=cwd, text=True).strip()


def owned(path, patterns):
    for pat in patterns:
        if pat.endswith("/"):
            if path.startswith(pat):
                return True
        elif fnmatch.fnmatchcase(path, pat):
            return True
    return False


def fast_records(checks, record):
    """Partition a package plan across its isolated pytest commands without losing any slow IDs."""
    if len(checks) != record["container_count"]:
        raise ValueError("number of pytest checks changed")
    if len(checks) == 1:
        return [{"collected_count": record["collected_count"], "slow": record["slow"]}]
    counts = record.get("counts_by_file", {})
    if sum(counts.values()) != record["collected_count"]:
        raise ValueError("missing or inconsistent per-file counts")
    records = [{"collected_count": 0, "slow": []} for _ in checks]
    owners = {}
    for filename, count in counts.items():
        matched = [
            index for index, check in enumerate(checks)
            if any(filename == path or filename.startswith(path.rstrip("/") + "/") for path in check["pytest"])
        ]
        if len(matched) != 1:
            raise ValueError("expected one pytest check for " + filename)
        owners[filename] = records[matched[0]]
        owners[filename]["collected_count"] += count
    for node in record["slow"]:
        filename = node.split("::", 1)[0]
        if filename not in owners:
            raise ValueError("unknown test file in slow list: " + filename)
        owners[filename]["slow"].append(node)
    return records


def test_slots():
    """Machine-wide test containers at once: 3 unless WP_TEST_SLOTS says 1 to 4 (the tier runner raises it on a quiet machine)."""
    raw = os.environ.get("WP_TEST_SLOTS", "3")
    return int(raw) if raw in ("1", "2", "3", "4") else 3


class Slot:
    """One of N machine-wide slots, held as a directory under /tmp (writable from sandboxed tools); stale holders are reaped."""

    def __init__(self, common, name, slots):
        self.base, self.name, self.slots, self.path = "/tmp/wwaa-poc-locks", name, slots, None

    def __enter__(self):
        os.makedirs(self.base, exist_ok=True)
        waited = 0
        while True:
            for i in range(self.slots):
                path = os.path.join(self.base, "%s.%d" % (self.name, i))
                try:
                    os.mkdir(path)
                except FileExistsError:
                    self._reap(path)
                    continue
                with open(os.path.join(path, "pid"), "w") as f:
                    f.write(str(os.getpid()))
                self.path = path
                return self
            if waited % 30 == 0:
                sys.stderr.write("waiting for a free '%s' slot...\n" % self.name)
            time.sleep(2)
            waited += 2

    @staticmethod
    def _reap(path):
        try:
            pid = int(open(os.path.join(path, "pid")).read().strip())
            os.kill(pid, 0)
        except (OSError, ValueError):
            try:
                if time.time() - os.path.getmtime(path) > 5:
                    for name in os.listdir(path):
                        os.unlink(os.path.join(path, name))
                    os.rmdir(path)
            except OSError:
                pass

    def __exit__(self, *exc):
        if self.path:
            try:
                os.unlink(os.path.join(self.path, "pid"))
                os.rmdir(self.path)
            except OSError:
                pass


def docker_run(root, pk, image_prefix, argv, common):
    mounts = pk.get("mounts", ["."])
    cmd = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:exec,mode=1777",
           "--user", "10001:10001", "--memory", "2g", "--cpus", "2", "--pids-limit", "512",
           "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "SQLITE_TMPDIR=/tmp",
           "-e", "PYTHONPATH=" + ":".join("/work/" + p if p != "." else "/work" for p in pk.get("pythonpath", [])),
           "-w", "/work"]
    for env in pk.get("env", []):
        cmd += ["-e", env]
    seen = set()
    for m in mounts + ["pyproject.toml"]:
        if m in seen or ("." in seen):
            continue
        seen.add(m)
        src = root if m == "." else os.path.join(root, m)
        if not os.path.exists(src):
            continue
        dst = "/work" if m == "." else "/work/" + m
        cmd += ["-v", "%s:%s:ro" % (src, dst)]
    cmd += ["%s/%s:local" % (image_prefix, pk["image"])] + argv
    with Slot(common, "test", test_slots()):
        return subprocess.call(cmd)


def ownership_base(root, pk):
    """The branch a work package's own changes are measured against.

    WP_BASE names it outright. Otherwise, when the checkout builds on an
    integration branch (integ/*: fixes that change interfaces between packages are
    collected there before they reach main), that branch is the base, even if it
    has moved on since the checkout last merged it, so the other packages'
    changes it carries are not counted as this package's. The default is the
    package's own base or main.
    """
    explicit = os.environ.get("WP_BASE")
    if explicit:
        return explicit
    default = pk.get("base", "main")
    listed = git("for-each-ref", "--format=%(refname:short)", "refs/heads/integ/", cwd=root)
    for name in sorted(b for b in listed.split("\n") if b):
        # The checkout builds on this integration branch when the point where they
        # meet is not already on the default base, i.e. HEAD carries commits that
        # exist only on the integration branch. The branch may have moved on since.
        fork = git("merge-base", "HEAD", name, cwd=root)
        if fork and subprocess.call(
            ["git", "merge-base", "--is-ancestor", fork, default], cwd=root
        ) != 0:
            return name
    return default


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    if len(args) != 1:
        sys.exit("usage: wp_check.py <WP id> [--no-tests] [--no-lint] [--no-ownership]")
    wp = args[0]
    root = git("rev-parse", "--show-toplevel")
    common = os.path.abspath(os.path.join(root, git("rev-parse", "--git-common-dir", cwd=root)))
    owners = json.load(open(os.path.join(root, "OWNERS.json"), encoding="utf-8"))
    pk = owners["packages"].get(wp)
    if pk is None:
        sys.exit("unknown work package %r (see OWNERS.json)" % wp)
    prefix = owners.get("image_prefix", "wwaa-poc")

    # 1. ownership
    if "--no-ownership" not in flags:
        base = git("merge-base", "HEAD", ownership_base(root, pk), cwd=root)
        changed = set(git("diff", "--name-only", base, cwd=root).split("\n"))
        changed |= set(git("ls-files", "--others", "--exclude-standard", cwd=root).split("\n"))
        changed.discard("")
        foreign = sorted(f for f in changed if not owned(f, pk["owns"]))
        if foreign:
            print("OWNERSHIP FAILED for %s: these paths are not yours (file a change request instead):" % wp)
            for f in foreign:
                print("  " + f)
            return 1
        print("ownership ok: %d changed paths, all owned by %s" % (len(changed), wp))

    checks = pk.get("checks") or [pk]

    # 2. lint
    if "--no-lint" not in flags:
        targets = sorted({p.rstrip("/") for p in pk["owns"] if "*" not in p and os.path.exists(os.path.join(root, p))
                          and (p.endswith("/") or p.endswith(".py"))})
        if targets:
            lint_pk = dict(checks[0], mounts=["."], pythonpath=[])
            rc = docker_run(root, lint_pk, prefix, ["ruff", "check", "--no-cache"] + targets, common)
            if rc != 0:
                print("LINT FAILED for %s" % wp)
                return rc
            print("lint ok")

    # 2b. static boundary lints (rule 4 and vocabulary), host side; only findings in owned paths count,
    #     so a package is never failed for another package's code
    lint_tool = os.path.join(root, "tools", "boundary_static.py")
    if "--no-lint" not in flags and os.path.exists(lint_tool):
        findings = []
        pattern = re.compile(r"^(?:%s/)?([^:\s]+):(\d+): (.*)$" % re.escape(root))
        for only in ("ast", "vocab"):
            proc = subprocess.run([sys.executable, lint_tool, root, "--only", only],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            for line in proc.stdout.splitlines():
                m = pattern.match(line.strip())
                if m and owned(m.group(1), pk["owns"]):
                    findings.append("%s:%s: %s" % m.groups())
        if findings:
            print("BOUNDARY LINT FAILED for %s (fix the code, not the lint; see BOUNDARIES.md):" % wp)
            for f in findings:
                print("  " + f)
            return 1
        print("boundary lint ok (owned paths)")

    # 3. tests (one run per declared check: each has its own image, mounts and import path)
    if "--no-tests" not in flags:
        checks = [check for check in checks if check.get("pytest")]
        fast = "--fast-tier" in flags
        if fast:
            try:
                records = fast_records(checks, json.load(sys.stdin))
            except (KeyError, ValueError) as exc:
                print("WWAA_STALE " + json.dumps([str(exc)]))
                return 2
            # The fixed bootstrap goes through argv, so no tooling or test-plan mount is needed.
            with open(os.path.join(root, "tools", "tier_pytest.py"), encoding="utf-8") as stream:
                runner = stream.read()
        for index, check in enumerate(checks):
            argv = ["python", "-m", "pytest"]
            if fast:
                argv = ["python", "-c", runner, json.dumps(records[index])]
            argv += ["-p", "no:cacheprovider"] + check["pytest"]
            if not fast and os.environ.get("K"):
                argv += ["-k", os.environ["K"]]
            if not fast and os.environ.get("WP_PYTEST_ARGS"):
                # Extra pytest arguments from the tier measurement tool (for example --durations=0).
                argv += shlex.split(os.environ["WP_PYTEST_ARGS"])
            print("== pytest in %s: %s" % (check["image"], " ".join(check["pytest"])))
            rc = docker_run(root, check, prefix, argv, common)
            if rc != 0:
                print("TESTS FAILED for %s" % wp)
                return rc
        print("tests ok")
    print("WP %s: all checks passed" % wp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
