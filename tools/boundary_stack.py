#!/usr/bin/env python3
# ruff: noqa: E402, UP006, UP031, UP035, UP045
"""Run the runtime protocol/application boundary probes against a running stack."""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.stack_probe.access import DockerAccess, StackAccess
from tools.stack_probe.contracts import load_snapshots
from tools.stack_probe.core import Redactor, StackProbeOptions
from tools.stack_probe.registry import PROBES, Probe, run_probes, selected_probes

RUNTIME_RULES = (7, 8, 9, 10, 11, 14, 15)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--rule", type=int, action="append", choices=RUNTIME_RULES, default=[])
    result.add_argument("-k", metavar="NAME", default="", help="select probe names containing NAME")
    result.add_argument("--json", action="store_true", help="emit machine-readable results")
    result.add_argument("--list", action="store_true", help="list public probes without touching Docker")
    result.add_argument("--allow-not-run", action="append", default=[], metavar="NAME")
    result.add_argument("--egress-connect", action="store_true", help="try one documentation-range connect per workload")
    result.add_argument(
        "--seed-approval",
        action="store_true",
        help="when the owner console has no pending card, request one Maya mandate and decline it",
    )
    return result


def list_text(probes: List[Probe]) -> str:
    return "".join("%d\t%s\t%s\n" % (probe.rule, probe.name, probe.description) for probe in probes)


def summarize(results) -> Dict[str, Dict[str, int]]:
    grouped = defaultdict(Counter)
    for result in results:
        grouped[str(result.rule)][result.status] += 1
    return {
        rule: {status: counts.get(status, 0) for status in ("PASS", "FAIL", "NOT_RUN")}
        for rule, counts in sorted(grouped.items(), key=lambda item: int(item[0]))
    }


def emit(results, as_json: bool) -> None:
    summary = summarize(results)
    if as_json:
        print(json.dumps({"results": [result.as_dict() for result in results], "summary": summary}, sort_keys=True))
        return
    for result in results:
        print("%s rule=%d name=%s %s" % (result.status, result.rule, result.name, result.detail))
    for rule, counts in summary.items():
        print("rule %s: PASS=%d FAIL=%d NOT_RUN=%d" % (
            rule, counts["PASS"], counts["FAIL"], counts["NOT_RUN"]))


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def load_manifest() -> Dict:
    with (repo_root() / "deploy" / "services.manifest.json").open("r", encoding="utf-8") as handle:
        return json.load(handle)


def main(
    argv: Optional[List[str]] = None,
    access: Optional[StackAccess] = None,
    manifest: Optional[Dict] = None,
    snapshots: Optional[Dict[str, Dict]] = None,
) -> int:
    args = parser().parse_args(argv)
    if args.list:
        print(list_text(list(PROBES)), end="")
        return 0
    known_names = {probe.name for probe in PROBES}
    unknown = sorted(set(args.allow_not_run) - known_names)
    if unknown:
        parser().error("unknown --allow-not-run probe name(s): %s" % ", ".join(unknown))
    redactor = Redactor()
    options = StackProbeOptions(
        redactor=redactor,
        snapshots=snapshots if snapshots is not None else load_snapshots(),
        egress_connect=args.egress_connect,
        seed_approval=args.seed_approval,
        environment={key: value for key, value in os.environ.items() if key.startswith("WWAA_")},
    )
    selected = selected_probes(set(args.rule), args.k, args.egress_connect)
    if not selected:
        parser().error("no probes selected")
    try:
        described = manifest if manifest is not None else load_manifest()
        stack = access if access is not None else DockerAccess(described["project"])
        results = run_probes(stack, described, options, selected)
    except Exception as exc:
        text = redactor.clean("stack probe error %s: %s" % (type(exc).__name__, exc))
        if args.json:
            print(json.dumps({"error": text}))
        else:
            print(text)
        return 2
    for result in results:
        object.__setattr__(result, "detail", redactor.clean(result.detail))
    emit(results, args.json)
    allowed = set(args.allow_not_run)
    return 1 if any(
        result.status == "FAIL" or (result.status == "NOT_RUN" and result.name not in allowed)
        for result in results
    ) else 0


if __name__ == "__main__":
    sys.exit(main())
