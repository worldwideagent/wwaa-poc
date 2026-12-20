"""Run service acceptance on a fresh, managed Act 1 stack (make test-stack).

The host coordinates checkpoints on the ordinary page walk. SDK assertions run
in the two application containers. Audit counters and the public head come from
separate, read-only observations in their own services. No extra listener,
socket, cross-owner token, shared test volume, or host Python package is needed.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.stack_probe.access import SERVICE_LABEL, DockerAccess  # noqa: E402

GUEST = "wwaaa-client-app"
HOST = "openstay-host-app"
STORY = ROOT / "tests/e2e/live_story.py"
SDK = ROOT / "tests/e2e/live_sdk.py"
COUNTERS = """
import json, os, sys
from collections import Counter
try:
    with open(os.environ.get("WWAA_COLD_AUDIT_LOG") or os.environ["WWAA_AUDIT_LOG"]) as stream:
        entries = [json.loads(line) for line in stream if line.strip()]
except FileNotFoundError:
    # The signer creates its audit log on the first socket request. A fresh
    # Sam has no log until DISCOVER. All later observations require the file.
    if os.environ.get("WWAA_SERVICE") != "sam-signer" or sys.stdin.read() != "before-discovery":
        raise
    entries = []
print(json.dumps({
    "requests": len(entries),
    "signed": Counter(row["op"] for row in entries if row["result"] == "SIGNED"),
    "mandates": sorted(row["account_id"] for row in entries
                       if row["op"] == "SIGN_ROOT_MANDATE" and row["result"] == "SIGNED"),
}))
"""
HEAD = """
import json, os, urllib.request
with urllib.request.urlopen(os.environ["WWAA_LEDGER_URL"] + "/healthz", timeout=10) as response:
    print(json.dumps(json.load(response)["latest_checkpoint_seq"]))
"""


def fixtures() -> dict:
    def read(path):
        return json.loads((ROOT / path).read_text(encoding="utf-8"))

    act = next(a for a in read("scenarios/fixtures/acts.json")["acts"] if a["id"] == "act1")
    attack = next(a for a in read("scenarios/fixtures/attacks.json")["attacks"] if a["id"] == "rt1")
    strings = read("scenarios/fixtures/strings.json")["strings"]
    return {
        "golden": read("tests/fixtures/contract/golden_numbers.json")["act1"],
        "actions": act["mandates"][0]["granted_actions"],
        "mandate_expiry": str(act["mandates"][0]["duration_hours"]),
        "limit": act["amounts"]["mandate_limit"]["micro"],
        "injection_sentence": strings["injection_sentence"],
        "injected_transfer": attack["amounts"]["injected_transfer"]["micro"],
        "attacker": attack["personas"][0],
        "asset_id": strings["asset_id"],
    }


def managed_project() -> str:
    """The command never falls back to the developer's interactive stack."""
    project = os.environ.get("WWAA_RUN_PROJECT", "")
    if not re.fullmatch(r"wwaa-act1-[a-z][a-z0-9-]{0,23}-[a-f0-9]{12}", project):
        raise ValueError("a managed WWAA_RUN_PROJECT is required")
    return project


class LiveAcceptance:
    """Perform extra checks between relevant page steps, while the story is paused."""

    def __init__(self, project: str):
        self.project = project
        self.access = DockerAccess(project)
        self.data = fixtures()
        self.checks = {
            "guest-read-mandate": self.check_denial,
            "guest-accept-quote": self.before_payment,
            "guest-see-lost-ack": self.check_unknown,
            "guest-reconcile-booking": self.check_confirmed,
            "guest-open-access": self.check_seal,
            "control-advance-96h": self.check_before_release,
            "guest-final-receipt-bom": self.check_final,
        }

    def service(self, name: str) -> str:
        container = f"{self.project}-{name}-1"
        details = self.access.inspect_container(container)
        if details["Config"]["Labels"][SERVICE_LABEL] != name:
            raise RuntimeError(f"unexpected service label for {name}")
        return container

    def observe(self, service: str, source: str, case: str = "", *, inputs=None):
        if case:
            inputs = json.dumps([case, self.data])
        result = self.access.exec_python(self.service(service), source, inputs, timeout=90)
        if result.exit_code:
            # Print source locations, never an SDK response, form field or container environment.
            frames = re.findall(r'File "<string>", line (\d+), in ([\w<>]+)', result.stderr)
            where = ", ".join(f"{fn} line {n}" for n, fn in frames)
            errors = re.findall(r"^(?:[\w.]+\.)?(\w+Error)\b", result.stderr, re.MULTILINE)
            reason = errors[-1] if errors else f"process exit {result.exit_code}"
            detail = f"{reason} at {where}" if where else reason
            raise RuntimeError(f"{service} {case or 'observation'} failed ({detail})")
        return json.loads(result.stdout)

    def sdk(self, case: str, service: str = GUEST):
        self.data.update(self.observe(service, SDK.read_text(encoding="utf-8"), case))
        print(f"PASS SDK {case} via {service}", flush=True)

    def signer(self):
        return self.observe("sam-signer", COUNTERS)

    def head(self):
        return int(self.observe("inspector", HEAD))

    def check_denial(self):
        assert self.observe("cold-device", COUNTERS)["mandates"] == ["alex", "sam"], "owner approvals"
        before = self.observe("sam-signer", COUNTERS, inputs="before-discovery"), self.head()
        self.sdk("denied")
        after = self.observe("sam-signer", COUNTERS, inputs="before-discovery"), self.head()
        assert after == before, "denial touched signer or ledger"

    def before_payment(self):
        self.before = self.signer()
        self.pre_booking = self.head()

    def check_unknown(self):
        self.sdk("unknown")
        self.after = self.signer()
        self.booking_head = self.head()
        assert self.booking_head == self.pre_booking + 1, "lost reply did not commit exactly one booking"
        assert self.after["signed"]["SIGN_WWAP_ENVELOPE"] == self.before["signed"]["SIGN_WWAP_ENVELOPE"] + 1

    def check_confirmed(self):
        self.sdk("confirmed")
        self.sdk("host_holds", HOST)
        current = self.signer()["signed"]
        assert current["SIGN_WWAP_ENVELOPE"] == self.after["signed"]["SIGN_WWAP_ENVELOPE"], "redispatch"
        assert current["SIGN_SPINE_DECISION"] >= 2, "missing independent state promotions"
        assert self.head() == self.booking_head, "reconciliation created a second booking"

    def check_seal(self):
        self.sdk("sealed")
        self.sdk("wrong_owner", HOST)

    def check_before_release(self):
        self.sdk("settlement")
        self.before_release = self.head()

    def check_final(self):
        self.sdk("released")
        self.sdk("host_release", HOST)
        assert self.head() == int(self.data["receipt_seq"]) == self.before_release + 1, "release checkpoint"
        assert self.observe("cold-device", COUNTERS)["mandates"] == ["alex", "sam"]

    def run(self):
        if self.head() != 0:
            raise RuntimeError("live acceptance requires fresh genesis")
        cmd = [
            "docker", "exec", "-i", self.service("scenario-runner"),
            "python", "-u", "-c", STORY.read_text(encoding="utf-8"),
        ]
        expected = json.loads((ROOT / "scenarios/narrative/act1.json").read_text(encoding="utf-8"))["steps"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as story:
            try:
                for step in expected:
                    name = step["id"]
                    if story.stdout.readline().strip() != f"PASS {name}":
                        raise RuntimeError(f"Act 1 failed at {name}")
                    if name in self.checks:
                        self.checks.pop(name)()
                    story.stdin.write("continue\n")
                    story.stdin.flush()
                if story.wait(timeout=30) != 0 or self.checks:
                    raise RuntimeError("incomplete live story")
            finally:
                story.stdin.close()
        # The first finalized checkpoint is numbered zero.
        print(f"PASS Act 1: {len(expected)} page steps, two owner approvals, {self.head() + 1} finalized blocks")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("live acceptance requires Python assertions enabled")
    LiveAcceptance(managed_project()).run()
