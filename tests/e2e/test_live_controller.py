"""Offline checks for the project guard and the real signer's audit counter reader."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from tools.live_acceptance import COUNTERS, managed_project


def test_requires_managed_project(monkeypatch):
    monkeypatch.delenv("WWAA_RUN_PROJECT", raising=False)
    with pytest.raises(ValueError):
        managed_project()
    for project in ("wwaa-poc", "wwaa-act1-test", "wwaa-act1-../-123456789abc"):
        monkeypatch.setenv("WWAA_RUN_PROJECT", project)
        with pytest.raises(ValueError):
            managed_project()
    name = "wwaa-act1-test-123456789abc"
    monkeypatch.setenv("WWAA_RUN_PROJECT", name)
    assert managed_project() == name


def read_log(path, *, before=False, service="sam-signer"):
    return subprocess.run(
        [sys.executable, "-c", COUNTERS],
        env={"WWAA_AUDIT_LOG": str(path), "WWAA_SERVICE": service},
        input="before-discovery" if before else "",
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )


def test_missing_log_allowed_only_for_sam_before_discovery(tmp_path):
    path = tmp_path / "absent.jsonl"
    assert json.loads(read_log(path, before=True).stdout)["requests"] == 0
    assert read_log(path).returncode != 0
    assert read_log(path, before=True, service="cold-device").returncode != 0
    path.write_text("invalid log\n")
    assert read_log(path, before=True).returncode != 0


def test_signer_reader_separates_dispatch_from_state_promotion(tmp_path):
    path = tmp_path / "audit.jsonl"
    rows = [
        {"op": "SIGN_WWAP_ENVELOPE", "result": "SIGNED"},
        {"op": "SIGN_SPINE_DECISION", "result": "SIGNED"},
        {"op": "SIGN_WWAP_ENVELOPE", "result": "REFUSED"},
    ]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    assert json.loads(read_log(path).stdout) == {
        "requests": 3,
        "signed": {"SIGN_WWAP_ENVELOPE": 1, "SIGN_SPINE_DECISION": 1},
        "mandates": [],
    }
