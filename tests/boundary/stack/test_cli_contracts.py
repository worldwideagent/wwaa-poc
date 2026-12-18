# ruff: noqa: UP006, UP031, UP035, UP045
from __future__ import annotations

import ast
import json
import subprocess
import sys

import pytest

from tests.boundary.stack.fixtures import ROOT, clean_stack
from tools import boundary_stack
from tools.stack_probe.access import AccessError, DockerAccess
from tools.stack_probe.registry import PROBES


def test_list_matches_committed_public_names_and_needs_no_stack(capsys):
    class NoAccess:
        def __getattr__(self, name):
            raise AssertionError("list touched stack")

    assert boundary_stack.main(["--list"], access=NoAccess()) == 0
    expected = (ROOT / "tests" / "boundary" / "stack" / "probe_list.txt").read_text(encoding="utf-8")
    assert capsys.readouterr().out == expected


def test_every_runtime_boundary_rule_has_a_probe():
    text = (ROOT / "BOUNDARIES.md").read_text(encoding="utf-8")
    for rule in (7, 8, 9, 10, 11, 14, 15):
        row = next(line for line in text.splitlines() if line.startswith("| %d |" % rule))
        assert "make boundaries-stack RULE=%d" % rule in row
        assert any(probe.rule == rule for probe in PROBES)


def test_fixed_api_routes_exist_in_committed_snapshots():
    stack = clean_stack()
    snapshots = stack.options.snapshots
    expected = {
        "api": {"/agent/v1/health", "/agent/v1/balances"},
        "inspect": {"/inspect/v1/flow"},
        "ledger": {"/ledger/v1/checkpoints/latest", "/ledger/v1/journal"},
        "hooks_node": {"/demo/v1/log", "/demo/v1/faults"},
        "hooks_sequencer": {"/demo/v1/log", "/demo/v1/clock/advance"},
    }
    for name, paths in expected.items():
        assert paths <= set(snapshots[name]["paths"])


def test_tool_files_parse_as_python_39_and_import_only_standard_library():
    files = list((ROOT / "tools" / "stack_probe").glob("*.py")) + [ROOT / "tools" / "boundary_stack.py"]
    standard = set(getattr(sys, "stdlib_module_names", ())) | set(sys.builtin_module_names)
    standard |= {
        "abc", "argparse", "base64", "collections", "dataclasses", "hashlib", "html", "json", "os", "pathlib", "re",
        "subprocess", "typing", "urllib",
    }
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 9))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                roots = [(node.module or "").split(".")[0]]
            else:
                continue
            for root in roots:
                assert root in standard | {"tools", "__future__"}, "%s imports %s" % (path, root)


class RecordingDockerAccess(DockerAccess):
    def __init__(self):
        super().__init__("wwaa-poc")
        self.commands = []

    def _docker(self, args, resource=None, stdin_text=None, timeout=None, _label_check=False):
        self.commands.append(args)
        if args[0] == "ps":
            return subprocess.CompletedProcess(args, 0, "good-id\nforeign-id\n", "")
        if args[:3] == ["inspect", "--type", "container"]:
            foreign = args[-1] == "foreign-id"
            document = {
                "Name": "/foreign" if foreign else "/wwaa-poc-sam-node-1",
                "Config": {"Labels": {
                    "com.docker.compose.project": "other" if foreign else "wwaa-poc",
                    "com.docker.compose.service": "foreign" if foreign else "sam-node",
                }},
                "State": {"Status": "running"},
            }
            return subprocess.CompletedProcess(args, 0, json.dumps([document]), "")
        if args[0] == "exec":
            return subprocess.CompletedProcess(args, 0, "{}", "")
        raise AssertionError(args)


def test_docker_access_ignores_foreign_listing_and_refuses_foreign_exec():
    access = RecordingDockerAccess()
    listed = access.list_containers()
    assert len(listed) == 1
    assert listed[0]["Config"]["Labels"]["com.docker.compose.service"] == "sam-node"
    with pytest.raises(AccessError, match="refused"):
        access.exec_python("foreign-id", "print('no')")
    assert not any(command[0] == "exec" and "foreign" in command for command in access.commands)


def test_fake_access_has_the_same_project_guard():
    stack = clean_stack()
    stack.add_container("foreign", project="another-project")
    assert all(document["Config"]["Labels"]["com.docker.compose.project"] == "wwaa-poc" for document in stack.access.list_containers())
    with pytest.raises(AccessError):
        stack.access.exec_python("foreign", "print('no')")


def test_cli_success_failure_and_not_run_exit_codes(capsys):
    stack = clean_stack()
    assert boundary_stack.main(["-k", "runner-isolation"], stack.access, stack.manifest, stack.options.snapshots) == 0
    capsys.readouterr()
    stack.open_cells.add(("scenario-runner", "10.213.77.42", 7100))
    assert boundary_stack.main(["-k", "runner-isolation"], stack.access, stack.manifest, stack.options.snapshots) == 1
    capsys.readouterr()
    stack = clean_stack()
    stack.access.pages[stack.ports["turnover-oracle-app"]]["/"] = (
        503, {"content-type": "text/html"}, "unavailable"
    )
    args = ["-k", "amounts.node-values"]
    assert boundary_stack.main(args, stack.access, stack.manifest, stack.options.snapshots) == 1
    capsys.readouterr()
    assert boundary_stack.main(
        args + ["--allow-not-run", "amounts.node-values"],
        stack.access,
        stack.manifest,
        stack.options.snapshots,
    ) == 0


def test_redaction_covers_human_json_and_exception_text(capsys):
    secret = "secret-token-openstay-host-app"
    for as_json in (False, True):
        stack = clean_stack()

        def leaking_override(service, payload):
            if payload.get("token_stdin"):
                raise AccessError("exec failed with " + str(payload["token_stdin"]))
            return None

        stack.http_override = leaking_override
        args = ["-k", "listeners.tokens"] + (["--json"] if as_json else [])
        assert boundary_stack.main(args, stack.access, stack.manifest, stack.options.snapshots) == 1
        output = capsys.readouterr().out
        assert secret not in output
        assert "[REDACTED]" in output
        for token in stack.tokens.values():
            assert token not in output
        for call in stack.access.exec_calls:
            for token in stack.tokens.values():
                assert token not in call["source"]
        if as_json:
            json.loads(output)
