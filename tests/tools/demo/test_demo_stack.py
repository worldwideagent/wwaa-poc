"""Offline checks of host orchestration. No Docker daemon or service credentials required."""

import json
import os
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from tools import demo_stack as demo


class DemoStackTests(unittest.TestCase):
    def setUp(self):
        storage = TemporaryDirectory()
        self.addCleanup(storage.cleanup)
        self.root = Path(storage.name)
        self.manifest = demo.manifest_check.load_manifest(str(demo.ROOT))
        self.commands = []
        self.patch(demo, "RUN", self.root)
        self.patch(demo, "free_prefix", lambda: "10.213.79")
        self.patch(demo.subprocess, "run", self.record)
        sockets = MagicMock()
        sockets.return_value.__enter__.return_value.getsockname.side_effect = (
            ("127.0.0.1", port) for port in range(20000, 20100)
        )
        self.patch(demo.socket, "socket", sockets)

    def patch(self, target, attr, value):
        change = patch.object(target, attr, value)
        self.addCleanup(change.stop)
        change.start()

    def record(self, args, **options):
        self.assertTrue(options["check"])
        self.commands.append((args, options))

    def test_subnets_exclude_all_overlapping_docker_networks(self):
        self.assertEqual(demo.select_prefix(["::/0", "10.213.78.0/23", "10.213.80.32/29"]), "10.213.81")
        with self.assertRaisesRegex(RuntimeError, "no unused"):
            demo.select_prefix(["10.0.0.0/8"])

    def test_isolated_profile_preserves_every_service_and_health_probe(self):
        model = json.loads(demo.isolated_model(self.manifest))
        self.assertEqual(model["networks"], demo.gen_compose.render_networks(self.manifest))
        self.assertEqual(model["volumes"], demo.gen_compose.render_volumes(self.manifest))
        self.assertEqual(model["services"].keys(), self.manifest["services"].keys())
        for name, service in self.manifest["services"].items():
            default = demo.gen_compose.render_service(self.manifest, name, service)
            if name == "redteam-actor":
                default["cpus"] = "3.0"
            if not service.get("oneshot"):
                self.assertEqual(default["healthcheck"]["interval"], "15s")
                default["healthcheck"].update(
                    interval="60s", start_interval="5s", timeout="30s", start_period="150s",
                )
            if name == "ledger-sequencer":
                default["environment"]["WWAA_QUORUM_TIMEOUT_MS"] = "60000"
            if name == "scenario-runner":
                default["environment"]["WWAA_CONTROL_TIMEOUT_SECONDS"] = "125"
            self.assertEqual(model["services"][name], default, name)

    def test_demo_drives_managed_pages_and_reaudits_without_reset(self):
        with patch.dict(os.environ, {"WWAA_HOOKS_TOKEN": "external", "WWAA_RUN_PROJECT": "wwaa-poc"}):
            self.assertEqual(demo.main(["demo", "--run-id", "walk"]), 0)
        config = demo.load("walk", self.manifest)
        self.assertRegex(config[demo.PROJECT], "^wwaa-act1-walk-[a-f0-9]{12}$")
        up, story, audit = self.commands
        self.assertIn("up", up[0])
        self.assertIn("600", up[0])
        self.assertIn("--no-build", up[0])
        self.assertIn("never", up[0])
        token = up[1]["env"]["WWAA_HOOKS_TOKEN"]
        self.assertTrue(token)
        self.assertNotEqual(token, "external")
        self.assertNotIn(token, (self.root / "walk.env").read_text())
        self.assertNotIn(token, str(up[0]))
        peers = json.loads(up[1]["env"]["WWAA_PEERS"])
        self.assertEqual(peers["nodes"]["sam-node"]["address"], "10.213.79.2")
        self.assertEqual(peers["sequencer"]["address"], "10.213.79.6")
        self.assertEqual(peers["validators"]["validator-1"]["address"], "10.213.79.35")
        runner = json.loads(up[1]["input"])["services"]["scenario-runner"]["environment"]
        for surface in ("GUEST", "HOST", "INSPECTOR", "CONTROL", "OWNER"):
            actual = demo.manifest_check.resolve(runner[f"WWAA_{surface}_ORIGIN"], config)
            self.assertEqual(actual, f"http://{surface.lower()}.localhost:{config['WWAA_PORT_' + surface]}")
        self.assertIn("scenarios.narrative", story[0])
        self.assertIn("tools/act1_audit.py", audit[0])
        self.assertEqual(demo.main(["audit", "--run-id", "walk"]), 0)
        self.assertEqual(len(self.commands), 4)
        self.assertEqual(self.commands[-1][0], audit[0])
        for _args, opts in self.commands[1:]:
            self.assertEqual(opts["env"][demo.PROJECT], config[demo.PROJECT])
            self.assertNotIn("WWAA_HOOKS_TOKEN", opts["env"])

    def test_reset_only_removes_own_run_and_refuses_forged_selector(self):
        first = demo.start("walk", self.manifest)
        other = demo.start("other", self.manifest)
        self.commands.clear()
        fresh = demo.start("walk", self.manifest)
        down, up = self.commands
        self.assertIn(first[demo.PROJECT], down[0])
        self.assertIn("--volumes", down[0])
        self.assertIn("--remove-orphans", down[0])
        self.assertNotEqual(first[demo.PROJECT], fresh[demo.PROJECT])
        self.assertIn(fresh[demo.PROJECT], up[0])
        self.assertEqual(other, demo.load("other", self.manifest))
        path = self.root / "walk.env"
        saved = path.read_text()
        for project in ("wwaa-poc", other[demo.PROJECT]):
            path.write_text(saved.replace(fresh[demo.PROJECT], project))
            with self.assertRaisesRegex(RuntimeError, "refusing"):
                demo.remove("walk", self.manifest)
        self.assertEqual(len(self.commands), 2)

    def test_startup_failure_cleans_partial_resources_and_preserves_failure(self):
        def fail_up(args, **options):
            self.record(args, **options)
            if "up" in args:
                raise subprocess.CalledProcessError(1, args)

        self.patch(demo.subprocess, "run", fail_up)
        self.assertEqual(demo.main(["demo", "--run-id", "broken"]), 1)
        up, down = self.commands
        self.assertIn("down", down[0])
        self.assertEqual(up[1]["env"][demo.PROJECT], down[1]["env"][demo.PROJECT])
        self.assertFalse((self.root / "broken.env").exists())

    def test_live_tests_then_audit_then_probes_and_separate_hooks_off_project(self):
        def record_probes(cfg, manifest, hooks):
            self.commands.append((["probes", hooks], {"env": cfg}))
            return [demo.Result(14, "hooks.enabled-auth" if hooks else "hooks.disabled", "PASS", "")]

        self.patch(demo, "probes", record_probes)
        existing = demo.start("demo", self.manifest)
        self.commands.clear()
        self.assertEqual(demo.main(["test-stack"]), 0)
        on, story, audit, probes, down, off, disabled, cleanup = self.commands
        self.assertEqual(on[1]["env"]["WWAA_DEMO_HOOKS"], "1")
        self.assertIn("tools/live_acceptance.py", story[0])
        self.assertIn("tools/act1_audit.py", audit[0])
        self.assertEqual(probes[0], ["probes", True])
        self.assertIn("down", down[0])
        self.assertEqual(off[1]["env"]["WWAA_DEMO_HOOKS"], "0")
        self.assertEqual(off[1]["env"]["WWAA_HOOKS_TOKEN"], "")
        self.assertEqual(disabled[0], ["probes", False])
        self.assertIn("down", cleanup[0])
        self.assertNotEqual(on[1]["env"][demo.PROJECT], off[1]["env"][demo.PROJECT])
        self.assertEqual(existing, demo.load("demo", self.manifest))
        self.assertEqual(list(self.root.glob("*.env")), [self.root / "demo.env"])

    def test_probe_failure_exits_nonzero_and_cleans_applicable_project(self):
        def failed_probe(access, manifest, options, probes):
            probe, = probes
            self.assertEqual(access.project, options.environment[demo.PROJECT])
            self.assertEqual(manifest["project"], access.project)
            status = "NOT_RUN" if probe.name == "hooks.enabled-network" else "PASS"
            return [demo.Result(probe.rule, probe.name, status, "unexpected timeout")]

        self.patch(demo, "run_probes", failed_probe)
        self.patch(demo, "load_snapshots", dict)
        self.assertEqual(demo.main(["test-stack"]), 1)
        self.assertIn("down", self.commands[-1][0])
        self.assertFalse(list(self.root.glob("*.env")))

    def test_story_requires_source_shutdown_before_import(self):
        def observed(*args, **kwargs):
            command = args[0]
            self.assertIn("inspect", command)
            self.assertTrue(command[-1].startswith("wwaa-act1-story-"))
            return "exited 0"

        self.patch(demo.subprocess, "check_output", observed)
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(demo.main(["story"]), 0)
        self.assertTrue((self.root / "story.env").exists())
        self.assertFalse((self.root / "demo.env").exists())
        lifecycle = []
        for args, _ in self.commands:
            if "scenarios.narrative" in args:
                lifecycle.append(args[args.index("scenarios.narrative") + 1])
            if "stop" in args:
                self.assertEqual(args[-2:], ["wwaaa-client-app", "sam-signer"])
                lifecycle.append("stop")
        self.assertEqual(lifecycle, ["act1", "act2", "exit", "download", "stop", "resume", "act4"])
        self.assertIn("tools/story_audit.py", self.commands[-1][0])
        self.commands.clear()
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(demo.main(["story-audit"]), 0)
        self.assertEqual(len(self.commands), 1)
        self.assertIn("tools/story_audit.py", self.commands[0][0])

    def test_story_aborts_before_import_if_old_signer_is_still_running(self):
        def observed(command, *, text):
            self.assertTrue(text)
            self.assertIn("inspect", command)
            return "running 0" if command[-1].endswith("-sam-signer-1") else "exited 0"

        self.patch(demo.subprocess, "check_output", observed)
        self.assertEqual(demo.main(["story", "--run-id", "blocked"]), 1)
        steps = [args[args.index("scenarios.narrative") + 1]
                 for args, _ in self.commands if "scenarios.narrative" in args]
        self.assertEqual(steps, ["act1", "act2", "exit", "download"])
        self.assertEqual(self.commands[-1][0][-3:], ["stop", "wwaaa-client-app", "sam-signer"])
        self.assertTrue((self.root / "blocked.env").exists())

    def test_only_exact_later_service_gap_is_deferred(self):
        self.assertFalse(demo.stub_reasons(self.manifest, self.manifest["services"]))
        self.assertFalse(demo.deferred(demo.Result(14, "hooks.enabled-network", "NOT_RUN", ""), self.manifest))
        self.manifest["services"]["watchtower"].update(
            image="wwaa-poc/stub:local", stub_reason="Explicit offline demo fixture",
        )
        reason = "; ".join(demo.stub_reasons(self.manifest, self.manifest["services"]))
        result = demo.Result(14, "hooks.enabled-network", "NOT_RUN", reason)
        self.assertTrue(demo.deferred(result, self.manifest))
        for status, name in (("FAIL", "hooks.enabled-network"), ("NOT_RUN", "hooks.disabled")):
            self.assertFalse(demo.deferred(demo.Result(14, name, status, reason), self.manifest))
        self.assertFalse(demo.deferred(demo.Result(14, "hooks.enabled-network", "NOT_RUN", reason + "; timeout"),
                                       self.manifest))
