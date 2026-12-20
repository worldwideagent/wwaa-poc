"""Manage disposable Compose projects for the demo without resetting the user's web stack.

Only run identifiers and public routing data go into run/<id>.env. The control
token goes only to Compose during startup. All host code uses Python 3.9 stdlib.
"""
from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from tools import gen_compose, manifest_check
from tools.stack_probe.access import DockerAccess
from tools.stack_probe.contracts import load_snapshots
from tools.stack_probe.core import NOT_RUN, PASS, Result, StackProbeOptions, stub_reasons
from tools.stack_probe.registry import run_probes, selected_probes

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "run"
PROJECT = "WWAA_RUN_PROJECT"
PREFIX = "WWAA_SUBNET_PREFIX"


@contextmanager
def lock(name: str):
    """Serialize resets of one named demo and prevent races during port allocation."""
    RUN.mkdir(exist_ok=True)
    with (RUN / f".{name}.lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def select_prefix(subnets: list[str]) -> str:
    occupied = [ipaddress.ip_network(s) for s in subnets if s and ":" not in s]
    for index in range(78, 255):
        prefix = f"10.213.{index}"
        candidate = ipaddress.ip_network(prefix + ".0/24")
        if not any(n.overlaps(candidate) for n in occupied):
            return prefix
    raise RuntimeError("no unused Docker subnet available for the demo")


def free_prefix() -> str:
    ids = subprocess.check_output(["docker", "network", "ls", "-q"], text=True).split()
    networks = json.loads(subprocess.check_output(["docker", "network", "inspect", *ids])) if ids else []
    return select_prefix([
        item.get("Subnet", "") for network in networks for item in (network["IPAM"]["Config"] or [])
    ])


def allocate(run_id: str, manifest: dict) -> dict[str, str]:
    config = {PROJECT: f"wwaa-act1-{run_id}-{secrets.token_hex(6)}", PREFIX: free_prefix()}
    with ExitStack() as bound:
        for page in manifest["published_ports"]:
            sock = bound.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            config[page["env"]] = str(sock.getsockname()[1])
    return config


def load(run_id: str, manifest: dict) -> dict[str, str]:
    """Refuse a stale or edited selector pointing outside our generated project namespace."""
    path = RUN / f"{run_id}.env"
    if not path.exists():
        raise RuntimeError(f"no managed run {run_id!r} (start one with make demo RUN_ID={run_id})")
    config = manifest_check.parse_env_file(path)
    ports = {page["env"] for page in manifest["published_ports"]}
    if (
        set(config) != ports | {PROJECT, PREFIX}
        or not re.fullmatch(rf"wwaa-act1-{re.escape(run_id)}-[0-9a-f]{{12}}", config[PROJECT])
        or config[PREFIX] not in {f"10.213.{n}" for n in range(78, 255)}
        or not all(config[key].isdecimal() and 1024 <= int(config[key]) <= 65535 for key in ports)
        or len({config[key] for key in ports}) != len(ports)
    ):
        raise RuntimeError(f"invalid demo selector {path.name}, refusing to operate")
    return config


def environment(config: dict) -> dict:
    env = {key: value for key, value in os.environ.items() if not key.startswith("WWAA_")}
    return {**env, **config, "COMPOSE_PROFILES": ""}


def isolated_model(manifest: dict) -> str:
    """Keep every declared service and probe, giving parallel projects longer between probes."""
    defaults = manifest["defaults"]
    health = dict(defaults["health"], interval="60s", start_interval="5s", timeout="30s", start_period="150s")
    isolated = {**manifest, "defaults": {**defaults, "health": health}}
    services = {
        name: gen_compose.render_service(isolated, name, service)
        for name, service in isolated["services"].items()
    }
    # Parallel projects can take over 20 s to sign one proposal. Budget the
    # control read for a pending round followed by the requested block.
    services["ledger-sequencer"]["environment"]["WWAA_QUORUM_TIMEOUT_MS"] = "60000"
    services["scenario-runner"]["environment"]["WWAA_CONTROL_TIMEOUT_SECONDS"] = "125"
    # Isolated drills run three independent voters in a single service.
    services["redteam-actor"]["cpus"] = "3.0"
    return json.dumps({
        "services": services,
        "networks": gen_compose.render_networks(isolated),
        "volumes": gen_compose.render_volumes(isolated),
    })


def compose(config: dict, *args: str, model: str | None = None, **extra: str) -> None:
    subprocess.run(
        ["docker", "compose", "-p", config[PROJECT], "-f", "-" if model else "docker-compose.yml", *args],
        cwd=ROOT, env={**environment(config), **extra}, input=model, text=True, check=True,
    )


def remove(run_id: str, manifest: dict) -> None:
    path = RUN / f"{run_id}.env"
    if path.exists():
        config = load(run_id, manifest)
        compose(config, "down", "--volumes", "--remove-orphans")
        path.unlink()


def start(run_id: str, manifest: dict, hooks: bool = True) -> dict:
    """Fresh, project-local volumes keep the genesis hook mode and logical clock consistent."""
    remove(run_id, manifest)
    started = time.monotonic()
    with lock("allocate-network"):
        config = allocate(run_id, manifest)
        peer_manifest = {**manifest, "prefix": {"default": config[PREFIX]}}
        peers = manifest_check.expected_peers_from_manifest(peer_manifest)
        path = RUN / f"{run_id}.env"
        with path.open("x", encoding="ascii") as stream:
            for key, value in config.items():
                print(f"{key}={value}", file=stream)
        try:
            compose(
                config, "up", "-d", "--wait", "--wait-timeout", "600", "--no-build", "--pull", "never",
                model=isolated_model(manifest),
                WWAA_PEERS=json.dumps(peers, separators=(",", ":")),
                WWAA_DEMO_HOOKS=str(int(hooks)),
                WWAA_HOOKS_TOKEN=secrets.token_urlsafe(32) if hooks else "",
            )
        except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
            remove(run_id, manifest)
            raise
    print(f"Stack ready in {time.monotonic() - started:.2f} s ({config[PROJECT]})", flush=True)
    for page in manifest["published_ports"]:
        print(f"  http://{page['alias']}:{config[page['env']]}", flush=True)
    return config


def retire_source(config: dict) -> None:
    """Confirm the source exited on delivery, then close the old app and signer."""
    def state(name: str) -> str:
        return subprocess.check_output([
            "docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}",
            config[PROJECT] + "-" + name + "-1",
        ], text=True).strip()

    deadline = time.monotonic() + 45
    while state("sam-node") != "exited 0":
        if time.monotonic() > deadline:
            raise RuntimeError("outgoing node did not exit cleanly after delivering the bundle")
        time.sleep(1)
    compose(config, "stop", "wwaaa-client-app", "sam-signer")
    for name in ("sam-node", "sam-signer", "wwaaa-client-app"):
        if not state(name).startswith("exited "):
            raise RuntimeError(f"{name} is still running, import stopped")
    print("PASS outgoing app, node and signer have all stopped before import", flush=True)


def narrative(config: dict) -> None:
    started = time.monotonic()
    compose(config, "exec", "-T", "scenario-runner", "python", "-m", "scenarios.narrative",
            "act1", "--report", "/tmp/act1-report.json")
    print(f"Act 1 story on the ready stack: {time.monotonic() - started:.2f} s", flush=True)


def check(config: dict, tool: str) -> None:
    subprocess.run([sys.executable, f"tools/{tool}.py"], cwd=ROOT, env=environment(config), check=True)


def deferred(result: Result, manifest: dict) -> bool:
    """Only a complete network matrix held open by the specific later stubs may be deferred."""
    stubs = {name for name, service in manifest["services"].items() if service.get("stub_reason")}
    return (
        result.name == "hooks.enabled-network"
        and result.status == NOT_RUN
        and bool(stubs)
        and stubs <= {"redteam-actor", "watchtower", "nomad-verify2"}
        and result.detail == "; ".join(stub_reasons(manifest, manifest["services"]))
    )


def probes(config: dict, manifest: dict, hooks: bool) -> list[Result]:
    """Run the existing probes with their project guard and the actual loopback bindings."""
    scoped = {**manifest, "project": config[PROJECT]}
    opts = StackProbeOptions(environment=config, snapshots=load_snapshots(), seed_approval=hooks)
    selected = [
        probe for probe in selected_probes(set(), "", False)
        if (probe.name != "hooks.disabled") == hooks
    ]
    access = DockerAccess(config[PROJECT])
    results = []
    for probe in selected:
        result, = run_probes(access, scoped, opts, [probe])
        print(result.status, result.name, opts.redactor.clean(result.detail), flush=True)
        results.append(result)
    failed = [r.name for r in results if r.status != PASS and not deferred(r, scoped)]
    if not selected or failed:
        raise RuntimeError("incomplete or failed runtime probes: " + ", ".join(failed))
    return results


def test_stack(manifest: dict) -> None:
    """Exercise two different genesis configurations without touching a saved run."""
    results = []
    for hooks in (True, False):
        run_id = "test-" + secrets.token_hex(6)
        print(f"Temporary stack {run_id} (hooks {'enabled' if hooks else 'disabled'})", flush=True)
        with lock("run-" + run_id):
            try:
                config = start(run_id, manifest, hooks)
                if hooks:
                    check(config, "live_acceptance")
                    # Clock and console probes intentionally change the state after this check.
                    check(config, "act1_audit")
                results.extend(probes(config, manifest, hooks))
            finally:
                remove(run_id, manifest)
    print(f"Act 1 acceptance and audit passed. {sum(r.status == PASS for r in results)} runtime probes passed.")
    for result in results:
        if result.status == NOT_RUN:
            print(f"Deferred {result.name} until the later services are implemented.")


def later_acts(config: dict) -> None:
    """Continue only after the first booking and offline replay have passed."""
    for phase in ("act2", "exit", "download", "resume", "act4"):
        if phase == "resume":
            retire_source(config)
        started = time.monotonic()
        compose(config, "exec", "-T", "scenario-runner", "python", "-m", "scenarios.narrative",
                phase, "--report", f"/tmp/{phase}-report.json")
        print(f"{phase} took {time.monotonic() - started:.2f} s", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", default="demo",
                        choices=("story", "story-audit", "demo", "demo-web", "demo-down", "demo-act1", "audit", "test-stack"))
    parser.add_argument("--run-id", default=os.environ.get("RUN_ID"))
    args = parser.parse_args(argv)
    story = args.action in {"story", "story-audit"}
    run_id = args.run_id if args.run_id is not None else ("story" if story else "demo")
    if not re.fullmatch("[a-z][a-z0-9-]{0,23}", run_id):
        parser.error("RUN_ID must start with a lowercase letter and use up to 24 lowercase letters, digits or -")
    manifest = manifest_check.load_manifest(str(ROOT))
    try:
        if args.action == "test-stack":
            test_stack(manifest)
            return 0
        with lock("run-" + run_id):
            if args.action == "demo-down":
                remove(run_id, manifest)
            else:
                if args.action in {"story", "demo", "demo-web"}:
                    print(f"Isolated run {run_id}. To remove it: make demo-down RUN_ID={run_id}", flush=True)
                    config = start(run_id, manifest)
                else:
                    config = load(run_id, manifest)
                ready = time.monotonic()
                if args.action in {"story", "demo", "demo-act1"}:
                    narrative(config)
                first_act = time.monotonic() - ready
                if args.action in {"story", "demo", "audit"}:
                    check(config, "act1_audit")
                if args.action == "story":
                    resumed = time.monotonic()
                    later_acts(config)
                    elapsed = first_act + time.monotonic() - resumed
                    print(f"Four acts on the ready stack, excluding audits and build time, took {elapsed:.2f} s", flush=True)
                if story:
                    check(config, "story_audit")
    except (RuntimeError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"{args.action} failed: {exc}", file=sys.stderr)
        return 1
    return 0
