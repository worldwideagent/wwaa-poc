"""Real inspector process startup, HTTP probes, clean shutdown, and startup failures."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import uvicorn
from conftest import GenesisPair
from wwaa_services.ledger_node.core import InProcessLedger


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _wait_for_health(url: str, process: subprocess.Popen[str] | None = None) -> httpx.Response:
    deadline = time.monotonic() + 15.0
    last_error = "not attempted"
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            stdout, stderr = process.communicate()
            raise AssertionError(
                f"inspector exited before readiness ({process.returncode})\nstdout:\n{stdout}\nstderr:\n{stderr}"
            )
        try:
            response = httpx.get(url, timeout=0.25)
            if response.status_code == 200:
                return response
            last_error = f"HTTP {response.status_code}: {response.text[:200]}"
        except httpx.HTTPError as exc:
            last_error = type(exc).__name__
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {url}: {last_error}")


@pytest.fixture
def sequencer_http(live_ledger: InProcessLedger) -> Iterator[str]:
    port = _free_port()
    config = uvicorn.Config(
        live_ledger.sequencer_app,
        "127.0.0.1",
        port,
        access_log=False,
        log_level="warning",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    try:
        _wait_for_health(f"{base_url}/healthz")
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive(), "sequencer HTTP server did not stop"


def _deployment_environment(bind: str, ledger_url: str, public_origin: str) -> dict[str, str]:
    environment = dict(os.environ)
    environment.update(
        {
            "HOME": "/tmp",
            "PYTHONDONTWRITEBYTECODE": "1",
            "SQLITE_TMPDIR": "/tmp",
            "WWAA_UI_BIND": bind,
            "WWAA_LEDGER_URL": ledger_url,
            "WWAA_PUBLIC_ORIGIN": public_origin,
        }
    )
    return environment


def test_real_entrypoint_serves_http_and_exits_cleanly(
    live_ledger: InProcessLedger,
    sequencer_http: str,
) -> None:
    port = _free_port()
    public_origin = f"http://127.0.0.1:{port}"
    command = [
        sys.executable,
        "-m",
        "wwaa_services.inspector",
        "--genesis-path",
        str(live_ledger.base_dir / "genesis" / "genesis.json"),
    ]
    for node_id in live_ledger.genesis.peers.nodes:
        command.extend(["--node-url", f"{node_id}={sequencer_http}"])
    process = subprocess.Popen(
        command,
        env=_deployment_environment(f"127.0.0.1:{port}", sequencer_http, public_origin),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        health = _wait_for_health(f"{public_origin}/healthz", process)
        assert health.json()["status"] == "ok"
        page = httpx.get(f"{public_origin}/", timeout=2)
        assert page.status_code == 200, page.text
        assert live_ledger.genesis.digest_text in page.text
        refused = httpx.post(f"{public_origin}/blocks/0", timeout=2)
        assert refused.status_code == 405
        assert refused.headers["content-type"].startswith("application/problem+json")
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5)
            raise AssertionError(f"inspector did not terminate\nstdout:\n{stdout}\nstderr:\n{stderr}") from None
    assert process.returncode == 0, f"stdout:\n{stdout}\nstderr:\n{stderr}"
    assert "Traceback" not in stdout
    assert "Traceback" not in stderr
    assert '"event":"http.request"' in stdout


@pytest.mark.parametrize("unreadable", [False, True])
def test_entrypoint_genesis_failures_are_single_line_and_nonzero(
    genesis_pair: GenesisPair,
    tmp_path: Path,
    unreadable: bool,
) -> None:
    genesis_path = tmp_path / "genesis.json"
    if unreadable:
        genesis_path.write_bytes(genesis_pair.test.canonical_bytes)
        genesis_path.chmod(0)
    else:
        genesis_path = tmp_path / "missing-genesis.json"
    port = _free_port()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "wwaa_services.inspector",
            "--genesis-path",
            str(genesis_path),
        ],
        env=_deployment_environment(
            f"127.0.0.1:{port}",
            "http://127.0.0.1:9",
            f"http://127.0.0.1:{port}",
        ),
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    output = result.stdout + result.stderr
    output_lines = output.strip().splitlines()
    assert result.returncode != 0
    assert len(output_lines) == 1, output
    assert output_lines[0].startswith("inspector startup failed:")
    assert "Traceback" not in output
