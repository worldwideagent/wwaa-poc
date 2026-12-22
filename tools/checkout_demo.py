"""Run the opt-in OpenStay checkout on a fresh pair of loopback ports.

The UI and owner import separate source trees. The launcher only handles
processes and public browser requests. No keys pass through the browser.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
PAGE = "/stays/closure"
SCHEMA_SHA256 = "522b2fc7b60828004be76cd43f97b1e2a8da67331045c28bbbaa055af3db0e98"


def receipt_validator(directory: str):
    """Use the published draft locally. Reject drift before resolving any schema references."""
    from jsonschema import Draft202012Validator

    raw = (Path(directory) / "conformance" / "receipts" / "receipt.schema.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SCHEMA_SHA256:
        raise ValueError("Receipt schema differs from the pinned v5.6 publication")
    schema = json.loads(raw)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


@contextmanager
def listener(module, sources, token, **options):
    """Pass a bound descriptor, so another local job cannot claim the port."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("WWAA_", "PYTHON"))}
        env.update(
            PYTHONPATH=os.pathsep.join(str(ROOT / src) for src in sources),
            WWAA_CLOSE_FD=str(sock.fileno()), WWAA_CLOSE_TOKEN=token,
            **options,
        )
        if module == "openstay_host":
            env.update(WWAA_UI_BIND=f"127.0.0.1:{port}", WWAA_PUBLIC_ORIGIN=origin)
        child = subprocess.Popen(
            [sys.executable, "-B", "-P", "-m", module], env=env, cwd=ROOT, pass_fds=(sock.fileno(),),
        )
    try:
        yield child, port
    finally:
        if child.poll() is None:
            child.terminate()
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def ready(process, port, path, expected):
    deadline = time.monotonic() + 60
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=5) as client:
        while process.poll() is None and time.monotonic() < deadline:
            try:
                response = client.get(path)
            except httpx.TransportError:
                time.sleep(0.2)
                continue
            if response.status_code != expected:
                raise RuntimeError(f"Unexpected checkout readiness response {response.status_code}")
            return
    raise RuntimeError("Checkout service failed to start")


@contextmanager
def running(directory):
    token = secrets.token_hex(32)
    with ExitStack() as stack:
        owner, port = stack.enter_context(listener(
            "wwaa_services.agent_node.close_service", ["protocol"], token,
            WWAA_CLOSE_DB=str(directory / "owner.sqlite"),
        ))
        ready(owner, port, "/agent/v1/commerce-close/1.0", 401)
        ui, ui_port = stack.enter_context(listener(
            "openstay_host", ["sdk", "apps/openstay_host"], token, WWAA_CLOSE_PORT=str(port),
        ))
        ready(ui, ui_port, PAGE, 200)
        yield f"http://127.0.0.1:{ui_port}", (owner, ui)


def exercise(origin, validator=None):
    """Use only the UI, including its form token and evidence downloads."""
    with httpx.Client(base_url=origin, headers={"Origin": origin}, trust_env=False, timeout=15) as client:
        def page():
            return client.get(PAGE).raise_for_status().text

        def command(action, **fields):
            html = page()
            token = re.search(r'name="csrf_token" value="([^"]+)"', html)
            if not token or f'value="{action}"' not in html:
                raise RuntimeError(f"Missing checkout action {action}")
            response = client.post(PAGE, data={"csrf_token": token[1], "action": action, **fields})
            if response.status_code != 303 or response.headers.get("location") != PAGE:
                raise RuntimeError(f"{action} returned {response.status_code}")

        def evidence(target, disposition, amount):
            links = re.findall(r'href="(/stays/closure/[0-9a-f]{32}/evidence)"', page())
            if not links:
                raise RuntimeError("Missing evidence link")
            item = client.get(links[0]).raise_for_status().json()
            if (item["target"], item["disposition"], item["available"]) != (target, disposition, amount):
                raise RuntimeError("Unexpected checkout decision or available credit")
            if validator is not None:
                for record in item["history"]:
                    for receipt in record["receipts"]:
                        validator.validate(receipt)
            print(f"PASS host {target} {disposition}, {amount} credits available", flush=True)
            return item

        command("PREPARE", target="A")
        first = evidence("A", "PENDING", 2)
        form = {"operation_id": first["operation_id"], "digest": first["intent_digest"]}
        if evidence("A", "PENDING", 2)["operation_id"] != first["operation_id"]:
            raise RuntimeError("Read-only lookup changed the operation")
        command("CLOSE", **form)
        refusal = evidence("A", "FENCED_UNUSED", 10)
        command("EXECUTE", **form)
        if evidence("A", "FENCED_UNUSED", 10)["history"] != refusal["history"]:
            raise RuntimeError("Delayed delivery changed the original refusal")
        command("PREPARE", target="B", operation_id=first["operation_id"],
                previous_generation=str(first["generation"]), confirm_need="true")
        second = evidence("B", "PENDING", 2)
        form = {"operation_id": second["operation_id"], "digest": second["intent_digest"]}
        command("EXECUTE", **form)
        paid = evidence("B", "EFFECT_FINAL", 2)
        command("REVERSE", **form)
        reversed_stay = evidence("B", "EFFECT_REVERSED", 8)
        if reversed_stay["history"][:-1] != paid["history"]:
            raise RuntimeError("Remedy did not preserve the original decision")


def main():
    def stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    if sys.argv[1:] == ["--check"]:
        directory = os.environ.get("WWAA_SPEC_DIR")
        validator = receipt_validator(directory) if directory else None
        with tempfile.TemporaryDirectory() as tmp, running(Path(tmp)) as (origin, _):
            exercise(origin, validator)
        if validator is not None:
            print("PASS owner receipts match the pinned v5.6 schema")
        return
    if sys.argv[1:]:
        raise SystemExit("usage: checkout_demo.py [--check]")
    (ROOT / "run").mkdir(exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="checkout-", dir=ROOT / "run"))
    with running(directory) as (origin, children):
        print(f"Open {origin}{PAGE}\nPrivate test data in {directory}\nPress Ctrl+C to stop.", flush=True)
        while all(child.poll() is None for child in children):
            time.sleep(0.5)
        raise RuntimeError("A checkout process exited")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
