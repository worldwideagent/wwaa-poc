"""Unit tests for the edge TCP relay. Loopback only; no Docker."""
import asyncio
import importlib.util
import os
import socket

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.boundary]

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def load_relay():
    path = os.path.join(ROOT, "deploy", "edge", "relay.py")
    spec = importlib.util.spec_from_file_location("relay", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_parse_routes_splits_bind_and_backend():
    relay = load_relay()
    routes = relay.parse_routes("127.0.0.1:8080=10.0.0.2:8080;127.0.0.1:8081=10.0.0.3:8081")
    assert routes == [
        (("127.0.0.1", 8080), ("10.0.0.2", 8080)),
        (("127.0.0.1", 8081), ("10.0.0.3", 8081)),
    ]


def test_parse_routes_rejects_wildcard_duplicate_and_empty():
    relay = load_relay()
    with pytest.raises(ValueError):
        relay.parse_routes("0.0.0.0:80=127.0.0.1:80")
    with pytest.raises(ValueError):
        relay.parse_routes("127.0.0.1:80=127.0.0.1:81;127.0.0.1:80=127.0.0.1:82")
    with pytest.raises(ValueError):
        relay.parse_routes("")
    with pytest.raises(ValueError):
        relay.parse_routes("127.0.0.1:80")


def test_two_frontends_reach_one_backend():
    """Both published fronts copy bytes to the same backend. No sleep."""
    relay = load_relay()

    def reserve():
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    async def scenario():
        backend_port, front_a, front_b = reserve(), reserve(), reserve()
        seen = []

        async def echo(reader, writer):
            data = await reader.read(1024)
            seen.append(data)
            writer.write(b"echo:" + data)
            await writer.drain()
            writer.close()

        backend = await asyncio.start_server(echo, "127.0.0.1", backend_port)
        started = asyncio.Event()
        routes = [
            (("127.0.0.1", front_a), ("127.0.0.1", backend_port)),
            (("127.0.0.1", front_b), ("127.0.0.1", backend_port)),
        ]
        task = asyncio.ensure_future(relay.serve(routes, started))
        await asyncio.wait_for(started.wait(), 5)

        async def once(port, payload):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(payload)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(100), 5)
            writer.close()
            return data

        left, right = await asyncio.gather(once(front_a, b"one"), once(front_b, b"two"))
        task.cancel()
        cancelled = False
        try:
            await task
        except asyncio.CancelledError:
            cancelled = True
        backend.close()
        await backend.wait_closed()
        return left, right, seen, cancelled

    left, right, seen, cancelled = asyncio.run(scenario())
    assert cancelled
    assert left == b"echo:one"
    assert right == b"echo:two"
    assert sorted(seen) == [b"one", b"two"]
