"""Asyncio TCP relay used by the edge proxy, the lan hop and the ollama gateway.

One listening socket per bind address. Each accepted connection is copied to
and from exactly one backend. There is no HTTP parsing and no project code.

A shared publishing bridge would give every UI a default route off the
machine. One relay on the only non-internal network is the PoC's fix for
that (the deployment notes call this out as a Docker Desktop constraint).
It is not part of the public specification.
"""
import asyncio
import os
import sys


def split_host_port(text):
    """Split host:port. The host may be a dotted IPv4 address."""
    host, port_text = text.rsplit(":", 1)
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ValueError("port out of range in %r" % (text,))
    if not host or host == "0.0.0.0":
        raise ValueError("refusing wildcard bind in %r" % (text,))
    return host, port


def parse_routes(spec):
    """Parse WWAA_ROUTES: 'bindHost:port=backendHost:port' separated by ';'."""
    routes = []
    for part in spec.split(";"):
        if not part:
            continue
        if "=" not in part:
            raise ValueError("route missing '=': %r" % (part,))
        left, right = part.split("=", 1)
        routes.append((split_host_port(left), split_host_port(right)))
    if not routes:
        raise ValueError("WWAA_ROUTES is empty")
    binds = [bind for bind, _backend in routes]
    if len(binds) != len(set(binds)):
        raise ValueError("duplicate bind in WWAA_ROUTES")
    return routes


async def _pipe(source, dest):
    try:
        while True:
            chunk = await source.read(65536)
            if not chunk:
                break
            dest.write(chunk)
            await dest.drain()
    except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
        return
    finally:
        dest.close()


def _accept(backend):
    async def handler(reader, writer):
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(backend[0], backend[1]),
                timeout=5,
            )
        except (OSError, asyncio.TimeoutError):
            writer.close()
            return
        left = asyncio.ensure_future(_pipe(reader, remote_writer))
        right = asyncio.ensure_future(_pipe(remote_reader, writer))
        _done, pending = await asyncio.wait(
            {left, right}, return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        for task in pending:
            try:
                await task
            except asyncio.CancelledError:
                continue

    return handler


async def serve(routes, started=None):
    """Listen on every route until cancelled. `started` is set once binds succeed."""
    servers = []
    for bind, backend in routes:
        server = await asyncio.start_server(_accept(backend), bind[0], bind[1])
        servers.append(server)
    if started is not None:
        started.set()
    try:
        await asyncio.gather(*(server.serve_forever() for server in servers))
    finally:
        for server in servers:
            server.close()


def main():
    routes = parse_routes(os.environ.get("WWAA_ROUTES", ""))
    asyncio.run(serve(routes))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as exc:
        print("relay: %s" % exc, file=sys.stderr)
        sys.exit(1)
