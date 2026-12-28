"""Replace the seller after a lost reply. Only the independent store has the decision.

Two private pipes connect trusted processes. These messages are local to the
example. The buyer still sends the same WWAP Accept and Lookup frames.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import wwap_core as core
from preview_store import exchange
from recover import EXAMPLES, exercise, serve

HERE = str(Path(__file__).resolve())


def send(stream, **message):
    stream.write(core.canonical(message) + b"\n")
    stream.flush()


def receive(stream):
    line = stream.readline()
    if not line:
        raise EOFError("Other process stopped")
    message = core.parse(line.rstrip(b"\n"))
    if "error" in message:
        raise core.Refused(message["error"])
    return message


def store(folder, source, sink):
    """Hold one transaction through the decision. A disconnected seller cannot commit half a result."""
    def calculate(quote):
        send(sink, quote=quote)
        return receive(source)["result"]

    try:
        request = receive(source)
        result = exchange(folder, request["verified"], request["at"], calculate)
    except EOFError:
        return
    except core.Refused as error:
        send(sink, error=error.code)
        return
    send(sink, stored=result)  # exchange has committed the effect and exact signed outcome together.


def remote(channels, record, at, calculate):
    """Only the seller verifies buyer frames and signs results. The store decides whether work is needed."""
    source, sink = channels
    try:
        send(sink, verified=record, at=at)
        reply = receive(source)
        if "quote" in reply:
            send(sink, result=calculate(reply["quote"]))
            reply = receive(source)
        return reply["stored"]
    except (OSError, EOFError) as error:
        raise core.Refused("BUSY", "decision store unavailable") from error


def replace_seller(app, folder, wire, *, crash=False):
    """Each seller starts with an empty directory, the public fixture keys and two pipe descriptors."""
    with TemporaryDirectory() as empty, subprocess.Popen(
        [sys.executable, "-B", HERE, "--store"], cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as witness:
        channels = witness.stdout.fileno(), witness.stdin.fileno()
        args = [sys.executable, "-B", HERE, app, "--seller", *map(str, channels)]
        if crash:
            args.append("--crash")
        child = subprocess.run(args, input=wire, stdout=subprocess.PIPE, cwd=empty, pass_fds=channels)
    if witness.returncode:
        raise RuntimeError("decision store stopped unexpectedly")
    if crash:
        if child.returncode != 73 or child.stdout:
            raise RuntimeError("expected loss after commit and before any reply")
    else:
        child.check_returncode()
    return child.stdout


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", nargs="?", choices=EXAMPLES)
    parser.add_argument("--store", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--seller", nargs=2, type=int, help=argparse.SUPPRESS)
    parser.add_argument("--crash", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.store:
        store(Path.cwd(), sys.stdin.buffer, sys.stdout.buffer)
    elif args.seller:
        with os.fdopen(args.seller[0], "rb") as source, os.fdopen(args.seller[1], "wb") as sink:
            frame = serve(args.app, (source, sink), sys.stdin.buffer.read(), crash=args.crash, decide=remote)
            sys.stdout.buffer.write(frame)
    else:
        for name in [args.app] if args.app else EXAMPLES:
            print(json.dumps({"app": name, **exercise(name, deliver=replace_seller)}, indent=2))
