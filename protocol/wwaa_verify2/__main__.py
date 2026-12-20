"""Single-operation, networkless verifier. Reads a public trust directory per request."""

from __future__ import annotations

import os
import socket
import stat
import struct
from pathlib import Path

from .bundle import verify_bundle
from .jcs import DEFAULT_MAX_BYTES, canonicalize, verify_canonical
from .wire import Refused, require, validate

SOCKET = Path("/run/wwaa-verify2/verify2.sock")
GENESIS = Path("/etc/wwaa/genesis/genesis.json")
NODE_UID = 10002
REQUEST_LIMIT = 256 * 1024


def _read(conn, size):
    data = bytearray()
    while len(data) < size:
        part = conn.recv(min(65536, size - len(data)))
        if not part:
            raise Refused("EXTENSION_MISSING")
        data.extend(part)
    return bytes(data)


def _frame(conn, header, limit):
    size = int.from_bytes(header, "big")
    require(0 < size <= limit)
    return verify_canonical(_read(conn, size), max_bytes=limit)


def _respond(conn, req_id, code, report=None):
    response = canonicalize(validate("verify.response", {
        "schema": "wwaa-poc/verify.response/1",
        "req_id": req_id,
        "result": "REFUSED" if code else "VERIFIED",
        "code": code,
        "report": report,
    }))
    conn.sendall(len(response).to_bytes(4, "big") + response)


def _handle(conn, uid, genesis_path):
    req_id = "invalid"
    try:
        header = _read(conn, 4)
        # Existing topology probes have no access to any bundle or trust data.
        if header in {b"ping", b"peer"} and _read(conn, 1) == b"\n":
            verdict = "allow" if uid == NODE_UID else "deny"
            conn.sendall(b"pong\n" if header == b"ping" else f"{verdict} {uid}\n".encode("ascii"))
            return
        require(uid == NODE_UID, "GRANT_RESTRICTED")
        request = validate("verify.request", _frame(conn, header, REQUEST_LIMIT))
        req_id = request["req_id"]
        bundle = _frame(conn, _read(conn, 4), DEFAULT_MAX_BYTES)
        require(type(bundle) is dict and bundle.get("manifest") == request["manifest"],
                "PAYLOAD_DIGEST_MISMATCH")
        genesis = verify_canonical(genesis_path.read_bytes())
        report = verify_bundle(bundle, genesis)
    except Refused as exc:
        _respond(conn, req_id, str(exc))
    except (TypeError, ValueError, RecursionError):
        _respond(conn, req_id, "UNTYPED_PROPOSAL")
    except OSError:
        _respond(conn, req_id, "VERIFICATION_UNAVAILABLE")
    else:
        _respond(conn, req_id, None, report)


def serve():
    if not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("Linux peer credentials are required")
    os.umask(0o117)
    if SOCKET.exists():
        if not stat.S_ISSOCK(SOCKET.lstat().st_mode):
            raise RuntimeError("unexpected file at verifier socket path")
        SOCKET.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(SOCKET))
        SOCKET.chmod(0o660)
        listener.listen(4)
        while True:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(10)
                try:
                    cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
                    uid = struct.unpack("iII", cred)[1]
                    _handle(conn, uid, GENESIS)
                except (OSError, struct.error):
                    # A disconnected requester cannot terminate the verifier.
                    continue


if __name__ == "__main__":
    serve()
