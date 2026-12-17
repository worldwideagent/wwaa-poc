"""Stand-in process for every service that does not exist yet.

It binds the addresses in WWAA_LISTEN, answers GET /healthz, writes stand-in
key files when asked, and can assemble a secret-free genesis catalogue.

This is not the Local Agent API and not a signer. The files under the key
directory are markers so the topology smoke can see per-holder generation.
They are not SLH-DSA, FrodoKEM, or any other key. The isolated-signer idea
(a socket, a peer uid, no network) follows the public draft's separation
of the signing process from the networked process (pp. 330, 366). The socket
paths and the peer-uid check are PoC rulings, not spec text.
"""
import json
import os
import signal
import socket
import struct
import sys
import threading

SECRET_MARKER = "stand-in-secret"
PUBLIC_NAME = "stand-in-public.txt"
PUBLIC_CANDIDATES = ("public_keys.json", "cold_public_keys.json", PUBLIC_NAME)
SECRET_NAME = "stand-in-secret.txt"
_STOP = threading.Event()


def peer_cred(conn):
    """Return (pid, uid, gid) from SO_PEERCRED.

    Across containers the pid arrives as 0, so callers must not use it.
    """
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    return struct.unpack("3i", raw)


def peer_verdict(peer_uid, allowed_uid):
    """Allow only the configured peer uid. A missing allow-list denies."""
    if allowed_uid is None:
        return "deny"
    if int(peer_uid) == int(allowed_uid):
        return "allow"
    return "deny"


def handle_client(conn, allowed_uid):
    """Answer one socket client: ping, or a peer-uid verdict."""
    try:
        conn.settimeout(2)
        data = b""
        while b"\n" not in data and len(data) < 64:
            chunk = conn.recv(64)
            if not chunk:
                break
            data += chunk
        line = data.split(b"\n", 1)[0]
        if line == b"ping":
            conn.sendall(b"pong\n")
            return
        if line == b"peer":
            _pid, uid, _gid = peer_cred(conn)
            word = peer_verdict(uid, allowed_uid)
            conn.sendall(("%s %s\n" % (word, uid)).encode("ascii"))
            return
        conn.sendall(b"deny\n")
    except OSError:
        return
    finally:
        conn.close()


def _write_exact(path, text, mode):
    if os.path.exists(path):
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, mode)


def write_standins(service, uid):
    """Create this holder's stand-in files once. Later starts leave them."""
    keys = os.environ.get("WWAA_KEYS_DIR")
    pub = os.environ.get("WWAA_PUB_DIR")
    if keys:
        _write_exact(
            os.path.join(keys, SECRET_NAME),
            "%s\nservice=%s\nuid=%s\n" % (SECRET_MARKER, service, uid),
            0o600,
        )
    if pub and service != "redteam-actor":
        # redteam-actor is optional in deploy/seed/seed.v1.json; leaving its
        # public directory empty while on the stub lets real bootstrap skip it
        # cleanly instead of failing on a stand-in text file.
        _write_exact(
            os.path.join(pub, PUBLIC_NAME),
            "stand-in-public\nservice=%s\nuid=%s\n" % (service, uid),
            0o644,
        )
    token_file = os.environ.get("WWAA_APP_TOKEN_FILE")
    if token_file and service.endswith("-node"):
        runtime = os.environ.get("WWAA_RUNTIME", service)
        _write_exact(
            token_file,
            "stub-token-%s\n" % runtime,
            0o640,
        )


def parse_listen(spec):
    """Parse WWAA_LISTEN into ('tcp', host, port) or ('unix', path) items."""
    items = []
    for part in spec.split(","):
        if not part:
            continue
        if part.startswith("unix:"):
            path = part[5:]
            if not path.startswith("/") or ".." in path.split("/"):
                raise ValueError("bad socket path %r" % (path,))
            items.append(("unix", path))
        elif part.startswith("tcp:"):
            host, port_text = part[4:].rsplit(":", 1)
            if host in ("0.0.0.0", "::", ""):
                raise ValueError("refusing wildcard bind")
            items.append(("tcp", host, int(port_text)))
        else:
            raise ValueError("bad listen item %r" % (part,))
    if not items:
        raise ValueError("WWAA_LISTEN is empty")
    return items


def _accept_loop(server, handler):
    server.settimeout(1)
    while not _STOP.is_set():
        try:
            conn, _addr = server.accept()
        except socket.timeout:
            continue
        handler(conn)
    server.close()


def _open_tcp(host, port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(16)
    return server


def _open_unix(path):
    directory = os.path.dirname(path)
    if not os.path.isdir(directory):
        raise OSError("socket directory missing: %s" % directory)
    if os.path.lexists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    os.chmod(path, 0o660)
    server.listen(16)
    return server


def _discard_request(conn):
    """Read and ignore one request. A departed client is not an error."""
    try:
        conn.recv(1024)
    except OSError:
        return


def _http_handler(body):
    def handler(conn):
        try:
            conn.settimeout(2)
            _discard_request(conn)
            head = (
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
            )
            conn.sendall(head.encode("ascii") + body)
        except OSError:
            return
        finally:
            conn.close()

    return handler


def _unix_handler(allowed_uid):
    def handler(conn):
        handle_client(conn, allowed_uid)

    return handler


def serve():
    service = os.environ["WWAA_SERVICE"]
    uid = os.environ.get("WWAA_UID", str(os.geteuid()))
    allowed = os.environ.get("WWAA_PEER_UID")
    allowed_uid = int(allowed) if allowed else None
    write_standins(service, uid)
    items = parse_listen(os.environ["WWAA_LISTEN"])
    body = json.dumps({"ok": True, "service": service}).encode("utf-8")
    # Bind in the main thread so a bad address fails before "ready".
    opened = []
    for item in items:
        if item[0] == "tcp":
            opened.append((_open_tcp(item[1], item[2]), _http_handler(body)))
        else:
            opened.append((_open_unix(item[1]), _unix_handler(allowed_uid)))
    threads = []
    for server, handler in opened:
        thread = threading.Thread(target=_accept_loop, args=(server, handler))
        thread.daemon = True
        thread.start()
        threads.append(thread)
    print("ready %s" % service, flush=True)
    while not _STOP.is_set():
        _STOP.wait(1)
        for thread in threads:
            if not thread.is_alive():
                raise SystemExit("listener exited")


def assemble_genesis(publics):
    """Build the stand-in genesis document from public-file texts.

    Rejects a public text that contains the secret marker or a secret_key field.
    The result is a catalogue, not a block and not a signature.
    """
    clean = {}
    for name in sorted(publics):
        text = publics[name]
        if SECRET_MARKER in text or '"secret_key"' in text:
            raise ValueError("public file %s contains secret material" % name)
        clean[name] = text
    body = {
        "kind": "stand-in-genesis",
        "note": (
            "Catalogue of per-holder public key files (real and stand-in) for the "
            "topology smoke. Not a ledger genesis and not signatures."
        ),
        "publics": clean,
    }
    return json.dumps(body, indent=2, sort_keys=True) + "\n"


def _read_public_from_dir(path):
    """Read the holder's public key export (real JSON or stand-in marker)."""
    for candidate in PUBLIC_CANDIDATES:
        full = os.path.join(path, candidate)
        if os.path.isfile(full):
            with open(full, "r", encoding="utf-8") as handle:
                return handle.read()
    raise FileNotFoundError("no public file in %s (checked %s)" % (path, ", ".join(PUBLIC_CANDIDATES)))


def bootstrap():
    """Read every holder's public file and write genesis.json once."""
    dirs = [part for part in os.environ["WWAA_PUB_DIRS"].split(",") if part]
    publics = {}
    for path in dirs:
        name = os.path.basename(path.rstrip("/"))
        publics[name] = _read_public_from_dir(path)
    encoded = assemble_genesis(publics)
    dest_dir = os.environ.get("WWAA_GENESIS_DIR", "/etc/wwaa/genesis")
    dest = os.path.join(dest_dir, "genesis.json")
    if os.path.exists(dest):
        with open(dest, "r", encoding="utf-8") as handle:
            existing = handle.read()
        if existing != encoded:
            raise SystemExit("genesis mismatch")
        print("genesis-ok %d unchanged" % len(publics), flush=True)
        return
    temporary = dest + ".tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, encoded.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(temporary, 0o644)
    os.rename(temporary, dest)
    print("genesis-ok %d" % len(publics), flush=True)


def _stop(_signum, _frame):
    _STOP.set()


def main(argv):
    command = argv[1] if len(argv) > 1 else "serve"
    if command == "serve":
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        serve()
    elif command == "bootstrap":
        bootstrap()
    else:
        raise SystemExit("unknown stub command %s" % command)


if __name__ == "__main__":
    main(sys.argv)
