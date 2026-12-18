"""In-container probes for health checks and the topology smoke.

The edge image and the stub image both carry this file. It uses only the
standard library so a read-only, capability-dropped container can run it.
"""
import hashlib
import json
import os
import socket
import sys
import urllib.error
import urllib.request


def _split_host_port(text):
    host, port_text = text.rsplit(":", 1)
    return host, int(port_text)


def health_checks(spec):
    """Return the WWAA_HEALTH entries. Empty spec is a configuration error."""
    parts = [part for part in spec.split(",") if part]
    if not parts:
        raise ValueError("WWAA_HEALTH is empty")
    return parts


def check_one(item):
    """Succeed or raise if one health target does not answer."""
    if item.startswith("unix:"):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(2)
        try:
            client.connect(item[5:])
            client.sendall(b"ping\n")
            data = client.recv(16)
        finally:
            client.close()
        if data.strip() != b"pong":
            raise OSError("unix health reply %r" % (data,))
        return
    if item.startswith("tcp://"):
        host, port = _split_host_port(item[6:])
        client = socket.create_connection((host, port), 2)
        client.close()
        return
    if item.startswith("http://"):
        with urllib.request.urlopen(item, timeout=2) as response:
            if response.status != 200:
                raise OSError("http status %s" % response.status)
        return
    raise ValueError("unknown health item %r" % (item,))


def cmd_health():
    for item in health_checks(os.environ.get("WWAA_HEALTH", "")):
        check_one(item)


def cmd_egress():
    """Print whether 1.1.1.1:443 connected. Exit 0 either way; the caller decides."""
    try:
        client = socket.create_connection(("1.1.1.1", 443), 2)
        client.close()
    except OSError as exc:
        print("connect-fail", exc.errno if exc.errno is not None else type(exc).__name__)
        return
    print("connect-ok")


def cmd_dns(name):
    try:
        infos = socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        print("dns-fail", exc.errno if exc.errno is not None else type(exc).__name__)
        return
    addrs = sorted({item[4][0] for item in infos})
    print("dns-ok", ",".join(addrs))


def cmd_tcp(host, port_text):
    try:
        client = socket.create_connection((host, int(port_text)), 2)
        client.close()
    except OSError as exc:
        print("tcp-fail", exc.errno if exc.errno is not None else type(exc).__name__)
        return
    print("tcp-ok")


def cmd_http(url, host_header=None):
    headers = {"Host": host_header} if host_header else {}
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            body = response.read(262144)
    except OSError as exc:
        print("http-fail", type(exc).__name__, getattr(exc, "code", ""))
        return
    sys.stdout.buffer.write(b"http-ok " + body + b"\n")


def cmd_http_status(url, bearer_file=None):
    """Send GET to url with optional bearer token read locally from bearer_file; print JSON status."""
    headers = {}
    if bearer_file:
        with open(bearer_file, "r", encoding="utf-8") as handle:
            token = handle.read().strip()
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            body = response.read(4096).decode("utf-8", "replace")
            print(json.dumps({"status": response.status, "body": body}, sort_keys=True))
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", "replace")
        print(json.dumps({"status": exc.code, "body": body}, sort_keys=True))
    except OSError as exc:
        print(json.dumps({"error": type(exc).__name__, "errno": exc.errno}, sort_keys=True))


def cmd_token_digest(path):
    """Print length and SHA-256 hex digest of a token file without ever printing its contents."""
    with open(path, "r", encoding="utf-8") as handle:
        token = handle.read().strip()
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    print(json.dumps({"len": len(token), "sha256": digest}, sort_keys=True))


def cmd_peer(path):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(2)
    client.connect(path)
    client.sendall(b"peer\n")
    data = client.recv(64)
    client.close()
    print(data.decode("ascii", "replace").strip())


def cmd_write(path):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        print("write-fail", exc.errno)
        return
    os.close(fd)
    print("write-ok")


def cmd_stat(path):
    st = os.stat(path)
    print(st.st_uid, st.st_gid, oct(st.st_mode & 0o7777))


def cmd_read(path):
    with open(path, "r", encoding="utf-8") as handle:
        sys.stdout.write(handle.read())


def _recv_exact(sock, nbytes):
    chunks = []
    remaining = nbytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise OSError("unexpected EOF from unix socket")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _signer_op(path, account_id, op_name):
    """Send one canonical signer request frame to a real isolated_signer or cold_device socket."""
    req = {
        "account_id": account_id,
        "evidence": {
            "approval_digest": None,
            "mandate_chain": [],
            "policy_head_digest": None,
        },
        "kem_ciphertext": None,
        "m": None,
        "req_id": "req-topo-smoke",
        "schema": "wwaa-poc/signer.request/1",
        "type": op_name,
        "v": 1,
    }
    body = json.dumps(req, separators=(",", ":"), sort_keys=True).encode("utf-8")
    frame = len(body).to_bytes(4, "big") + body
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5)
    try:
        client.connect(path)
        try:
            client.sendall(frame)
        except BrokenPipeError:
            # Daemon may refuse on SO_PEERCRED before reading the full frame.
            early_refusal = True
            _ = early_refusal
        header = _recv_exact(client, 4)
        declared = int.from_bytes(header, "big")
        if declared == 0 or declared > 262144:
            raise OSError("bad response frame length %d" % declared)
        reply = _recv_exact(client, declared)
    finally:
        client.close()
    print(reply.decode("utf-8", "replace"))


def cmd_signer_ping(path, account_id):
    """Send one canonical GET_PUBLIC frame to a real isolated_signer or cold_device socket."""
    _signer_op(path, account_id, "GET_PUBLIC")


def cmd_signer_stats(path, account_id):
    """Send one canonical GET_STATS frame to a real isolated_signer or cold_device socket."""
    _signer_op(path, account_id, "GET_STATS")


def cmd_netifs():
    """Print JSON summary of network interfaces and IPv4 routes.

    On Docker Desktop's Linux kernel, even a `network_mode: none` namespace
    contains built-in DOWN fallback tunnel devices (tunl0, gre0, sit0, ...)
    plus the `bonding_masters` sysfs file. Reporting `up` (IFF_UP), `eth`
    (eth*/veth*/en*), `routes` (/proc/net/route data rows) and `all` lets
    callers prove only loopback is active and no container veth exists.
    """
    all_ifs = []
    up_ifs = []
    eth_ifs = []
    net_dir = "/sys/class/net"
    for name in sorted(os.listdir(net_dir)):
        entry = os.path.join(net_dir, name)
        if not os.path.isdir(entry):
            continue
        all_ifs.append(name)
        flags_path = os.path.join(entry, "flags")
        try:
            with open(flags_path, "r", encoding="utf-8") as handle:
                flags = int(handle.read().strip(), 16)
        except OSError:
            flags = 0
        if flags & 0x1:
            up_ifs.append(name)
        if name.startswith(("eth", "veth", "en")):
            eth_ifs.append(name)
    routes = 0
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as handle:
            lines = [line.strip() for line in handle.readlines()[1:] if line.strip()]
            routes = len(lines)
    except OSError:
        routes = -1
    print(json.dumps({"all": all_ifs, "eth": eth_ifs, "routes": routes, "up": up_ifs}, sort_keys=True))


def cmd_ls(path):
    """Print JSON list of {name, size, mode} for entries in path."""
    entries = []
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        st = os.lstat(full)
        entries.append({"name": name, "size": st.st_size, "mode": oct(st.st_mode & 0o7777)})
    print(json.dumps(entries))


def main(argv):
    command = argv[1] if len(argv) > 1 else "health"
    if command == "health":
        cmd_health()
    elif command == "egress":
        cmd_egress()
    elif command == "dns":
        cmd_dns(argv[2])
    elif command == "tcp":
        cmd_tcp(argv[2], argv[3])
    elif command == "http":
        cmd_http(argv[2], argv[3] if len(argv) > 3 else None)
    elif command == "http-status":
        cmd_http_status(argv[2], argv[3] if len(argv) > 3 else None)
    elif command == "token-digest":
        cmd_token_digest(argv[2])
    elif command == "peer":
        cmd_peer(argv[2])
    elif command == "write":
        cmd_write(argv[2])
    elif command == "stat":
        cmd_stat(argv[2])
    elif command == "read":
        cmd_read(argv[2])
    elif command == "signer-ping":
        cmd_signer_ping(argv[2], argv[3])
    elif command == "signer-stats":
        cmd_signer_stats(argv[2], argv[3])
    elif command == "netifs":
        cmd_netifs()
    elif command == "ls":
        cmd_ls(argv[2])
    else:
        raise SystemExit("unknown probe %s" % command)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except OSError as exc:
        raise SystemExit("probe failed: %s" % exc) from exc
