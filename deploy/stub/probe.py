"""In-container probes for health checks and the topology smoke.

The edge image and the stub image both carry this file. It uses only the
standard library so a read-only, capability-dropped container can run it.
"""
import os
import socket
import sys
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


def cmd_http(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            body = response.read(400)
    except OSError as exc:
        print("http-fail", type(exc).__name__)
        return
    sys.stdout.buffer.write(b"http-ok " + body + b"\n")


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
        cmd_http(argv[2])
    elif command == "peer":
        cmd_peer(argv[2])
    elif command == "write":
        cmd_write(argv[2])
    elif command == "stat":
        cmd_stat(argv[2])
    elif command == "read":
        cmd_read(argv[2])
    else:
        raise SystemExit("unknown probe %s" % command)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except OSError as exc:
        raise SystemExit("probe failed: %s" % exc) from exc
