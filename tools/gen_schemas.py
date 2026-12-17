#!/usr/bin/env python3
"""Write protocol/schemas from the type registry.

Python 3.9. The export runs inside the existing protocol-test image, which
has no network and a read-only mount. This script writes the files on the
machine that invokes it. ``serialize`` matches ``wwaa_core.types.export.serialize``.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

IMAGE = "wwaa-poc/protocol-test:local"


def serialize(document):
    """Byte-stable JSON. Keep this identical to wwaa_core.types.export.serialize."""
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    return text.encode("ascii")


def repo_root():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(here)


def export_bundle(root):
    protocol = os.path.join(root, "protocol")
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp",
        "-v",
        protocol + ":/work/protocol:ro",
        "-e",
        "PYTHONPATH=/work/protocol",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-w",
        "/work",
        IMAGE,
        "python",
        "-m",
        "wwaa_core.types.export",
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(proc.returncode)
    try:
        return json.loads(proc.stdout.decode("utf-8"))
    except ValueError as exc:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit("export did not return JSON: %s" % exc) from exc


def files_from(bundle):
    out = {}
    for name, document in bundle["wire"].items():
        out[os.path.join("protocol", "schemas", "wire", name)] = serialize(document)
    for name, document in bundle["registry"].items():
        out[os.path.join("protocol", "schemas", "registry", name)] = serialize(document)
    return out


def write_all(root, files):
    for rel, raw in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(raw)


def check_all(root, files):
    mismatches = []
    for rel, raw in sorted(files.items()):
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            mismatches.append(rel + " missing")
            continue
        with open(path, "rb") as handle:
            current = handle.read()
        if current != raw:
            mismatches.append(rel + " differs")
    extras = []
    for folder in ("wire", "registry"):
        directory = os.path.join(root, "protocol", "schemas", folder)
        if not os.path.isdir(directory):
            continue
        for name in os.listdir(directory):
            rel = os.path.join("protocol", "schemas", folder, name)
            if rel not in files:
                extras.append(rel + " unexpected")
    return mismatches + extras


def main():
    parser = argparse.ArgumentParser(description="regenerate or check frozen schemas")
    parser.add_argument("--check", action="store_true", help="fail if committed files differ")
    args = parser.parse_args()
    root = repo_root()
    files = files_from(export_bundle(root))
    if args.check:
        bad = check_all(root, files)
        if bad:
            sys.stderr.write("schema drift:\n")
            for line in bad:
                sys.stderr.write("  " + line + "\n")
            raise SystemExit(1)
        print("contracts-check ok (%d files)" % len(files))
        return
    write_all(root, files)
    print("schemas-update wrote %d files" % len(files))


if __name__ == "__main__":
    main()
