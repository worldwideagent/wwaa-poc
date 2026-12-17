"""One-shot that sets ownership on named volumes and exits.

Fresh Docker volumes are root-owned. A non-root service with every capability
dropped cannot chown them, and one shared stub image cannot copy up a
different uid per service. This process is the measured fallback: uid 0, no
network, CAP_CHOWN and CAP_FOWNER only, and it never reads file contents.

Socket volumes are not mounted here. Those are tmpfs volumes created with
uid, gid and mode options.
"""
import os
import re
import sys

_NAME = re.compile(r"^[a-z0-9-]+$")


def parse_chown(spec):
    """Parse WWAA_CHOWN 'name:uid:gid:mode' items into tuples.

    mode is an octal string such as 0700. The name is a volume name, never a path.
    """
    items = []
    for part in spec.split(","):
        if not part:
            continue
        name, uid_text, gid_text, mode_text = part.split(":")
        if not _NAME.fullmatch(name):
            raise ValueError("bad volume name %r" % (name,))
        if len(mode_text) != 4 or any(ch not in "01234567" for ch in mode_text):
            raise ValueError("bad mode %r" % (mode_text,))
        items.append((name, int(uid_text), int(gid_text), int(mode_text, 8)))
    if not items:
        raise ValueError("WWAA_CHOWN is empty")
    return items


def apply_chown(items, root="/mnt"):
    """Chown each /mnt/<name> mount. Idempotent: a second run sets the same ids."""
    for name, uid, gid, mode in items:
        path = os.path.join(root, name)
        os.chown(path, uid, gid)
        os.chmod(path, mode)
        st = os.stat(path)
        if st.st_uid != uid or st.st_gid != gid or (st.st_mode & 0o7777) != mode:
            raise OSError("ownership did not stick on %s" % name)


def main():
    items = parse_chown(os.environ.get("WWAA_CHOWN", ""))
    apply_chown(items)
    print("chowned %d" % len(items), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        print("vol-init: %s" % exc, file=sys.stderr)
        sys.exit(1)
