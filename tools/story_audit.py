"""Read a quiet three-booking stack, then replay its ledger offline."""

from __future__ import annotations

import os
import subprocess
import sys
import time

if __package__:
    from . import act1_audit
else:
    import act1_audit


def main():
    started = time.monotonic()
    try:
        evidence = act1_audit.snapshot(os.environ.get("WWAA_RUN_PROJECT", ""), story=True)
        return act1_audit.verify(evidence, story=True)
    except act1_audit.AuditError as exc:
        print(f"Story audit failed – {exc}", file=sys.stderr)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Story audit failed – Docker or snapshot error ({type(exc).__name__})", file=sys.stderr)
    finally:
        print(f"Story audit wall time {time.monotonic() - started:.2f} s including collection and verification")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
