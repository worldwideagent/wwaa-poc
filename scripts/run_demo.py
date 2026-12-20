#!/usr/bin/env python3
"""Run an isolated demo from a source checkout."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.demo_stack import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
