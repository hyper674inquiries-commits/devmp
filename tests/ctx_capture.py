#!/usr/bin/env python3
"""Capture each function's real runtime context on Linux.

    python tests/ctx_capture.py ./target 0x<fn1> [+0x<offset2> ...]

Compatibility wrapper for `python -m unvmp capture launch`. Snapshots go to
./ctx_snapshots (one per breakpoint). Addresses may be absolute (non-PIE) or
+offset from the executable's load base (PIE)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from unvmp.cli import main  # noqa: E402

if __name__ == "__main__":
    target, *points = sys.argv[1:]
    args = ["capture", "launch", "-o", "ctx_snapshots"]
    for p in points:
        args += ["--break", p]
    sys.exit(main(args + ["--", target]))
