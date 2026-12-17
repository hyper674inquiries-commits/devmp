#!/usr/bin/env python3
"""Compatibility entry point: `devirt.py SNAP [options]` == `python -m unvmp lift SNAP [options]`,
and `devirt.py SNAP --enumerate` == `python -m unvmp enumerate SNAP`."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from unvmp.cli import main  # noqa: E402

if __name__ == "__main__":
    args = sys.argv[1:]
    if "--enumerate" in args:
        args.remove("--enumerate")
        sys.exit(main(["enumerate"] + [a for a in args if not a.startswith("-")][:1]))
    if "--llc" in args:            # old flag: x86 output is now always produced
        args.remove("--llc")
    sys.exit(main(["lift"] + args))
