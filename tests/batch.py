#!/usr/bin/env python3
"""Batch-devirtualize every `f_*` function of a Linux ELF fixture.

    python tests/batch.py ./batch_fixture image.snap

Thin wrapper around `python -m unvmp batch`: entries come from the ELF symbol
table, inputs follow the SysV ABI, and call targets are named from the same
symbols."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from unvmp.cli import main  # noqa: E402
from unvmp.resolve import elf_functions  # noqa: E402

if __name__ == "__main__":
    elf, snap = sys.argv[1], sys.argv[2]
    entries = [va for va, name in sorted(elf_functions(elf).items()) if name.startswith("f_")]
    sys.exit(main(["batch", snap, "--abi", "sysv", "--elf-symbols", elf,
                   "--entries", ",".join(hex(v) for v in entries), "-o", "batch_out/f.ll"] + sys.argv[3:]))
