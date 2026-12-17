#!/usr/bin/env python3
"""Build a VMPSNAP1 snapshot of a function in a non-PIE ELF without running it.

    python tests/make_snap_elf.py mini_vm 0x401126 out.snap [a] [b]

`a` and `b` go to rdi/rsi (SysV). The return address on the stack points
outside the image, so the run ends there (the vm-exit)."""
from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from unvmp.snapshot import CTX_KEYS, Module, Region, Snapshot  # noqa: E402

STACK, STACK_SIZE = 0x7FFFF0000000, 0x20000
RETURN_SENTINEL = 0x4B4B0000             # outside the image: the vm-exit


def _protection(p_flags: int) -> int:
    r, w, x = bool(p_flags & 4), bool(p_flags & 2), bool(p_flags & 1)   # PF_R, PF_W, PF_X
    if x:
        return 0x40 if w else 0x20
    return 0x04 if w else (0x02 if r else 0x01)


def build(elf_path: str, start: int, a: int = 3, b: int = 5) -> Snapshot:
    raw = open(elf_path, "rb").read()
    if raw[:4] != b"\x7fELF" or raw[4] != 2:
        raise SystemExit("need a 64-bit ELF")
    if struct.unpack_from("<H", raw, 0x10)[0] != 2:
        raise SystemExit("need a non-PIE executable (build with -no-pie); for PIE use `unvmp capture`")
    phoff = struct.unpack_from("<Q", raw, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", raw, 0x36)
    regions, lo, hi = [], 1 << 63, 0
    for i in range(phnum):
        p_type, p_flags, p_offset, p_vaddr, _p, p_filesz, p_memsz, _al = struct.unpack_from("<IIQQQQQQ", raw, phoff + i * phentsize)
        if p_type != 1:                                            # PT_LOAD
            continue
        data = raw[p_offset:p_offset + p_filesz] + bytes(p_memsz - p_filesz)
        regions.append(Region(p_vaddr, data, _protection(p_flags)))
        lo, hi = min(lo, p_vaddr), max(hi, p_vaddr + p_memsz)
    stack = bytearray(STACK_SIZE)
    rsp = STACK + 0x18000
    struct.pack_into("<Q", stack, rsp - STACK, RETURN_SENTINEL)
    regions.append(Region(STACK, bytes(stack), 0x04))
    ctx = dict.fromkeys(CTX_KEYS, 0)
    ctx.update(rdi=a, rsi=b, rsp=rsp, rip=start, rflags=0x202)
    return Snapshot(regions, [Module(lo, hi - lo, os.path.basename(elf_path))], ctx, start_rip=start, image_base=lo)


if __name__ == "__main__":
    elf, start, out = sys.argv[1], int(sys.argv[2], 16), sys.argv[3]
    a = int(sys.argv[4], 0) if len(sys.argv) > 4 else 3
    b = int(sys.argv[5], 0) if len(sys.argv) > 5 else 5
    snap = build(elf, start, a, b)
    snap.save(out)
    print(f"wrote {out}: start={start:#x} rsp={snap.ctx['rsp']:#x} rdi(a)={a} rsi(b)={b}")
