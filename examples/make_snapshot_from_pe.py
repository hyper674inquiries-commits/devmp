#!/usr/bin/env python3
"""Build a VMPSNAP1 snapshot from a PE file on disk, for trying the tools
without a live process:

    python examples/make_snapshot_from_pe.py target.exe test.snap [--start 0xVA]

The image is mapped at its preferred base with a minimal TEB/PEB/LDR and a
stack whose return address points at a `ret` outside the image. Code that
needs real OS state (imports, heap, TLS) will not run far: capture a real
process with `vmp_devirt snapshot` for that."""
import argparse
import os
import struct
import sys

import pefile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from unvmp.snapshot import CTX_KEYS, Module, Region, Snapshot  # noqa: E402

STACK, STACK_SIZE = 0x7FFD0000, 0x10000
TEB, PEB, LDR = 0x600000000000, 0x600000002000, 0x600000004000
RETURN_STUB = 0x7FFE1000            # one page holding `ret`; the return address


def build(path: str, start: int | None) -> Snapshot:
    pe = pefile.PE(path)
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        raise SystemExit("only PE32+ (x64) images are supported")
    base = pe.OPTIONAL_HEADER.ImageBase
    image = pe.get_memory_mapped_image(ImageBase=base)
    regions = [Region(base, bytes(image), 0x40)]
    stack = bytearray(STACK_SIZE)
    rsp = STACK + 0xF000
    struct.pack_into("<Q", stack, rsp - STACK, RETURN_STUB)
    teb = bytearray(0x2000)
    struct.pack_into("<QQ", teb, 0x30, TEB, 0); struct.pack_into("<Q", teb, 0x60, PEB)
    peb = bytearray(0x1000); struct.pack_into("<Q", peb, 0x18, LDR)
    ldr = bytearray(0x1000); struct.pack_into("<QQ", ldr, 0x10, LDR + 0x10, LDR + 0x10)
    kuser = bytearray(0x1000); struct.pack_into("<Q", kuser, 0x14, 0x01D00000)
    regions += [Region(STACK, bytes(stack), 0x04), Region(TEB, bytes(teb), 0x04), Region(PEB, bytes(peb), 0x04),
                Region(LDR, bytes(ldr), 0x04), Region(0x7FFE0000, bytes(kuser), 0x02),
                Region(RETURN_STUB, b"\xC3" + bytes(0xFFF), 0x20)]
    entry = start or base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ctx = dict.fromkeys(CTX_KEYS, 0)
    ctx.update(rsp=rsp, rip=entry, rflags=0x202, gs_base=TEB)
    return Snapshot(regions, [Module(base, pe.OPTIONAL_HEADER.SizeOfImage, os.path.basename(path))],
                    ctx, start_rip=entry, image_base=base)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pe"); ap.add_argument("out")
    ap.add_argument("--start", type=lambda v: int(v, 0), help="VA to start at (default: entry point)")
    a = ap.parse_args()
    snap = build(a.pe, a.start)
    snap.save(a.out)
    print(f"wrote {a.out}: {len(snap.regions)} regions, start={snap.start_rip:#x}")
