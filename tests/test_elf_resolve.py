"""ELF dynamic-symbol naming from snapshot memory, on synthetic images (runs
on every OS). Covers DT_HASH and DT_GNU_HASH symbol counts, PIE (ET_DYN)
and fixed-address (ET_EXEC) images, and relocated vs unrelocated pointers."""
import struct

import pytest

from unvmp.resolve import Resolver, elf_exports
from unvmp.snapshot import Module, Region, Snapshot

FUNCS = [("open_thing", 0x1100), ("close_thing", 0x1180), ("helper", 0x1200)]


def elf_image(kind: str, et_dyn: bool, relocated: bool, base: int) -> bytes:
    img = bytearray(0x3000)
    img[0:4] = b"\x7fELF"; img[4] = 2; img[5] = 1
    struct.pack_into("<H", img, 0x10, 3 if et_dyn else 2)
    phoff = 0x40
    struct.pack_into("<Q", img, 0x20, phoff)
    struct.pack_into("<HH", img, 0x36, 56, 1)
    dyn_off = 0x800
    struct.pack_into("<IIQQ", img, phoff, 2, 6, dyn_off, (0 if et_dyn else base) + dyn_off)   # PT_DYNAMIC vaddr
    # string table
    strtab_off, names = 0x900, {}
    pos = 1
    for name, _ in FUNCS + [("data_obj", 0)]:
        names[name] = pos
        img[strtab_off + pos:strtab_off + pos + len(name) + 1] = name.encode() + b"\0"
        pos += len(name) + 1
    # symbols: [0]=null, then functions, an object and an undefined import
    symtab_off = 0xA00
    syms = [(0, 0, 0, 0)] + [(names[n], 0x12, 14, v) for n, v in FUNCS] + [(names["data_obj"], 0x11, 15, 0x2000), (names["helper"], 0x12, 0, 0)]
    for i, (nm, info, shndx, value) in enumerate(syms):
        struct.pack_into("<IBBHQQ", img, symtab_off + 24 * i, nm, info, 0, shndx, (0 if et_dyn else base) + value if value else 0, 0)
    nsyms = len(syms)
    hash_off = 0xC00
    if kind == "sysv":
        struct.pack_into("<II", img, hash_off, 1, nsyms)
    else:                                          # GNU hash: 1 bucket, symoffset 1, chain ends at last symbol
        struct.pack_into("<IIII", img, hash_off, 1, 1, 1, 6)
        struct.pack_into("<Q", img, hash_off + 16, 0)
        struct.pack_into("<I", img, hash_off + 24, 1)
        for i in range(1, nsyms):
            struct.pack_into("<I", img, hash_off + 28 + 4 * (i - 1), 1 if i == nsyms - 1 else 0)
    link = base if (relocated or not et_dyn) else 0
    tags = [(5, link + strtab_off), (6, link + symtab_off), (11, 24),
            (4 if kind == "sysv" else 0x6FFFFEF5, link + hash_off), (0, 0)]
    for i, (t, v) in enumerate(tags):
        struct.pack_into("<qQ", img, dyn_off + 16 * i, t, v)
    return bytes(img)


@pytest.mark.parametrize("kind", ["sysv", "gnu"])
@pytest.mark.parametrize("et_dyn,relocated", [(True, True), (True, False), (False, True)])
def test_elf_exports(kind, et_dyn, relocated):
    base = 0x7F0000000000 if et_dyn else 0x400000
    snap = Snapshot([Region(base, elf_image(kind, et_dyn, relocated, base), 0x20)],
                    [Module(base, 0x3000, "libthing.so.1")], image_base=base)
    names = elf_exports(snap, base, "libthing.so.1")
    assert names == {base + v: f"libthing!{n}" for n, v in FUNCS}      # functions only, defined only
    assert Resolver.from_snapshot(snap).name(base + 0x1180) == "libthing!close_thing"


def test_not_elf_and_truncated():
    snap = Snapshot([Region(0x1000, b"MZ" + bytes(0x200), 0x20)], [Module(0x1000, 0x200, "x")])
    assert elf_exports(snap, 0x1000, "x") == {}
    snap = Snapshot([Region(0x1000, b"\x7fELF\x02" + bytes(0x30), 0x20)], [Module(0x1000, 0x40, "x")])
    assert elf_exports(snap, 0x1000, "x") == {}
