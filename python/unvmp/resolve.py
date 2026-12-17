"""Name call targets from the snapshot's mapped modules: PE export tables
(Windows) and ELF dynamic symbol tables (Linux), plus optional ELF symbol
tables read from a file on disk (static and test binaries)."""
from __future__ import annotations

import struct

from .snapshot import Snapshot


class Resolver:
    def __init__(self, names: dict[int, str] | None = None):
        self.names: dict[int, str] = dict(names or {})

    def name(self, va: int) -> str | None:
        return self.names.get(va)

    def label(self, va: int) -> str:
        return self.names.get(va) or f"sub_{va:x}"

    @classmethod
    def from_snapshot(cls, snap: Snapshot) -> "Resolver":
        names: dict[int, str] = {}
        for m in snap.modules:
            names.update(pe_exports(snap, m.base, m.name))
            names.update(elf_exports(snap, m.base, m.name))
        return cls(names)

    def add_elf_symbols(self, path: str) -> "Resolver":
        self.names.update(elf_functions(path))
        return self


def pe_exports(snap: Snapshot, base: int, module_name: str) -> dict[int, str]:
    """Export directory of a PE image mapped at `base` in the snapshot."""
    def u16(va): b = snap.read(va, 2); return struct.unpack("<H", b)[0] if b else None
    def u32(va): b = snap.read(va, 4); return struct.unpack("<I", b)[0] if b else None

    def cstr(va, limit=256):
        out = bytearray()
        while len(out) < limit:
            b = snap.read(va + len(out), 1)
            if not b or b == b"\0":
                break
            out += b
        return out.decode("latin1", "replace")

    if snap.read(base, 2) != b"MZ":
        return {}
    pe = u32(base + 0x3C)
    if pe is None or snap.read(base + pe, 4) != b"PE\0\0":
        return {}
    opt = base + pe + 24
    if u16(opt) != 0x20B:                      # PE32+ only
        return {}
    exp_rva, exp_size = u32(opt + 112), u32(opt + 116)
    if not exp_rva:
        return {}
    exp = base + exp_rva
    n_funcs, n_names = u32(exp + 20), u32(exp + 24)
    funcs, names_rva, ords = u32(exp + 28), u32(exp + 32), u32(exp + 36)
    if None in (n_funcs, n_names, funcs, names_rva, ords) or n_funcs > 0x10000 or n_names > 0x10000:
        return {}
    short = module_name.rsplit(".", 1)[0].lower() if module_name else f"mod_{base:x}"
    out: dict[int, str] = {}
    for i in range(n_names):
        name_rva, ordinal = u32(base + names_rva + 4 * i), u16(base + ords + 2 * i)
        if name_rva is None or ordinal is None or ordinal >= n_funcs:
            continue
        frva = u32(base + funcs + 4 * ordinal)
        if not frva or exp_rva <= frva < exp_rva + exp_size:   # forwarded export
            continue
        out[base + frva] = f"{short}!{cstr(base + name_rva)}"
    return out


# ELF dynamic tags used below.
_DT_NULL, _DT_HASH, _DT_STRTAB, _DT_SYMTAB, _DT_STRSZ, _DT_SYMENT = 0, 4, 5, 6, 10, 11
_DT_GNU_HASH = 0x6FFFFEF5
_MAX_SYMBOLS = 200_000


def elf_exports(snap: Snapshot, base: int, module_name: str) -> dict[int, str]:
    """Defined function symbols of an ELF image mapped at `base`, read from
    its PT_DYNAMIC segment in the snapshot (what the dynamic loader sees)."""
    def u(fmt, va):
        b = snap.read(va, struct.calcsize(fmt))
        return struct.unpack(fmt, b)[0] if b else None

    if snap.read(base, 4) != b"\x7fELF" or snap.read(base + 4, 1) != b"\x02":
        return {}
    e_type = u("<H", base + 0x10)
    phoff, phentsize, phnum = u("<Q", base + 0x20), u("<H", base + 0x36), u("<H", base + 0x38)
    if None in (e_type, phoff, phentsize, phnum) or phnum > 256:
        return {}
    # Shared objects and PIE executables are linked at 0; ET_EXEC at absolute addresses.
    bias = base if e_type == 3 else 0
    dynamic = None
    for i in range(phnum):
        ph = base + phoff + i * phentsize
        if u("<I", ph) == 2:                                    # PT_DYNAMIC
            dynamic = bias + u("<Q", ph + 0x10)
    if dynamic is None:
        return {}
    tags: dict[int, int] = {}
    for i in range(512):
        tag, val = u("<q", dynamic + 16 * i), u("<Q", dynamic + 16 * i + 8)
        if tag is None or tag == _DT_NULL:
            break
        tags.setdefault(tag, val)

    def ptr(v):
        # The loader relocates these in place; an unrelocated value is an offset.
        return v if v >= base else v + bias

    if _DT_SYMTAB not in tags or _DT_STRTAB not in tags:
        return {}
    symtab, strtab = ptr(tags[_DT_SYMTAB]), ptr(tags[_DT_STRTAB])
    syment = tags.get(_DT_SYMENT, 24)
    count = _elf_symbol_count(snap, tags, ptr)
    if not count or syment != 24:
        return {}
    short = module_name.split(".so", 1)[0] if module_name else f"mod_{base:x}"
    out: dict[int, str] = {}
    for i in range(min(count, _MAX_SYMBOLS)):
        sym = snap.read(symtab + 24 * i, 24)
        if not sym:
            break
        st_name, st_info, _other, st_shndx, st_value, _size = struct.unpack("<IBBHQQ", sym)
        if st_info & 0xF != 2 or st_shndx == 0 or not st_value:  # defined STT_FUNC only
            continue
        name = bytearray()
        while len(name) < 256:
            c = snap.read(strtab + st_name + len(name), 1)
            if not c or c == b"\0":
                break
            name += c
        if name:
            out.setdefault(bias + st_value, f"{short}!{name.decode('latin1')}")
    return out


def _elf_symbol_count(snap: Snapshot, tags: dict, ptr) -> int:
    def u32(va):
        b = snap.read(va, 4)
        return struct.unpack("<I", b)[0] if b else None
    if _DT_HASH in tags:                                       # SysV hash: nchain
        return u32(ptr(tags[_DT_HASH]) + 4) or 0
    if _DT_GNU_HASH not in tags:
        return 0
    gh = ptr(tags[_DT_GNU_HASH])
    nbuckets, symoffset, bloom = u32(gh), u32(gh + 4), u32(gh + 8)
    if None in (nbuckets, symoffset, bloom) or nbuckets > 1 << 20:
        return 0
    buckets = gh + 16 + 8 * bloom
    last = 0
    for i in range(nbuckets):
        last = max(last, u32(buckets + 4 * i) or 0)
    if last < symoffset:
        return symoffset
    chain = buckets + 4 * nbuckets
    while True:                                                # walk to the end of the last chain
        h = u32(chain + 4 * (last - symoffset))
        if h is None or h & 1:
            return last + 1
        last += 1


def elf_functions(path: str) -> dict[int, str]:
    raw = open(path, "rb").read()
    if raw[:4] != b"\x7fELF" or raw[4] != 2:
        return {}
    shoff = struct.unpack_from("<Q", raw, 0x28)[0]
    shentsize, shnum = struct.unpack_from("<HH", raw, 0x3A)
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        sh_type = struct.unpack_from("<I", raw, o + 4)[0]
        off, size = struct.unpack_from("<QQ", raw, o + 0x18)
        link = struct.unpack_from("<I", raw, o + 0x28)[0]
        ent = struct.unpack_from("<Q", raw, o + 0x38)[0]
        secs.append((sh_type, off, size, link, ent))
    out: dict[int, str] = {}
    for sh_type, off, size, link, ent in secs:
        if sh_type != 2 or not ent:            # SHT_SYMTAB
            continue
        stroff = secs[link][1]
        for j in range(size // ent):
            so = off + j * ent
            st_name, st_info = struct.unpack_from("<IB", raw, so)
            st_value = struct.unpack_from("<Q", raw, so + 8)[0]
            if st_info & 0xF != 2 or not st_value:  # STT_FUNC
                continue
            end = raw.index(b"\0", stroff + st_name)
            if end > stroff + st_name:
                out[st_value] = raw[stroff + st_name:end].decode("latin1")
    return out
