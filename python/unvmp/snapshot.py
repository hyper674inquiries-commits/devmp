"""VMPSNAP1 snapshot reader/writer (same format and checks as include/snapshot.hpp)."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MAGIC = b"VMPSNAP1"
VERSION = 1
MAX_REGIONS = 1 << 20
MAX_MODULES = 1 << 16
CTX_KEYS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
            "rip", "rflags", "gs_base", "fs_base")
GPRS = CTX_KEYS[:16]

_HDR = struct.Struct("<8sIIIQQ")
_REGION = struct.Struct("<QQII")
_MODULE = struct.Struct("<QQ256s")
_CTX = struct.Struct("<20Q")

# Windows PAGE_* protections that allow execution.
_EXEC_PROT = 0x10 | 0x20 | 0x40 | 0x80


class SnapshotError(ValueError):
    pass


@dataclass
class Region:
    base: int
    data: bytes
    prot: int = 0

    @property
    def end(self) -> int:
        return self.base + len(self.data)

    @property
    def executable(self) -> bool:
        # prot 0 means "unknown" (synthetic snapshots): treat as executable.
        return self.prot == 0 or bool(self.prot & _EXEC_PROT)


@dataclass
class Module:
    base: int
    size: int
    name: str

    def contains(self, va: int) -> bool:
        return 0 <= va - self.base < self.size


@dataclass
class Snapshot:
    regions: list[Region]
    modules: list[Module] = field(default_factory=list)
    ctx: dict = field(default_factory=lambda: {k: 0 for k in CTX_KEYS})
    start_rip: int = 0
    image_base: int = 0

    # ---- queries -------------------------------------------------------
    def module_at(self, va: int) -> Module | None:
        return next((m for m in self.modules if m.contains(va)), None)

    def entry(self, start: int | None = None) -> int:
        return start or self.start_rip or self.ctx["rip"]

    def module_span(self, start: int | None = None) -> tuple[int, int]:
        """The protected module: the one at image_base, else the one holding
        the start address, else the region holding it."""
        for m in self.modules:
            if m.base == self.image_base and m.size:
                return m.base, m.base + m.size
        va = self.entry(start)
        m = self.module_at(va)
        if m:
            return m.base, m.base + m.size
        for r in self.regions:
            if r.base <= va < r.end:
                return r.base, r.end
        return 0, 0

    def read(self, va: int, n: int) -> bytes | None:
        for r in self.regions:
            if r.base <= va and va + n <= r.end:
                off = va - r.base
                return r.data[off:off + n]
        return None

    def read_u64(self, va: int) -> int | None:
        b = self.read(va, 8)
        return struct.unpack("<Q", b)[0] if b else None

    def return_address(self) -> int:
        """[rsp] at the vm-enter: where the function returns (the vm-exit)."""
        return self.read_u64(self.ctx["rsp"]) or 0

    # ---- serialization -------------------------------------------------
    def dumps(self) -> bytes:
        out = [_HDR.pack(MAGIC, VERSION, len(self.regions), len(self.modules),
                         self.start_rip, self.image_base)]
        for r in self.regions:
            out.append(_REGION.pack(r.base, len(r.data), r.prot, 0))
            out.append(bytes(r.data))
        for m in self.modules:
            name = m.name.encode("latin1", "replace")[:255]
            out.append(_MODULE.pack(m.base, m.size, name.ljust(256, b"\0")))
        out.append(_CTX.pack(*(self.ctx.get(k, 0) for k in CTX_KEYS)))
        return b"".join(out)

    def save(self, path: str) -> None:
        with open(path, "wb") as f:
            f.write(self.dumps())


def loads(raw: bytes) -> Snapshot:
    """Parse a snapshot, rejecting truncated, oversized or trailing data."""
    view = memoryview(raw)
    pos = 0

    def take(n: int, what: str) -> memoryview:
        nonlocal pos
        if n > len(view) - pos:
            raise SnapshotError(f"snapshot truncated in {what}")
        chunk = view[pos:pos + n]
        pos += n
        return chunk

    magic, ver, rc, mc, start_rip, image_base = _HDR.unpack(take(_HDR.size, "header"))
    if magic != MAGIC:
        raise SnapshotError("bad snapshot magic")
    if ver != VERSION:
        raise SnapshotError(f"unsupported snapshot version {ver}")
    if rc > MAX_REGIONS or mc > MAX_MODULES:
        raise SnapshotError("snapshot region/module count out of range")
    regions = []
    for _ in range(rc):
        base, size, prot, _pad = _REGION.unpack(take(_REGION.size, "region header"))
        if base + size > 1 << 64:
            raise SnapshotError("snapshot region wraps the address space")
        regions.append(Region(base, bytes(take(size, "region data")), prot))
    modules = []
    for _ in range(mc):
        base, size, name = _MODULE.unpack(take(_MODULE.size, "module table"))
        modules.append(Module(base, size, name.split(b"\0", 1)[0].decode("latin1", "replace")))
    ctx = dict(zip(CTX_KEYS, _CTX.unpack(take(_CTX.size, "context"))))
    if pos != len(view):
        raise SnapshotError("snapshot has trailing bytes")
    return Snapshot(regions, modules, ctx, start_rip, image_base)


def load(path: str) -> Snapshot:
    with open(path, "rb") as f:
        return loads(f.read())
