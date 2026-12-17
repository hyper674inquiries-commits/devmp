"""Find candidate VMProtect vm-enter stubs in the protected module.

VMProtect enters the VM through a short stub that pushes an encrypted
32-bit value and transfers to the VM entry:

    push imm32 ; jmp  rel32      (68 xx xx xx xx E9 xx xx xx xx)   2.x style
    push imm32 ; call rel32      (68 xx xx xx xx E8 xx xx xx xx)   3.x style

Both forms are reported. These byte patterns also occur by chance in data and
in ordinary code, so every hit is a candidate to confirm by tracing it.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from .snapshot import Snapshot


@dataclass(frozen=True)
class VmEnter:
    stub: int       # address of the push
    target: int     # where the jmp/call lands
    kind: str       # "push-jmp" or "push-call"

    def __str__(self) -> str:
        return f"vm-enter stub @ {self.stub:#x} -> {self.target:#x} ({self.kind})"


def find_vm_enters(snap: Snapshot, limit: int = 10_000, start: int | None = None) -> list[VmEnter]:
    lo, hi = snap.module_span(start)
    found: list[VmEnter] = []
    for region in snap.regions:
        if not (lo <= region.base < hi) or not region.executable:
            continue
        data = region.data
        i = 0
        while len(found) < limit:
            j = data.find(b"\x68", i)
            if j < 0 or j + 10 > len(data):
                break
            op = data[j + 5]
            if op in (0xE8, 0xE9):
                disp = struct.unpack_from("<i", data, j + 6)[0]
                target = region.base + j + 10 + disp
                if lo <= target < hi and target != region.base + j + 10:
                    found.append(VmEnter(region.base + j, target,
                                         "push-call" if op == 0xE8 else "push-jmp"))
            i = j + 1
    return found


def group_by_target(enters: list[VmEnter]) -> dict[int, list[VmEnter]]:
    """Stubs sharing a target usually share one VM entry; the biggest groups
    are the most likely real vm-enters."""
    groups: dict[int, list[VmEnter]] = {}
    for e in enters:
        groups.setdefault(e.target, []).append(e)
    return dict(sorted(groups.items(), key=lambda kv: -len(kv[1])))
