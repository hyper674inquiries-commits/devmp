"""Triton-based driver for a virtualized function in a snapshot.

One stepping loop shared by lifting, verification, path enumeration and CFG
merging, so all of them see exactly the same execution.

External calls (control leaves the protected module and the value on top of
the stack returns into it) are handled by a policy:

  execute    run the callee's code from the snapshot (default). The lift then
             contains the callee's real semantics, and verification compares
             against a real execution of it.
  summarize  do not run the callee. Its caller-saved registers become fresh
             symbolic values named after the callee (``call_kernel32!Sleep_1``),
             so the lift shows *where* the call's result is used. The callee's
             effect is unknown, so such a lift can at best be CONSISTENT.

syscall/cpuid/rdtsc always get fixed results (the same constants as the C++
engine); a lift whose path hit one is also capped at CONSISTENT.
"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field

from triton import (ARCH, CPUSIZE, EXCEPTION, MODE, Instruction, MemoryAccess,
                    TritonContext)

from .resolve import Resolver
from .snapshot import GPRS, Snapshot

STUB_RDTSC_LO = 0x10000      # must match include/engine.hpp
STUB_SYSCALL_RAX = 0
MASK64 = (1 << 64) - 1

ABI_INPUTS = {
    "win64": ("rcx", "rdx", "r8", "r9"),
    "sysv": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "all": ("rax", "rcx", "rdx", "r8", "r9", "rdi", "rsi"),
}
OUT_REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9")
VOLATILE = {
    "win64": ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"),
    "sysv": ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"),
}
VOLATILE["all"] = VOLATILE["win64"]
# Below the entry stack pointer the VM keeps its scratch; stores there are not
# outputs of the function.
STACK_SCRATCH = 0x100000


@dataclass
class ExternalCall:
    site: int          # last in-module instruction before the call
    target: int
    name: str
    policy: str


@dataclass
class RunResult:
    instructions: int = 0
    stop: str = ""
    rip: int = 0
    outputs: dict = field(default_factory=dict)
    stores: list = field(default_factory=list)     # (addr, size) of output stores, in order
    external_calls: list = field(default_factory=list)
    stubs: dict = field(default_factory=lambda: {"syscall": 0, "cpuid": 0, "rdtsc": 0})
    branch_sig: tuple = ()                          # taken (src, dst) per symbolic branch

    @property
    def reached_exit(self) -> bool:
        return self.stop == "vm-exit"


def default_abi(snap: Snapshot) -> str:
    # A Windows snapshot has a TEB in gs; Linux fixtures do not.
    return "win64" if snap.ctx.get("gs_base") else "sysv"


class Emulator:
    def __init__(self, snap: Snapshot, start: int | None = None, abi: str | None = None,
                 stack_args: int = 4, calls: str = "execute", resolver: Resolver | None = None,
                 max_instructions: int = 2_000_000, timeout: float = 120.0,
                 symbolic_memory: list[tuple[int, int]] | None = None):
        if calls not in ("execute", "summarize"):
            raise ValueError("calls must be 'execute' or 'summarize'")
        self.snap = snap
        self.start = snap.entry(start)
        self.abi = abi or default_abi(snap)
        if self.abi not in ABI_INPUTS:
            raise ValueError(f"unknown ABI {self.abi!r}")
        self.stack_args = stack_args if self.abi == "win64" else 0
        self.calls = calls
        self.resolver = resolver or Resolver.from_snapshot(snap)
        self.max_instructions = max_instructions
        self.timeout = timeout
        self.symbolic_memory = list(symbolic_memory or [])
        self.mod_lo, self.mod_hi = snap.module_span(self.start)
        self.entry_rsp = snap.ctx["rsp"]
        self.caller = snap.return_address()

    # ---- inputs ----------------------------------------------------------
    def input_names(self) -> list[str]:
        names = [f"in_{r}" for r in ABI_INPUTS[self.abi]]
        # Win64: [rsp] = return address, [rsp+8..0x20] = home space,
        # [rsp+0x28 + 8*i] = argument 5+i.
        names += [f"in_arg{5 + i}" for i in range(self.stack_args)]
        names += [f"in_mem_{a:x}" for a, _ in self.symbolic_memory]
        return names

    def _stack_arg_addr(self, i: int) -> int:
        return self.entry_rsp + 0x28 + 8 * i

    def random_inputs(self, rnd: random.Random) -> dict[str, int]:
        """Mix of full-width, small and boundary values, so comparisons in the
        function take both sides often enough."""
        def pick():
            c = rnd.random()
            if c < 0.4:
                return rnd.getrandbits(64)
            if c < 0.8:
                return rnd.randrange(0, 256)
            return rnd.choice((0, 1, MASK64, 1 << 63, (1 << 63) - 1, 0xFFFFFFFF))
        return {n: pick() for n in self.input_names()}

    # ---- context ---------------------------------------------------------
    def new_context(self, inputs: dict[str, int] | None = None, symbolic: bool = False) -> TritonContext:
        ctx = TritonContext(ARCH.X86_64)
        ctx.setMode(MODE.ALIGNED_MEMORY, True)
        ctx.setMode(MODE.AST_OPTIMIZATIONS, True)
        ctx.setMode(MODE.CONSTANT_FOLDING, True)
        for r in self.snap.regions:
            if r.data:
                ctx.setConcreteMemoryAreaValue(r.base, r.data)
        R = ctx.registers
        for name in GPRS:
            ctx.setConcreteRegisterValue(getattr(R, name), self.snap.ctx[name])
        ctx.setConcreteRegisterValue(R.eflags, self.snap.ctx["rflags"] & 0xFFFFFFFF)
        for seg, key in ((R.gs, "gs_base"), (R.fs, "fs_base")):
            try:
                ctx.setConcreteRegisterValue(seg, self.snap.ctx[key])
            except Exception:
                pass
        inputs = inputs or {}
        for reg in ABI_INPUTS[self.abi]:
            alias = f"in_{reg}"
            if alias in inputs:
                ctx.setConcreteRegisterValue(getattr(R, reg), inputs[alias] & MASK64)
            if symbolic:
                ctx.symbolizeRegister(getattr(R, reg), alias)
        for i in range(self.stack_args):
            alias, addr = f"in_arg{5 + i}", self._stack_arg_addr(i)
            if alias in inputs:
                ctx.setConcreteMemoryValue(MemoryAccess(addr, CPUSIZE.QWORD), inputs[alias] & MASK64)
            if symbolic:
                ctx.symbolizeMemory(MemoryAccess(addr, CPUSIZE.QWORD), alias)
        for addr, size in self.symbolic_memory:
            alias = f"in_mem_{addr:x}"
            if alias in inputs:
                ctx.setConcreteMemoryValue(MemoryAccess(addr, size), inputs[alias] & ((1 << (8 * size)) - 1))
            if symbolic:
                ctx.symbolizeMemory(MemoryAccess(addr, size), alias)
        ctx.setConcreteRegisterValue(R.rip, self.start)
        return ctx

    def in_module(self, va: int) -> bool:
        return self.mod_lo <= va < self.mod_hi

    def is_output_store(self, addr: int) -> bool:
        return not (self.entry_rsp - STACK_SCRATCH <= addr < self.entry_rsp + 8)

    # ---- stepping ----------------------------------------------------------
    def run(self, ctx: TritonContext, record_stores: bool = False) -> RunResult:
        R = ctx.registers
        res = RunResult()
        rip, n, t0 = self.start, 0, time.monotonic()
        stores: dict[int, int] = {}
        while True:
            if n >= self.max_instructions:
                res.stop = "instruction-budget"; break
            if n & 0x3FF == 0 and time.monotonic() - t0 > self.timeout:
                res.stop = "timeout"; break
            code = bytes(ctx.getConcreteMemoryAreaValue(rip, 16))
            prev = rip
            if code[0] == 0x0F and code[1] in (0x05, 0xA2, 0x31):
                if code[1] == 0x05:
                    ctx.setConcreteRegisterValue(R.rax, STUB_SYSCALL_RAX); res.stubs["syscall"] += 1
                elif code[1] == 0xA2:
                    for r in (R.rax, R.rbx, R.rcx, R.rdx):
                        ctx.setConcreteRegisterValue(r, 0)
                    res.stubs["cpuid"] += 1
                else:
                    ctx.setConcreteRegisterValue(R.rax, STUB_RDTSC_LO)
                    ctx.setConcreteRegisterValue(R.rdx, 0)
                    res.stubs["rdtsc"] += 1
                rip += 2
                ctx.setConcreteRegisterValue(R.rip, rip)
                n += 1
                continue
            inst = Instruction(rip, code)
            if ctx.processing(inst) != EXCEPTION.NO_FAULT:
                res.stop = f"fault@{rip:#x}"; break
            n += 1
            if record_stores:
                for mem, _ in inst.getStoreAccess():
                    a = mem.getAddress()
                    if self.is_output_store(a):
                        stores[a] = max(stores.get(a, 0), mem.getSize())
            rip = ctx.getConcreteRegisterValue(R.rip)
            if rip == prev:
                rip = prev + inst.getSize()
            if self.caller and rip == self.caller:
                res.stop = "vm-exit"; break
            if rip < 0x10000:
                res.stop = "null-divergence"; break
            if self.in_module(prev) and not self.in_module(rip):
                # Left the protected module. With a return address back into
                # it on the stack this is a call; otherwise the function left
                # by some other route and the lift ends here.
                sp = ctx.getConcreteRegisterValue(R.rsp)
                ret = self.read_u64(ctx, sp)
                if not self.in_module(ret):
                    res.stop = "left-module"; break
                name = self.resolver.label(rip)
                res.external_calls.append(ExternalCall(prev, rip, name, self.calls))
                if self.calls == "summarize":
                    k = len(res.external_calls)
                    for reg in VOLATILE[self.abi]:
                        alias = f"call_{name}_{k}" if reg == "rax" else f"clobber_{k}_{reg}"
                        ctx.symbolizeRegister(getattr(R, reg), alias)
                    ctx.setConcreteRegisterValue(R.rsp, sp + 8)
                    rip = ret
                    ctx.setConcreteRegisterValue(R.rip, rip)
        res.instructions, res.rip = n, rip
        res.outputs = {r: ctx.getConcreteRegisterValue(getattr(R, r)) & MASK64 for r in OUT_REGS}
        res.stores = sorted(stores.items())
        res.branch_sig = branch_signature(ctx)
        return res

    def read_u64(self, ctx: TritonContext, addr: int, size: int = 8) -> int:
        return int.from_bytes(bytes(ctx.getConcreteMemoryAreaValue(addr, size)), "little")


def branch_signature(ctx: TritonContext) -> tuple:
    """Ordered decisions on the path: (src, dst) for every input-dependent
    control transfer. Triton records conditional jumps as two-way constraints
    and computed jumps/returns whose target depends on the inputs (the usual
    way a VM branches) as one-way constraints; both count."""
    sig = []
    for pc in ctx.getPathConstraints():
        for br in pc.getBranchConstraints():
            if br["isTaken"]:
                sig.append((br["srcAddr"], br["dstAddr"]))
    return tuple(sig)
