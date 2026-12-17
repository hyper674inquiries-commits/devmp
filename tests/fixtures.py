"""Ground-truth fixtures: a small bytecode VM assembled with Keystone and
packed into VMPSNAP1 snapshots in memory. No compiler, no live process.

The VM mirrors the shape of a VMProtect VM: a vm-enter stub per protected
function, a fetch/dispatch loop that ends in an indirect `jmp [table+op*8]`,
and handlers that jump back to the dispatcher. Win64 calling convention:
arguments in rcx/rdx/r8/r9 and on the stack, result in rax.

Virtual registers: v0 = r12, v1 = r13 (loaded from the first two arguments),
v2 = r14 (fifth argument, from the stack). Opcodes (1 byte, some with a 1-byte
operand):

  ADD  v0 += v1          XORI k  v0 ^= k          SUB  v0 -= v1
  JLT  off  if v0 < v1 (unsigned) jump to bytecode offset `off`
  JLTI k off  if v0 < k jump      CALL  v0 = helper(v0)  (external module)
  STORE  [OUT] = v0      HALT  return v0          ADD2 v0 += v2
  TSC  v0 ^= rdtsc (fixed to 0x10000 by the emulators)
  SELJ       branch-free VM branch: picks the ADD or SUB handler address
             from the flags (cmov) and jumps to it through a register, the
             way VMProtect 3 handlers branch (no conditional jump)
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

from keystone import KS_ARCH_X86, KS_MODE_64, Ks

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
from unvmp.snapshot import Module, Region, Snapshot  # noqa: E402

BASE = 0x140000000            # protected module
TEXT = BASE + 0x1000
DATA = BASE + 0x3000          # handler table, bytecode, OUT
MOD_SIZE = 0x5000
HELPER_BASE = 0x7FF800000000  # "external DLL" exporting helper
STACK = 0x50000000
STACK_SIZE = 0x8000
TEB = 0x60000000
CALLER = BASE + 0x800         # return address: inside the module (internal caller)

OPS = ["ADD", "XORI", "SUB", "JLT", "CALL", "STORE", "HALT", "ADD2", "JLTI", "SELJ", "TSC"]
OP = {n: i for i, n in enumerate(OPS)}

TABLE = DATA
OUT = DATA + 0x100
PROGRAMS = DATA + 0x200

HELPER_ASM = """
helper:
    mov rax, 2654435761
    imul rax, rcx
    mov rdx, 0x9e3779b97f4a7c15
    add rax, rdx
    ret
"""


def helper_ref(x: int) -> int:
    return (x * 2654435761 + 0x9E3779B97F4A7C15) & ((1 << 64) - 1)


def vm_asm(handler_labels: list[str]) -> str:
    return f"""
vm_common:                         ; rsi = bytecode, rcx/rdx/[rsp+..] = args
    push rbx
    push rsi
    push r12
    push r13
    push r14
    mov r12, rcx
    mov r13, rdx
    mov r14, [rsp + 0x28 + 0x28]   ; 5th argument (5 pushes moved rsp by 0x28)
    mov rbx, {TABLE:#x}
dispatch:
    movzx eax, byte ptr [rsi]
    inc rsi
    jmp qword ptr [rbx + rax*8]
h_add:
    add r12, r13
    jmp dispatch
h_xori:
    movzx eax, byte ptr [rsi]
    inc rsi
    xor r12, rax
    jmp dispatch
h_sub:
    sub r12, r13
    jmp dispatch
h_jlt:
    movzx eax, byte ptr [rsi]
    inc rsi
    cmp r12, r13
    jae dispatch
    mov rsi, rdi
    add rsi, rax
    jmp dispatch
h_call:
    mov rcx, r12
    sub rsp, 0x28
    mov rax, {HELPER_BASE + 0x1000:#x}
    call rax
    add rsp, 0x28
    mov r12, rax
    jmp dispatch
h_store:
    mov rax, {OUT:#x}
    mov [rax], r12
    jmp dispatch
h_halt:
    mov rax, r12
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rbx
    ret
h_add2:
    add r12, r14
    jmp dispatch
h_jlti:
    movzx eax, byte ptr [rsi]
    movzx ecx, byte ptr [rsi + 1]
    add rsi, 2
    cmp r12, rax
    jae dispatch
    mov rsi, rdi
    add rsi, rcx
    jmp dispatch
h_tsc:                             ; v0 ^= rdtsc (host-dependent: gets a fixed value)
    rdtsc
    shl rdx, 32
    or rax, rdx
    xor r12, rax
    jmp dispatch
h_selj:                            ; branch-free: next handler = v0<v1 ? ADD : SUB
    mov rax, [rbx + 0*8]
    mov rcx, [rbx + 2*8]
    cmp r12, r13
    cmovae rax, rcx
    jmp rax
"""


def _assemble(src: str, addr: int) -> tuple[bytes, dict]:
    # Keystone reads ";" as a statement separator, so drop comments first.
    src = "\n".join(line.split(";")[0].rstrip() for line in src.splitlines())
    ks = Ks(KS_ARCH_X86, KS_MODE_64)
    enc, _ = ks.asm(src, addr)
    # Label addresses: assemble prefixes up to each label.
    labels = {}
    lines = src.splitlines()
    for i, line in enumerate(lines):
        s = line.split(";")[0].strip()
        if s.endswith(":"):
            pre, _ = ks.asm("\n".join(lines[:i]) or "nop", addr)
            labels[s[:-1]] = addr + (len(pre) if "\n".join(lines[:i]).strip() else 0)
    return bytes(enc), labels


def program(*items) -> bytes:
    out = bytearray()
    for it in items:
        out += bytes([OP[it]]) if isinstance(it, str) else bytes([it])
    return bytes(out)


# name -> (bytecode, python reference f(a, b, arg5) -> (rax, OUT or None))
FUNCTIONS = {
    # (a + b) ^ 0x5a
    "linear": (program("ADD", "XORI", 0x5A, "HALT"),
               lambda a, b, c: (((a + b) & M) ^ 0x5A, None)),
    # a < b ? a + b : a - b              (conditional-jump branch)
    "branch": (program("JLT", 4, "SUB", "HALT", "ADD", "HALT"),
               lambda a, b, c: (((a + b) if a < b else (a - b)) & M, None)),
    # a < b ? a + b : (a < 100 ? a ^ 0x33 : a - b)      (3 paths)
    "branch3": (program("JLT", 9, "JLTI", 100, 11, "SUB", "HALT", 0, 0, "ADD", "HALT", "XORI", 0x33, "HALT"),
                lambda a, b, c: (((a + b) if a < b else ((a ^ 0x33) if a < 100 else (a - b))) & M, None)),
    # helper(a + b)                      (external call)
    "call": (program("ADD", "CALL", "HALT"),
             lambda a, b, c: (helper_ref((a + b) & M), None)),
    # OUT = (a < b ? a + b : a ^ 0x11); return 0x77 ^ ... -> returns same value
    "store": (program("JLT", 6, "XORI", 0x11, "STORE", "HALT", "ADD", "STORE", "HALT"),
              lambda a, b, c: (lambda v: (v, v))(((a + b) if a < b else (a ^ 0x11)) & M)),
    # a + arg5                           (stack argument)
    "stackarg": (program("ADD2", "HALT"),
                 lambda a, b, c: ((a + c) & M, None)),
    # a < b ? a + b : a - b              (computed-jump branch, no jcc)
    # a + b + rdtsc-derived value          (stubbed instruction)
    "tsc": (program("ADD", "TSC", "HALT"),
            lambda a, b, c: (((a + b) & M) ^ 0x10000, None)),
    "selj": (program("SELJ", "HALT"),
             lambda a, b, c: (((a + b) if a < b else (a - b)) & M, None)),
}
M = (1 << 64) - 1


def build(name: str, a: int = 3, b: int = 5, arg5: int = 7, stub_kind: str = "call") -> Snapshot:
    """Snapshot stopped at the vm-enter stub of FUNCTIONS[name].

    stub_kind: "call" (push imm32; call rel32, VMProtect 3 style) or "jmp"."""
    names = list(FUNCTIONS)
    vm_src = vm_asm([])
    vm_code, labels = _assemble(vm_src, TEXT + 0x400)
    handlers = [labels[f"h_{op.lower()}"] for op in OPS]

    # vm-enter stubs: push imm32; call/jmp enter_k ... enter_k loads rdi/rsi.
    stubs, enters = {}, {}
    cursor = TEXT
    stub_code = bytearray()
    for k, fn in enumerate(names):
        stubs[fn] = cursor + len(stub_code)
        enters[fn] = TEXT + 0x200 + 0x20 * k
        here = stubs[fn] + 5
        stub_code += b"\x68" + struct.pack("<I", 0x1000 + k)      # push imm32
        stub_code += (b"\xE8" if stub_kind == "call" else b"\xE9") + struct.pack("<i", enters[fn] - (here + 5))
    text = bytearray(MOD_SIZE - 0x1000 - 0x2000)
    text[:len(stub_code)] = stub_code
    pc = PROGRAMS
    prog_addr = {}
    for fn in names:
        prog_addr[fn] = pc
        pc += 0x40
    for k, fn in enumerate(names):
        # enter: drop the pushed key (and the stub's return address for call
        # stubs), point rdi/rsi at the bytecode, run the VM.
        drop = 0x10 if stub_kind == "call" else 0x8
        enter_src = f"add rsp, {drop:#x}\nmov rdi, {prog_addr[fn]:#x}\nmov rsi, rdi\njmp {TEXT + 0x400:#x}"
        code, _ = _assemble(enter_src, enters[fn])
        off = enters[fn] - TEXT
        text[off:off + len(code)] = code
    text[0x400:0x400 + len(vm_code)] = vm_code

    data = bytearray(0x2000)
    for i, h in enumerate(handlers):
        struct.pack_into("<Q", data, i * 8, h)
    for fn in names:
        bc = FUNCTIONS[fn][0]
        off = prog_addr[fn] - DATA
        data[off:off + len(bc)] = bc

    header = bytearray(0x1000)
    header[0x800] = 0xCC                      # the internal caller's return site

    helper_code, _ = _assemble(HELPER_ASM, HELPER_BASE + 0x1000)
    helper_img = _pe_image_with_export(HELPER_BASE, "helper.dll", "helper", 0x1000, helper_code)

    stack = bytearray(STACK_SIZE)
    rsp = STACK + 0x6000
    struct.pack_into("<Q", stack, rsp - STACK, CALLER)          # return address
    struct.pack_into("<Q", stack, rsp - STACK + 0x28, arg5)     # 5th argument
    teb = bytearray(0x2000)
    struct.pack_into("<Q", teb, 0x30, TEB)

    regions = [Region(BASE, bytes(header), 0x02), Region(TEXT, bytes(text), 0x20),
               Region(DATA, bytes(data), 0x04), Region(HELPER_BASE, helper_img, 0x20),
               Region(STACK, bytes(stack), 0x04), Region(TEB, bytes(teb), 0x04)]
    ctx = {k: 0 for k in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10",
                          "r11", "r12", "r13", "r14", "r15", "rip", "rflags", "gs_base", "fs_base")}
    ctx.update(rcx=a, rdx=b, rsp=rsp, rip=stubs[name], rflags=0x202, gs_base=TEB)
    return Snapshot(regions, [Module(BASE, MOD_SIZE, "fixture.exe"), Module(HELPER_BASE, 0x2000, "helper.dll")],
                    ctx, start_rip=stubs[name], image_base=BASE)


def _pe_image_with_export(base: int, dll: str, func: str, func_rva: int, code: bytes) -> bytes:
    """Minimal PE32+ image with one export, enough for the export resolver."""
    img = bytearray(0x2000)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x80)
    img[0x80:0x84] = b"PE\0\0"
    opt = 0x80 + 24
    struct.pack_into("<H", img, opt, 0x20B)
    exp = 0x400
    struct.pack_into("<II", img, opt + 112, exp, 0x100)
    names_at, funcs_at, ords_at, strs = exp + 0x40, exp + 0x50, exp + 0x60, exp + 0x70
    struct.pack_into("<IIIII", img, exp + 20, 1, 1, funcs_at, names_at, ords_at)
    struct.pack_into("<I", img, funcs_at, func_rva)
    struct.pack_into("<I", img, names_at, strs)
    struct.pack_into("<H", img, ords_at, 0)
    img[strs:strs + len(func) + 1] = func.encode() + b"\0"
    img[func_rva:func_rva + len(code)] = code
    return bytes(img)


def reference(name: str, a: int, b: int, arg5: int = 7):
    return FUNCTIONS[name][1](a & M, b & M, arg5 & M)


if __name__ == "__main__":
    # Write every fixture to a folder (used by the native engine tests).
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "fixtures")
    out.mkdir(parents=True, exist_ok=True)
    for fn in FUNCTIONS:
        build(fn).save(str(out / f"{fn}.snap"))
    print(f"wrote {len(FUNCTIONS)} snapshots to {out}")
