"""Linux snapshot capture with ptrace (x86-64).

Two ways to get a VMPSNAP1 snapshot of a Linux process:

  launch   start a program and snapshot it every time it reaches one of the
           given addresses (int3 breakpoints). Addresses are absolute, or
           `+0x1234` relative to the main executable's load base, which is
           what a PIE binary needs.
  attach   stop a running process (all threads), snapshot one thread now,
           and let it continue.

The snapshot holds every readable mapping (breakpoint bytes restored), the
thread's registers including fs_base/gs_base, and the file-backed modules.
Protections are stored as Windows PAGE_* values, like the native capturers.

Needs permission to ptrace: you are the parent (launch), root, or
kernel.yama.ptrace_scope is 0. Run untrusted programs only in a disposable VM.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import platform
import signal
from dataclasses import dataclass

from .snapshot import CTX_KEYS, Module, Region, Snapshot

PTRACE_TRACEME, PTRACE_PEEKDATA, PTRACE_POKEDATA = 0, 2, 5
PTRACE_CONT, PTRACE_SINGLESTEP, PTRACE_GETREGS, PTRACE_SETREGS = 7, 9, 12, 13
PTRACE_ATTACH, PTRACE_DETACH = 16, 17
PTRACE_SEIZE, PTRACE_INTERRUPT, PTRACE_GETEVENTMSG = 0x4206, 0x4207, 0x4201
PTRACE_O_TRACECLONE, PTRACE_O_TRACEEXEC, PTRACE_O_EXITKILL = 0x08, 0x10, 0x100000
PTRACE_EVENT_CLONE, PTRACE_EVENT_EXEC, PTRACE_EVENT_STOP = 3, 4, 128
WALL = 0x40000000                                           # __WALL: wait for every thread
MAX_REGION = 512 << 20


class CaptureError(RuntimeError):
    pass


class _Regs(ctypes.Structure):
    # struct user_regs_struct, x86-64 (asm/user_64.h)
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx",
        "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base",
        "gs_base", "ds", "es", "fs", "gs")]


def _libc():
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise CaptureError("Linux capture needs x86-64 Linux")
    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    libc.ptrace.restype = ctypes.c_long
    libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    return libc


class _Ptrace:
    def __init__(self):
        self.libc = _libc()

    def call(self, req, pid, addr=0, data=None, check=True):
        ctypes.set_errno(0)
        r = self.libc.ptrace(req, pid, ctypes.c_void_p(addr), data)
        err = ctypes.get_errno()
        if check and r == -1 and err:
            raise CaptureError(f"ptrace({req}) on {pid}: {os.strerror(err)}")
        return r

    def regs(self, pid) -> _Regs:
        r = _Regs()
        self.call(PTRACE_GETREGS, pid, 0, ctypes.byref(r))
        return r

    def set_regs(self, pid, r: _Regs):
        self.call(PTRACE_SETREGS, pid, 0, ctypes.byref(r))

    def peek(self, pid, addr) -> int:
        return self.call(PTRACE_PEEKDATA, pid, addr) & 0xFFFFFFFFFFFFFFFF

    def poke(self, pid, addr, value):
        self.call(PTRACE_POKEDATA, pid, addr, ctypes.c_void_p(value))


def _page_protection(perms: str) -> int:
    r, w, x = perms[0] == "r", perms[1] == "w", perms[2] == "x"
    if x:
        return 0x40 if w else (0x20 if r else 0x10)
    return 0x04 if w else (0x02 if r else 0x01)


@dataclass
class Mapping:
    lo: int
    hi: int
    perms: str
    offset: int
    path: str


def read_maps(pid: int) -> list[Mapping]:
    out = []
    with open(f"/proc/{pid}/maps") as f:
        for line in f:
            parts = line.split(maxsplit=5)
            if len(parts) < 5:
                continue
            lo, hi = (int(v, 16) for v in parts[0].split("-"))
            out.append(Mapping(lo, hi, parts[1], int(parts[2], 16), parts[5].strip() if len(parts) > 5 else ""))
    return out


def _read(pid: int, lo: int, size: int) -> list[tuple[int, bytes]]:
    """The readable runs of [lo, lo+size): bulk read, page by page on failure."""
    with open(f"/proc/{pid}/mem", "rb", 0) as mem:
        try:
            mem.seek(lo)
            data = mem.read(size)
            if data is not None and len(data) == size:
                return [(lo, data)]
        except OSError:
            pass
        runs, start, buf = [], None, bytearray()
        for page in range(lo, lo + size, 0x1000):
            try:
                mem.seek(page)
                chunk = mem.read(0x1000)
            except OSError:
                chunk = None
            if chunk and len(chunk) == 0x1000:
                if start is None:
                    start = page
                buf += chunk
            elif start is not None:
                runs.append((start, bytes(buf))); start, buf = None, bytearray()
        if start is not None:
            runs.append((start, bytes(buf)))
        return runs


def main_executable_base(pid: int) -> int:
    exe = os.path.realpath(f"/proc/{pid}/exe")
    bases = [m.lo for m in read_maps(pid) if m.path == exe]
    if not bases:
        raise CaptureError("main executable is not mapped yet")
    return min(bases)


def snapshot_process(pid: int, regs: _Regs, start: int = 0, restore: dict[int, int] | None = None) -> Snapshot:
    """Snapshot of `pid` as it is now (the caller keeps it stopped)."""
    regions, spans = [], {}
    for m in read_maps(pid):
        if m.path.startswith("/"):
            lo, hi = spans.get(m.path, (m.lo, m.hi))
            spans[m.path] = (min(lo, m.lo), max(hi, m.hi))
        if m.perms[0] != "r" or m.path in ("[vvar]", "[vvar_vclock]") or m.hi - m.lo > MAX_REGION:
            continue
        for base, data in _read(pid, m.lo, m.hi - m.lo):
            data = bytearray(data)
            for va, byte in (restore or {}).items():       # hide our own breakpoints
                if base <= va < base + len(data):
                    data[va - base] = byte
            regions.append(Region(base, bytes(data), _page_protection(m.perms)))
    modules = [Module(lo, hi - lo, os.path.basename(path)) for path, (lo, hi) in sorted(spans.items(), key=lambda kv: kv[1])]
    ctx = {k: 0 for k in CTX_KEYS}
    for k in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
              "r12", "r13", "r14", "r15", "rip", "fs_base", "gs_base"):
        ctx[k] = getattr(regs, k)
    ctx["rflags"] = regs.eflags
    snap = Snapshot(regions, modules, ctx, start_rip=start)
    holder = snap.module_at(start or ctx["rip"])
    snap.image_base = holder.base if holder else 0
    return snap


def _resolve(spec: str, base: int) -> int:
    return base + int(spec[1:], 0) if spec.startswith("+") else int(spec, 0)


def _event(status: int) -> int:
    """ptrace event number of a stop (0 for a plain signal-delivery-stop)."""
    return status >> 16


def launch(argv: list[str], breakpoints: list[str], out_dir: str, max_hits: int = 1,
           log=print) -> list[str]:
    """Run `argv`, snapshot at each breakpoint (up to `max_hits` per address).

    Every thread is traced: a breakpoint hit in any thread stops all the
    others before the snapshot, and they resume afterwards with any signal
    that arrived meanwhile. The program is stopped once every breakpoint has
    been captured, or when it exits."""
    return _Launcher(_Ptrace(), argv, breakpoints, out_dir, max_hits, log).run()


class _Launcher:
    def __init__(self, pt, argv, breakpoints, out_dir, max_hits, log):
        self.pt, self.argv, self.specs, self.out_dir = pt, argv, breakpoints, out_dir
        self.max_hits, self.log = max_hits, log
        self.threads: dict[int, str] = {}       # tid -> "running" | "stopped"
        self.pending: dict[int, int] = {}       # tid -> signal to deliver when it resumes
        self.orig: dict[int, int] = {}          # breakpoint va -> original byte
        self.hits: dict[int, int] = {}
        self.written: list[str] = []

    # ---- thread bookkeeping -------------------------------------------
    def resume(self, tid: int) -> None:
        sig = self.pending.pop(tid, 0)
        if self.pt.call(PTRACE_CONT, tid, 0, ctypes.c_void_p(sig) if sig else None, check=False) == -1:
            self.threads.pop(tid, None)          # it died while stopped
            return
        self.threads[tid] = "running"

    def gone(self, tid: int) -> None:
        self.threads.pop(tid, None)
        self.pending.pop(tid, None)

    def note_clone(self, tid: int) -> None:
        msg = ctypes.c_ulong()
        self.pt.call(PTRACE_GETEVENTMSG, tid, 0, ctypes.byref(msg), check=False)
        if msg.value:
            # Auto-attached: it reports its own PTRACE_EVENT_STOP before running.
            self.threads.setdefault(msg.value, "starting")

    def rewind_if_breakpoint(self, tid: int) -> bool:
        """A thread that hit one of our breakpoints while another was being
        handled: put rip back on the int3 so it traps again when resumed."""
        r = self.pt.regs(tid)
        if r.rip - 1 in self.orig and self.pt.peek(tid, r.rip - 1) & 0xFF == 0xCC:
            r.rip -= 1
            self.pt.set_regs(tid, r)
            return True
        return False

    def write_byte(self, tid: int, va: int, byte: int) -> None:
        word = self.pt.peek(tid, va)
        self.pt.poke(tid, va, (word & ~0xFF) | byte)

    def stop_others(self, keep: int) -> None:
        """Interrupt every running thread except `keep` and wait until each
        has reported a stop. Signals reported instead are kept for later."""
        waiting = set()
        for tid, state in list(self.threads.items()):
            if tid != keep and state == "running":
                if self.pt.call(PTRACE_INTERRUPT, tid, 0, None, check=False) == -1:
                    self.gone(tid)
                else:
                    waiting.add(tid)
        waiting |= {t for t, st in self.threads.items() if st == "starting"}
        while waiting:
            tid, status = os.waitpid(-1, WALL)
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                self.gone(tid); waiting.discard(tid)
                continue
            ev, sig = _event(status), os.WSTOPSIG(status)
            if ev == PTRACE_EVENT_CLONE:
                self.note_clone(tid)
                waiting |= {t for t, st in self.threads.items() if st == "starting"}
            elif ev == 0 and not (sig == signal.SIGTRAP and self.rewind_if_breakpoint(tid)):
                self.pending[tid] = sig            # a real signal: deliver it later
            self.threads[tid] = "stopped"
            waiting.discard(tid)

    # ---- breakpoints --------------------------------------------------
    def arm(self, tid: int) -> None:
        base = main_executable_base(tid)
        for spec in self.specs:
            va = _resolve(spec, base)
            word = self.pt.peek(tid, va)
            self.orig[va] = word & 0xFF
            self.pt.poke(tid, va, (word & ~0xFF) | 0xCC)
            self.hits[va] = 0

    def done(self) -> bool:
        return bool(self.hits) and all(n >= self.max_hits for n in self.hits.values())

    def on_breakpoint(self, tid: int, regs) -> None:
        hit = regs.rip - 1
        regs.rip = hit
        self.pt.set_regs(tid, regs)
        if self.hits[hit] >= self.max_hits:        # already captured enough: just run the real code
            self.write_byte(tid, hit, self.orig[hit])
            self.resume(tid)
            return
        self.stop_others(tid)
        snap = snapshot_process(tid, regs, hit, self.orig)
        path = os.path.join(self.out_dir, f"ctx_{hit:x}_{self.hits[hit]}.snap")
        snap.save(path)
        self.written.append(path)
        self.hits[hit] += 1
        self.log(f"[*] {hit:#x} hit {self.hits[hit]} in thread {tid}: rdi={regs.rdi:#x} rsi={regs.rsi:#x} "
                 f"rsp={regs.rsp:#x} ({len(self.threads)} threads stopped) -> {path}")
        # Step this thread over the original instruction while the others
        # stay stopped, so none of them can run past the missing int3.
        self.write_byte(tid, hit, self.orig[hit])
        for _ in range(64):
            if self.pt.call(PTRACE_SINGLESTEP, tid, 0, None, check=False) == -1:
                self.gone(tid); break
            _, status = os.waitpid(tid, WALL)
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                self.gone(tid); break
            ev, sig = _event(status), os.WSTOPSIG(status)
            if ev == 0 and sig == signal.SIGTRAP:
                break                                  # stepped
            if ev == 0:
                self.pending[tid] = sig                # signal arrived first: keep it, step again
            # an event stop (late interrupt, clone) just means step again
        if self.hits[hit] < self.max_hits and self.threads:
            self.write_byte(next(iter(self.threads)), hit, 0xCC)
        for t, state in list(self.threads.items()):
            if state == "stopped" or t == tid:
                self.resume(t)

    # ---- main loop ----------------------------------------------------
    def run(self) -> list[str]:
        os.makedirs(self.out_dir, exist_ok=True)
        go_r, go_w = os.pipe()
        pid = os.fork()
        if pid == 0:                                   # child: wait until traced, then exec
            try:
                os.close(go_w)
                os.read(go_r, 1)
                os.execvp(self.argv[0], self.argv)
            finally:
                os._exit(127)
        os.close(go_r)
        try:
            opts = PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL
            self.pt.call(PTRACE_SEIZE, pid, 0, ctypes.c_void_p(opts))
            self.threads[pid] = "running"
            os.write(go_w, b"x")
            os.close(go_w); go_w = -1
            armed = False
            while self.threads and not self.done():
                tid, status = os.waitpid(-1, WALL)
                if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                    self.gone(tid)
                    if tid == pid:
                        break
                    continue
                self.threads[tid] = "stopped"
                ev, sig = _event(status), os.WSTOPSIG(status)
                if ev == PTRACE_EVENT_EXEC:
                    if armed:
                        self.log("[!] the program exec'd another image; breakpoints no longer apply")
                        break
                    self.arm(tid); armed = True
                elif ev == PTRACE_EVENT_CLONE:
                    self.note_clone(tid)
                elif ev == 0 and sig == signal.SIGTRAP and armed:
                    r = self.pt.regs(tid)
                    if r.rip - 1 in self.orig:
                        self.on_breakpoint(tid, r)
                        continue
                    self.pending[tid] = sig                  # the program's own trap
                elif ev == 0:
                    self.pending[tid] = sig                  # pass real signals on
                # PTRACE_EVENT_STOP (new thread, group stop, stale interrupt): just continue
                self.resume(tid)
            if not armed:
                raise CaptureError(f"{self.argv[0]} did not start")
        finally:
            if go_w != -1:
                os.close(go_w)
            try:
                os.kill(pid, signal.SIGKILL)
                while True:                               # reap the process and every thread
                    os.waitpid(-1, WALL)
            except (ProcessLookupError, ChildProcessError):
                pass
        return self.written


def attach(pid: int, tid: int | None, out_path: str, start: int = 0) -> str:
    """Stop every thread of `pid`, snapshot `tid` (default: pid), resume."""
    pt = _Ptrace()
    tid = tid or pid
    tids = [int(t) for t in os.listdir(f"/proc/{pid}/task")]
    if tid not in tids:
        raise CaptureError(f"thread {tid} does not belong to process {pid}")
    stopped: dict[int, int] = {}                            # tid -> signal to hand back on detach
    try:
        for t in tids:
            # SEIZE+INTERRUPT, not ATTACH: ATTACH queues a SIGSTOP that stops the
            # process after detach if another signal's stop is reported first.
            if pt.call(PTRACE_SEIZE, t, 0, None, check=False) == -1:
                continue
            if pt.call(PTRACE_INTERRUPT, t, 0, None, check=False) == -1:
                pt.call(PTRACE_DETACH, t, 0, None, check=False)
                continue
            _, status = os.waitpid(t, 0x40000000)            # __WALL: also wait for non-leader threads
            # A signal-delivery-stop (no event bits) must be re-injected or it is lost.
            stopped[t] = os.WSTOPSIG(status) if os.WIFSTOPPED(status) and status >> 16 == 0 else 0
        if tid not in stopped:
            raise CaptureError(f"could not stop thread {tid}: run as root or relax kernel.yama.ptrace_scope")
        snap = snapshot_process(pid, pt.regs(tid), start)
        snap.save(out_path)
        return out_path
    finally:
        for t, sig in stopped.items():
            pt.call(PTRACE_DETACH, t, 0, ctypes.c_void_p(sig) if sig else None, check=False)
