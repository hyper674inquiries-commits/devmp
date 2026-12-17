"""Linux end-to-end tests: real ELF binaries built with GCC, real ptrace
captures. Skipped on other systems and when GCC is missing."""
import os
import platform
import random
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
pytestmark = pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "x86_64" or not shutil.which("gcc"),
    reason="needs x86-64 Linux with gcc")

from unvmp import cli  # noqa: E402
from unvmp.emu import Emulator  # noqa: E402
from unvmp.cfg import explore, merge, verify_merged  # noqa: E402
from unvmp.lift import lift  # noqa: E402
from unvmp.resolve import Resolver, elf_functions  # noqa: E402
from unvmp.snapshot import load  # noqa: E402
from unvmp.verify import PARTIAL, VERIFIED, verify_lift  # noqa: E402

M = (1 << 64) - 1


def gcc(tmp_path, source, *flags, name=None):
    out = tmp_path / (name or Path(source).stem)
    subprocess.run(["gcc", "-O1", "-fcf-protection=none", *flags, str(HERE / source), "-o", str(out)], check=True)
    return str(out)


def symbol(binary, name):
    return next(va for va, n in elf_functions(binary).items() if n == name)


@pytest.fixture(scope="module")
def make_snap_elf():
    sys.path.insert(0, str(HERE))
    import make_snap_elf as m
    return m


def oracle2(a, b):
    return ((a + b) if a < b else ((a ^ b) if a < 100 else (a - b))) & M


def test_computed_goto_vm_merges_to_verified(tmp_path, make_snap_elf):
    binary = gcc(tmp_path, "mini_vm2.c", "-no-pie", "-fno-pic")
    snap = make_snap_elf.build(binary, symbol(binary, "vm_run"), 3, 5)
    emu = Emulator(snap)                       # no TEB in gs: SysV inputs
    assert emu.abi == "sysv"
    single = verify_lift(lift(emu))
    assert single.verdict == PARTIAL           # three paths, one lifted
    ex = explore(emu)
    assert ex.complete and len(ex.paths) == 3
    merged = merge(ex)
    assert verify_merged(ex, merged).verdict == VERIFIED
    # Independent oracle through the JIT-compiled merged function.
    import ctypes
    import llvmlite.binding as llvm
    from unvmp.cfg import _keep_alive, _llvm
    _llvm()
    engine = llvm.create_mcjit_compiler(llvm.parse_assembly(merged.ir), llvm.Target.from_default_triple().create_target_machine())
    engine.finalize_object(); _keep_alive.append(engine)
    fn = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_uint64] * len(merged.inputs)))(engine.get_function_address("devirt_rax"))
    rnd = random.Random(4)
    for _ in range(500):
        a, b = (rnd.choice([rnd.getrandbits(64), rnd.randrange(200)]) for _ in range(2))
        args = {"in_rdi": a, "in_rsi": b}
        assert fn(*[args.get(i, 0) for i in merged.inputs]) == oracle2(a, b)


def test_cli_lift_on_elf_fixture(tmp_path, make_snap_elf):
    binary = gcc(tmp_path, "mini_vm.c", "-no-pie", "-fno-pic")
    snap_path = tmp_path / "m.snap"
    make_snap_elf.build(binary, symbol(binary, "vm_run")).save(str(snap_path))
    rc = cli.main(["lift", str(snap_path), "--elf-symbols", binary, "-o", str(tmp_path / "out" / "m.ll"), "--verify", "16"])
    assert rc == 0                              # VERIFIED (merged)


def test_capture_launch_pie_with_offset(tmp_path):
    # -O0: at -O1 GCC may call a constant-propagated clone of f_sel, so the
    # breakpoint on f_sel itself would never be hit.
    binary = gcc(tmp_path, "batch_fixture.c", "-O0", "-fPIE", "-pie")
    offset = symbol(binary, "f_sel")            # PIE: symbol value is an offset
    written = cli.main(["capture", "launch", "--break", f"+{offset:#x}", "-o", str(tmp_path / "caps"), "--", binary])
    assert written == 0
    snaps = list((tmp_path / "caps").glob("*.snap"))
    assert len(snaps) == 1
    snap = load(str(snaps[0]))
    assert snap.ctx["rdi"] == 5 and snap.ctx["rsi"] == 6     # main() calls f_sel(5,6)
    assert snap.ctx["fs_base"] != 0
    assert any(r.executable for r in snap.regions) and any(not r.executable for r in snap.regions)
    emu = Emulator(snap)
    assert emu.abi == "sysv" and emu.mod_lo <= snap.start_rip < emu.mod_hi
    ex = explore(emu)
    assert verify_merged(ex, merge(ex)).verdict == VERIFIED
    # The live capture names libc functions from its dynamic symbol table.
    names = Resolver.from_snapshot(snap).names.values()
    assert any(n.startswith("libc!") for n in names)


def test_capture_attach_running_process(tmp_path):
    src = tmp_path / "sleeper.c"
    src.write_text("#include <unistd.h>\nint main(void){ for(;;) pause(); }\n")
    binary = tmp_path / "sleeper"
    subprocess.run(["gcc", str(src), "-o", str(binary)], check=True)
    proc = subprocess.Popen([str(binary)])
    try:
        time.sleep(0.2)
        out = tmp_path / "attached.snap"
        rc = cli.main(["capture", "attach", "--pid", str(proc.pid), "-o", str(out)])
        if rc != 0 and Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip() not in ("0",) and os.geteuid() != 0:
            pytest.skip("ptrace_scope forbids attaching to a non-child process")
        assert rc == 0
        snap = load(str(out))
        assert snap.ctx["rip"] and snap.modules
        assert proc.poll() is None              # still running after detach
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait()


def test_capture_launch_follows_worker_threads(tmp_path):
    binary = gcc(tmp_path, "threads_fixture.c", "-O0", "-fPIE", "-pie", "-pthread")
    offset = symbol(binary, "f_work")
    from unvmp.linux_capture import launch
    lines = []
    written = launch([binary], [f"+{offset:#x}"], str(tmp_path / "caps"), max_hits=4, log=lines.append)
    assert len(written) == 4, lines                     # main() never calls f_work: all hits are workers
    snaps = [load(p) for p in written]
    assert sorted(s.ctx["rdi"] for s in snaps) == [0, 1, 2, 3]
    assert all(s.ctx["rsi"] == 100 for s in snaps)
    # Each hit happened in a worker thread and stopped the whole process.
    assert all("in thread" in line for line in lines)
    assert all(int(line.split("(")[1].split()[0]) >= 2 for line in lines), lines
    ex = explore(Emulator(snaps[0]))
    assert verify_merged(ex, merge(ex)).verdict == VERIFIED


def test_capture_launch_ends_when_program_exits_first(tmp_path):
    binary = gcc(tmp_path, "threads_fixture.c", "-O0", "-fPIE", "-pie", "-pthread")
    offset = symbol(binary, "f_work")
    from unvmp.linux_capture import launch
    t0 = time.monotonic()
    written = launch([binary], [f"+{offset:#x}"], str(tmp_path / "caps"), max_hits=50, log=lambda *_: None)
    assert len(written) == 4                            # only 4 calls happen, then the program exits
    assert time.monotonic() - t0 < 60


def test_capture_launch_keeps_signals_while_threads_are_stopped(tmp_path):
    # The fixture exits 3 unless its SIGUSR1 handler ran exactly once. Let it
    # run to completion under the tracer (every breakpoint re-armed) and check
    # it exited normally, i.e. no signal was lost or duplicated.
    binary = gcc(tmp_path, "threads_fixture.c", "-O0", "-fPIE", "-pie", "-pthread")
    offset = symbol(binary, "f_work")
    from unvmp import linux_capture
    exit_codes = []
    real_waitpid = os.waitpid

    def spy(pid, opts):
        tid, status = real_waitpid(pid, opts)
        if os.WIFEXITED(status):
            exit_codes.append((tid, os.WEXITSTATUS(status)))
        return tid, status
    linux_capture.os.waitpid = spy
    try:
        linux_capture.launch([binary], [f"+{offset:#x}"], str(tmp_path / "caps"), max_hits=50, log=lambda *_: None)
    finally:
        linux_capture.os.waitpid = real_waitpid
    assert any(code == 0 for _, code in exit_codes), exit_codes
