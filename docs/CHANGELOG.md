# Changelog

## 2.1.0 — Linux

### Threads and signals (after the first Linux test run)
- `unvmp capture launch` follows every thread (PTRACE_SEIZE with
  PTRACE_O_TRACECLONE). A breakpoint hit in any thread stops all the others
  before the snapshot; threads that hit a breakpoint at the same time are
  rewound and take their turn. Before, only the main thread was traced, so a
  hit in a worker thread killed the program with no snapshot.
- Signals reported while threads are being stopped, or during the step over
  a breakpoint, are delivered when the thread resumes; before, a signal
  during the step could be lost.
- From the Linux test report: the single-path verdict now measures
  comparable trials against the trials that took its path; `capture launch`
  no longer resumes a running target twice or swallows the program's own
  SIGTRAP; the native capturer and `capture attach` hand back signals that
  arrive during the capture, and `attach` uses PTRACE_SEIZE so it cannot
  leave the target stopped; `info` shows `fs_base`.

### Added
- Linux snapshot capture in the native tool (`vmp_devirt snapshot`): stops
  every thread with ptrace, reads each readable mapping with
  `process_vm_readv` (page by page when part is unreadable), records the
  thread's registers with fs/gs base and the file-backed modules, then
  releases the threads.
- `unvmp capture launch` (run a program, snapshot it at absolute or
  PIE-relative breakpoints) and `unvmp capture attach` (snapshot a running
  process), replacing the old `tests/ctx_capture.py` logic.
- Call targets in Linux snapshots are named from ELF dynamic symbol tables
  (DT_HASH and DT_GNU_HASH, PIE and fixed-address images).
- Linux tests on real GCC-built binaries and live captures, a native Linux
  capture test, and CI on Ubuntu and Windows.

### Fixed
- Snapshot protections are Windows `PAGE_*` values on every platform; the old
  ELF helpers wrote raw ELF flags (or a constant), so readable data could look
  executable to the vm-enter search.
- `make_snap_elf.py` refused nothing: it now rejects PIE binaries with a
  pointer to `unvmp capture`, instead of writing a snapshot at the wrong base.
- The old capture script hardcoded `/tmp` and `libc.so.6` and ignored PIE.
- CMake finds Unicorn through pkg-config or a pip wheel on Linux, links
  threads and libdl, and sets an rpath for the wheel's shared object.
- The PE-rebuild tests skip on systems whose Python is not a PE file.

## 2.0.0

### Fixed
- **Native engine never detected the vm-exit.** The module span covered every
  captured region (the whole process), so the return to the caller always
  looked "inside the VM". The span is now the protected module, and the exit
  is the return address on entry, which also works when the caller is in the
  same module.
- **Endless fault loop.** When the 1 MiB block around an unmapped address
  overlapped mapped memory, the map failed but the hook still returned
  "retry". The engine now falls back to one page, reports a fault if that
  fails too, and stops after a configurable number of on-demand mappings.
- **`syscall`/`cpuid`/`rdtsc` were not stubbed in the native engine** (Unicorn
  ran `cpuid`/`rdtsc` natively, and `syscall` never reached the invalid-
  instruction hook). All three now get the same fixed results in the C++
  engine, the C++ lifter and the Python driver.
- **C++ lifter stopped at the first external call.** It now steps over it and
  makes the caller-saved registers fresh unknowns, never zero. Expression
  text is filled in, and `devirt` warns when the trace did not reach the exit.
- **vm-enter enumeration missed VMProtect 3.x.** Both `push imm32; jmp rel32`
  and `push imm32; call rel32` are found, in executable regions only, grouped
  by target.
- **Branches made by computed jumps were ignored.** Path exploration only
  negated two-way conditional jumps; VMProtect 3 handlers branch by jumping
  to an address picked from the flags. Every input-dependent decision is now
  explored.
- **Verification could report VERIFIED on one passing trial**, checked only
  `rax`, ignored stack arguments, and compared against an emulation that
  shared the lift's stubs. See "Verification" below.
- **Snapshot loading** checked nothing: a truncated or corrupt file gave
  zero-filled data or a huge allocation. Both readers now validate every
  count and length, and reject trailing bytes.
- **Snapshot capture**: resumed every thread it could open afterwards, so a
  thread that was not suspended by it (started during the capture, or held by
  the debugger) could be resumed; never checked that the TID belongs to the PID; dropped
  a whole region when its read failed; accepted 32-bit targets;
  picked the first module as the protected one even when the vm-enter was
  elsewhere.
- **`--llc` ran through the shell** with the output path inside the command
  line. It now starts `llc` directly.
- **`tools/pe_rebuild.py`** overwrote section data when the header had no
  room (it printed a warning and wrote anyway), and assumed each DLL's IAT
  slots were consecutive and sorted.
- **IDA/Ghidra scripts** embedded expressions without escaping.

### Verification
- All output registers and output memory stores are compared, not just `rax`.
- Trials count only when the inputs follow the lifted path. A single-path lift
  of a branching function is PARTIAL; only the merged function can be VERIFIED.
- New verdicts: PARTIAL, and CONSISTENT for results that depend on stubbed
  instructions, summarized calls or incomplete exploration, with the reasons
  listed.
- A minimum number of passing trials is required.

### Added
- `unvmp` Python package and command (`info`, `enumerate`, `trace`, `lift`,
  `batch`) with one shared stepping loop. Replaces three diverging copies
  (`devirt.py`, `devirt2.py`, `devirt_snap.py`, now thin aliases) and the
  validators that each re-implemented it.
- Win64 and SysV argument sets, stack arguments and `--sym-mem` inputs.
- External calls run the callee from the snapshot (default) or are summarized
  as named unknowns from the PE export tables (`--calls summarize`).
- Better simplification: Triton's LLVM-based simplifier (bit-sliced chains
  become plain `bvxor`/`bvadd`), then the solver simplifier and synthesis.
- The merged CFG is optimized into one branch-free function per output.
- JSON reports and exit codes for scripting.
- Native `info` and `trace --json`, stop reasons, stub and mapping counters.
- Test suite: Keystone-assembled VM fixtures checked against Python reference
  implementations (pytest), and native engine tests (ctest).
- `pyproject.toml`; the native build no longer needs Capstone.
