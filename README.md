# unvmp

Dynamic devirtualizer for VMProtect (x64). Runs on Linux and Windows:
analysis on either, snapshot capture of Windows and Linux processes. Instead of modelling each VM
handler, it snapshots a running process at a vm-enter, emulates the VM
from there, and recovers what the protected function computes as simplified
expressions, LLVM IR and x86-64.

Every result carries a verdict that says how far it was checked (see
[Verdicts](#verdicts)). Nothing is labelled VERIFIED unless independent runs of
the protected code agreed with it on every path.

## How it works

1. **Snapshot** a process stopped at a vm-enter: memory, the thread's registers
   (TEB on Windows, fs/gs base on Linux) and the module list (`vmp_devirt
   snapshot` on Windows or Linux, or `unvmp capture` on Linux).
2. **Trace** it in Unicorn to find the dispatch sites and confirm the function
   returns to its caller (`vmp_devirt trace` / `unvmp trace`).
3. **Lift** it under Triton with the function's arguments symbolic: Win64
   `rcx rdx r8 r9` plus stack arguments (or SysV for Linux fixtures), and any
   memory you name with `--sym-mem`.
4. **Simplify** each output with Triton's LLVM and solver simplifiers (and
   program synthesis), which undo the bit-sliced handler chains.
5. **Explore every path.** Each input-dependent decision on the path is
   negated and the solver finds inputs that take the other side. That covers
   both conditional jumps and the computed jumps VMProtect 3 uses to branch
   (a handler address picked from the flags).
6. **Merge** the paths into one LLVM function per output, optimize it to a
   single branch-free x86 function, and **verify** it by JIT-compiling it and
   comparing with fresh runs of the protected code on random inputs.

## Install

```
pip install -e .            # the `unvmp` command; Python 3.10+
pip install -e .[test]      # plus pytest, keystone-engine and unicorn for the tests
```

Native engine and snapshot capturer (C++17, CMake). On Linux:

```
sudo apt install build-essential cmake pkg-config
pip install unicorn
cmake -B build -S . -DUNICORN_ROOT=$(python -c "import unicorn,os;print(os.path.dirname(unicorn.__file__))")
cmake --build build -j
ctest --test-dir build                      # native tests, including a live ptrace capture
```

On Windows:

```
vcpkg install unicorn                       # or point UNICORN_ROOT at the `unicorn` wheel folder
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
ctest --test-dir build                      # native tests
```

The C++ `devirt` command is built only when libTriton is found. Without it,
use `unvmp lift`, which is the reference implementation.

## Usage

Capture a snapshot. Run the target in a disposable VM, stop it at the
vm-enter in a debugger, and note the PID, TID and address:

```
vmp_devirt snapshot --pid <pid> --tid <tid> --start <vm_enter_va> func.snap
vmp_devirt trace func.snap                  # reached vm-exit: yes?
```

On Linux the same command works (it needs ptrace rights: root, the parent,
or `kernel.yama.ptrace_scope=0`). `unvmp capture` can also run a program and
snapshot it when it reaches an address, without a debugger:

```
unvmp capture launch --break +0x1149 -o snaps -- ./target arg1   # +offset = PIE-relative
unvmp capture attach --pid 1234 -o now.snap                       # snapshot a running process
```

Find vm-enters, then devirtualize one:

```
unvmp enumerate func.snap
unvmp lift func.snap --start 0x140012345 -o out/func.ll --json out/func.json --ghidra --ida
```

`lift` prints the expression for each output, the verification of the single
path, and (when the function branches) the explored paths and the
verification of the merged function. It writes:

| file | contents |
|---|---|
| `func_<out>.ll`, `.ll.s` | one function per output (single-path functions) |
| `func_cfg.ll`, `.ll.s` | `devirt_<out>(inputs...)` merged over all paths |
| `func.json` | verdict, reasons, paths, external calls, stubs, outputs |
| `func_ghidra.py`, `func_ida.py` | comments with the recovered expressions |

Many entries at once: `unvmp batch snap --entries 0xA,0xB` (or no
`--entries` to use one stub per enumerated target).

Inputs follow the snapshot's platform: Win64 when it has a TEB in gs,
otherwise SysV (Linux). Useful options: `--calls summarize` (see below), `--abi win64|sysv|all`,
`--stack-args N`, `--sym-mem ADDR[:SIZE]`, `--paths N`, `--verify N`,
`--max`/`--timeout` per run. Exit status: 0 VERIFIED, 2 MISMATCH, 3 any other
verdict, 1 error.

## Verdicts

| verdict | meaning |
|---|---|
| VERIFIED | every output matched fresh runs on random inputs, across all paths, with nothing stubbed |
| PARTIAL | correct on its own path; other inputs take paths this lift does not cover |
| CONSISTENT | matched, but part of the path could not be checked: a `syscall`/`cpuid`/`rdtsc` got a fixed value, or exploration stopped before every branch was covered |
| UNVERIFIED | too few comparable trials, the run did not reach the vm-exit, or the lift depends on summarized calls |
| MISMATCH | at least one output differed; the report lists the inputs |

The reference runs execute the protected code from the snapshot in the same
emulator, including the code of called DLL functions. They are not runs on
the native CPU, so anything the emulator cannot reproduce (fixed instruction
results, missing OS state) is listed in the reasons, not hidden.

### External calls

By default (`--calls execute`) a call out of the protected module runs the
callee's code from the snapshot, so the lift contains its real effect and can
be verified. With `--calls summarize` the callee is skipped and its result
appears as a named unknown, for example `call_kernel32!GetTickCount_1` or
`call_libc!getpid_1`, with names taken from the PE export tables and ELF
dynamic symbol tables in the snapshot. That keeps expressions
short, but such lifts are never VERIFIED.

## Tests

```
pytest                      # Python: fixtures, lifting, verification, CFG, CLI, PE rebuild;
                            # on Linux also real GCC-built VMs and live ptrace captures
ctest --test-dir build      # native engine
```

The fixtures (`tests/fixtures.py`) are small VMs assembled with Keystone in
the shape of a VMProtect VM: vm-enter stubs, a table dispatcher, handlers, an
external DLL call, a store to memory, a stack argument, an `rdtsc`, and a
branch done by computed jump. Results are checked against plain Python
reference implementations, not only against the emulator. See
[tests/README.md](tests/README.md).

## Limits

- One function at a time. `batch` loops over entries, but each starts from the
  snapshot's register and memory state.
- Inputs are registers, stack arguments and the memory you list. Other memory
  the function reads keeps its snapshot value.
- Path exploration is bounded by `--paths` (default 32). If it stops early,
  the merged verdict says so.
- Intel PT capture is not implemented.
- `tools/pe_rebuild.py` rebuilds an import table and entry point. The rebuilt
  file is checked structurally; running it is up to you, in a VM.

## Notes

For malware analysis and research on binaries you are authorized to examine.
Capture and analyze untrusted targets only in a disposable VM. Not for
bypassing licensing of software you do not own.

Built on Unicorn, Capstone, Triton, llvmlite and pefile; see
[THIRD_PARTY-NOTICES.md](THIRD_PARTY-NOTICES.md). The native engine links
Unicorn (GPL-2.0), so distributed binaries are GPL-2.0.
