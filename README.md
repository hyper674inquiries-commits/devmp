# unvmp

Dynamic devirtualizer for VMProtect (x64). Instead of modelling each VM
handler, it snapshots a running process at a vm-enter, emulates the VM
from there, and recovers what the protected function computes as simplified
expressions, LLVM IR and x86-64.

Every result carries a verdict that says how far it was checked (see
[Verdicts](#verdicts)). Nothing is labelled VERIFIED unless independent runs of
the protected code agreed with it on every path.

## How it works

1. Snapshot the target process at a vm-enter (memory + thread context).
2. Load the snapshot into Unicorn, trace the VM, find the dispatcher and the
   function's vm-exit.
3. Re-run under Triton with symbolic inputs; build the output expressions.
4. `synthesize` + `simplify` collapse the ADD/NOR handler chains back to real ops.
5. If the function branches, enumerate every path (iterative concolic) and merge
   them into one function with nested LLVM `select`s.
6. Lift to LLVM IR, lower to x86 with llvmlite. Verify.

## Features

- **Differential verification** — sound; correctly fails a path-incomplete lift.
- **N-branch CFG reconstruction** — concolic path enumeration → nested selects,
  re-verified against the VM.
- **Memory-store reconstruction** — isolates output stores from VM scratch,
  lifts the stored value, verifies against the VM's real memory.
- **Import resolution (IAT)** — maps call targets to `module!name` from the
  symbol/export table.
- **External-call summaries** — resolved calls kept as named functions over
  their args (`helper(a+b)`), not inlined or concretized.
- **OEP recovery + image rebuild** — write-then-execute OEP finder; rebuilds a
  standalone PE with a reconstructed import table and EP=OEP.
- **Per-function context capture** — a ptrace breakpoint capturer dumps each
  function's real runtime context (registers + live memory), so pointer-arg /
  stateful functions devirt correctly. Doubles as a Linux live-process
  snapshotter.
- **Whole-binary batch** — devirt every function entry, per-function verdicts.
- Concolic multi-path, memory-write capture, vm-enter enumeration, ASLR
  rebasing + cross-process TEB, fast engine (byte-pattern dispatch),
  Ghidra / IDA export.

## Build

Engine (C++):
```
pip install -e .            # the `unvmp` command; Python 3.10+
pip install -e .[test]      # plus pytest, keystone-engine and unicorn for the tests
```

Native engine and snapshot capturer (C++17, CMake):

```
vcpkg install unicorn                       # or point UNICORN_ROOT at the `unicorn` wheel folder
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
ctest --test-dir build                      # native tests
```

The C++ `devirt` command is built only when libTriton is found. Without it,
use `unvmp lift`, which is the reference implementation.

## Usage

Devirtualize a function:
```
vmp_devirt snapshot --pid <pid> --tid <tid> --start <vm_enter_va> func.snap
vmp_devirt trace func.snap                  # reached vm-exit: yes?
```
Output: `func_<reg>.ll` + `.s` (x86), a merged `func_cfg.ll(.s)` when the
function branches, a verification verdict, captured memory writes, optional
Ghidra/IDA scripts.

```
unvmp enumerate func.snap
unvmp lift func.snap --start 0x140012345 -o out/func.ll --json out/func.json --ghidra --ida
```

Capture real per-function contexts (Linux), then batch-devirt:
```
python tests/ctx_capture.py ./target 0x<fn1> 0x<fn2> ...
python tests/batch.py ./target image.snap
```

Recover OEP and rebuild an unpacked image:
```
python tests/oep_find.py ./unpacked 0x<stub_entry>      # finds OEP
python tools/pe_rebuild.py dumped.exe rebuilt.exe        # rebuild IAT + set OEP
```

No live target? Make a snapshot from any PE/ELF for testing:
```
python examples/make_snapshot_from_pe.py target.exe test.snap
```

| file | contents |
|---|---|
| `func_<out>.ll`, `.ll.s` | one function per output (single-path functions) |
| `func_cfg.ll`, `.ll.s` | `devirt_<out>(inputs...)` merged over all paths |
| `func.json` | verdict, reasons, paths, external calls, stubs, outputs |
| `func_ghidra.py`, `func_ida.py` | comments with the recovered expressions |

`tests/` has small controllable VMs/functions with known semantics; each
validator prints a PASS/FAIL verdict vs the real program:

| fixture | checks |
|---|---|
| `mini_vm.c`      | CFG merge (1 branch) |
| `mini_vm2.c`     | N-branch CFG (3 paths) — 3000/3000 |
| `mini_vm3.c`     | memory-store reconstruction — 2000/2000 |
| `mini_vm_call.c` | import resolution + call summaries — 2000/2000 |
| `oep_fixture.c`  | OEP auto-recovery — exact match |
| `batch_fixture.c`| whole-binary batch — 4/4 verified |
| `ctx_fixture.c`  | per-function context capture — exact (60/70) |

## Verdicts

Does: single- and multi-path functions, memory stores, resolved imports,
per-function runtime context, OEP recovery + import-table rebuild, ASLR, and
self-verifies the output.

Doesn't (yet): **Intel-PT** transparent capture (needs the CPU feature). The
rebuilt PE is structurally validated (parses, imports match, EP set) — running
it is a Windows step. See `docs/IMPROVEMENTS.md` for the exact status of each.

### External calls

By default (`--calls execute`) a call out of the protected module runs the
callee's code from the snapshot, so the lift contains its real effect and can
be verified. With `--calls summarize` the callee is skipped and its result
appears as a named unknown, for example `call_kernel32!GetTickCount_1`, with
names taken from the PE export tables in the snapshot. That keeps expressions
short, but such lifts are never VERIFIED.

## Tests

```
pytest                      # Python: fixtures, lifting, verification, CFG, CLI, PE rebuild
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
