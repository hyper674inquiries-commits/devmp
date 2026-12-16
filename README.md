# unvmp

Dynamic devirtualizer for VMProtect (x64). Recovers protected functions as
LLVM IR / x86-64 by snapshotting a running process and emulating the VM, instead
of statically modelling the handlers. Works on builds that static tools choke on
(3.x, including recent).

Every lift is checked by **differential verification**: the tool re-runs the
real VM with random inputs and confirms the lifted result predicts it. You get a
`VERIFIED` / `MISMATCH` verdict, not a "trust me."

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
vcpkg install unicorn capstone triton llvm
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
```

Python lifter (no build):
```
pip install -r requirements.txt
```

## Usage

Devirtualize a function:
```
unvmp snapshot --pid <pid> --tid <tid> --start <vm_enter_va> func.snap
unvmp trace    func.snap
python python/devirt.py func.snap --verify 16 --paths 6 --ghidra --ida -o func.ll
```
Output: `func_<reg>.ll` + `.s` (x86), a merged `func_cfg.ll(.s)` when the
function branches, a verification verdict, captured memory writes, optional
Ghidra/IDA scripts.

List vm-enters:
```
python python/devirt.py image.snap --enumerate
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

## Validated against ground truth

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

## What it does / doesn't

Does: single- and multi-path functions, memory stores, resolved imports,
per-function runtime context, OEP recovery + import-table rebuild, ASLR, and
self-verifies the output.

Doesn't (yet): **Intel-PT** transparent capture (needs the CPU feature). The
rebuilt PE is structurally validated (parses, imports match, EP set) — running
it is a Windows step. See `docs/IMPROVEMENTS.md` for the exact status of each.

## Notes

For malware analysis and research on binaries you're authorized to touch. Run
untrusted targets in a VM/sandbox. Not for bypassing licensing on software you
don't own.

## Credits

Built on Unicorn, Capstone, Triton, and llvmlite. See `THIRD_PARTY-NOTICES.md`.
The C++ engine statically links Unicorn (GPL-2.0) — license binary releases
GPL-2.0.
