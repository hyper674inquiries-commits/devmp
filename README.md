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
- **Concolic multi-path**, **memory-write capture**, **vm-enter enumeration**.
- **ASLR rebasing** + cross-process TEB (`NtQueryInformationThread`).
- Fast engine (byte-pattern dispatch, no per-instruction Capstone on the hot path).
- **Ghidra / IDA export** (annotations + patch-back stub).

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

```
unvmp snapshot --pid <pid> --tid <tid> --start <vm_enter_va> func.snap
unvmp trace    func.snap
python python/devirt.py func.snap --verify 16 --paths 6 --ghidra --ida -o func.ll
```

Output per run: `func_<reg>.ll` + `.s` (x86), a merged `func_cfg.ll(.s)` when the
function branches, a verification verdict, captured memory writes, and optional
Ghidra/IDA scripts.

List vm-enters:
```
python python/devirt.py image.snap --enumerate
```

No live target? Make a snapshot from any PE/ELF for testing:
```
python examples/make_snapshot_from_pe.py target.exe test.snap
```

## Validated against ground truth

`tests/` has small controllable VMs with known semantics; each validator prints
a PASS/FAIL verdict vs the real VM:

| fixture | function | validates |
|---|---|---|
| `mini_vm.c`      | `(a<b)?a+b:a^b`                   | CFG merge (1 branch) |
| `mini_vm2.c`     | `(a<b)?a+b:(a<100?a^b:a-b)`       | N-branch CFG (3 paths) — 3000/3000 |
| `mini_vm3.c`     | writes result to memory          | memory-store reconstruction — 2000/2000 |
| `mini_vm_call.c` | `helper(a+b)`                    | import resolution + call summaries — 2000/2000 |

## What it does / doesn't

Does: single- and multi-path functions, memory stores, resolved imports, ASLR,
and self-verifies the output.

Doesn't (yet): rebuild a runnable image (import resolver is done; OEP + loadable
PE reconstruction is not), Intel-PT / DBI stealth capture, whole-binary batch at
scale. See `docs/IMPROVEMENTS.md` for the exact status of each.

## Notes

For malware analysis and research on binaries you're authorized to touch. Run
untrusted targets in a VM/sandbox. Not for bypassing licensing on software you
don't own.

## Credits

Built on Unicorn, Capstone, Triton, and llvmlite. See `THIRD_PARTY-NOTICES.md`.
The C++ engine statically links Unicorn (GPL-2.0) — license binary releases
GPL-2.0.
