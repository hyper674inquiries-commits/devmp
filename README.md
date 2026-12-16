# unvmp

Dynamic devirtualizer for VMProtect (x64). Recovers protected functions as
LLVM IR / x86-64 by snapshotting a running process and emulating the VM, instead
of trying to statically model the handlers. Works on builds that static tools
choke on (3.x, including recent).

## How it works

1. Snapshot the target process at a vm-enter (memory + thread context).
2. Load the snapshot into Unicorn and trace the VM to find the dispatcher and
   the function's vm-exit.
3. Re-run under Triton with symbolic inputs, build the output expressions.
4. `synthesize` + `simplify` collapse the ADD/NOR handler chains back to real ops.
5. Lift to LLVM IR, lower to x86 with llvmlite.

Every lift is checked by differential verification: it re-runs the VM with
random inputs and confirms the lifted expression predicts the real output. You
get a VERIFIED / MISMATCH verdict, not a "trust me."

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
python python/devirt2.py func.snap --verify 16 --ghidra --ida -o func.ll
```

Output: per-register `.ll` + `.s`, a verification verdict, captured memory
writes, and optional Ghidra/IDA annotation scripts.

List vm-enters:
```
python python/devirt2.py image.snap --enumerate
```

Make a test snapshot from any PE (no live target needed):
```
python examples/make_snapshot_from_pe.py target.exe test.snap
```

## What it does / doesn't

- Devirtualizes one function's executed path at a time. Run multiple snapshots /
  inputs for full branch coverage (concolic path discovery is built in).
- Captures memory writes, handles external calls, rebases for ASLR, reads the
  target TEB cross-process for correct `gs_base`.
- Not a whole-binary rebuild. No IAT reconstruction or OEP recovery yet, and no
  full CFG merge (single-path symbolic). See `docs/IMPROVEMENTS.md`.

## Notes

For malware analysis and research on binaries you're authorized to touch. Run
untrusted targets in a VM/sandbox. Not for bypassing licensing on software you
don't own.

## Credits

Built on Unicorn, Capstone, Triton, and llvmlite. See `THIRD_PARTY-NOTICES.md`.
