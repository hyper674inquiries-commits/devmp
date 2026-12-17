# Tests

```
pip install -e .[test]
pytest                       # Python suite
cmake -B build -S . -DUNICORN_ROOT=... && cmake --build build && ctest --test-dir build
```

## Fixtures (`fixtures.py`)

Snapshots of a small bytecode VM, assembled with Keystone and built in
memory. No compiler or live process is needed. The VM has the shape of a
VMProtect VM: `push imm32; call` (or `jmp`) vm-enter stubs, a dispatcher that
ends in `jmp [table+op*8]`, and handlers that jump back to it. The return
address lies inside the protected module, the case the old native engine
could not detect.

| fixture | function | exercises |
|---|---|---|
| `linear` | `(a + b) ^ 0x5a` | lifting, simplification |
| `branch` | `a < b ? a + b : a - b` | conditional-jump branch, PARTIAL vs merged VERIFIED |
| `branch3` | `a < b ? a + b : (a < 100 ? a ^ 0x33 : a - b)` | three paths |
| `selj` | `a < b ? a + b : a - b`, no conditional jump | branch by computed jump (VMProtect 3 style) |
| `call` | `helper(a + b)`, `helper` in another module | external call execute/summarize, export names |
| `store` | writes the result to memory | output-store recovery |
| `stackarg` | `a + arg5` | Win64 stack arguments |
| `tsc` | `(a + b) ^ rdtsc` | stubbed instruction, CONSISTENT |

`python tests/fixtures.py DIR` writes them all as `.snap` files (the native
tests use this).

Every lift is checked against the plain Python reference in `FUNCTIONS`, not
only against the emulator. Negative tests make sure a tampered lift is
reported as MISMATCH and an incomplete path exploration is never VERIFIED.

## Linux

On x86-64 Linux with GCC, `test_linux.py` builds the C fixtures (`*.c`) and
checks, against their C oracles:

- the real computed-goto VMs (`mini_vm*.c`) merge to a VERIFIED function;
- `unvmp lift` works on an ELF snapshot;
- `unvmp capture launch` on a PIE binary with a `+offset` breakpoint captures
  the right arguments and fs base, and the capture names libc functions;
- `unvmp capture attach` snapshots a running process and leaves it running;
- `capture launch` on a multi-threaded program (`threads_fixture.c`) captures
  hits that happen only in worker threads, stops every thread for each
  snapshot, ends when the program exits first, and loses no signal.

The native suite (`ctest`) also captures a forked child with the Linux
capturer. `test_elf_resolve.py` checks ELF symbol naming on synthetic images
on every OS. CI (`.github/workflows/ci.yml`) runs everything on Ubuntu and
Windows.

Helpers: `make_snap_elf.py` (snapshot of a non-PIE ELF without running it),
`ctx_capture.py` (wrapper for `unvmp capture launch`), `oep_find.py`
(write-then-execute OEP finder) and `batch.py`.
