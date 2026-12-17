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

## Linux helpers

`make_snap_elf.py`, `ctx_capture.py` (ptrace context capture), `oep_find.py`
(write-then-execute OEP finder) and `batch.py` work on the C fixtures
(`*.c`) built with GCC on Linux. They are not part of the automatic suites.
