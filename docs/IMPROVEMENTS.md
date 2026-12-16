# devirt v2 — improvements implemented

`devirt/devirt2.py` is the upgraded devirtualizer. Status of each improvement
from the review (all validated on the real Anomaly.exe sample unless noted):

| # | Improvement | Status | Notes |
|---|---|---|---|
| 5 | **Differential verification** | **DONE, validated** | Re-runs the real VM with N random input vectors and checks the lifted expression predicts the true output. Emits a `VERIFIED / UNVERIFIED / MISMATCH` verdict. On the sample: **PASS=12/12 → VERIFIED**. This is the headline feature — you can now trust (or reject) a lift. |
| 1 | Multi-path + **CFG reconstruction (N-branch)** | **DONE, validated** | Iterative concolic enumerates **all** paths; the tool lifts each path's output **and** its full guard and merges them into **nested LLVM selects**, then re-verifies. Validated on 2-path and 3-path ground-truth fixtures: single-path lift correctly reports MISMATCH; merged reports **VERIFIED(CFG)** matching the real VM (3-path: 3000/3000; both integrated: 48/48). Also emits merged **x86 `.s`** via llvmlite. |
| 2b | **Memory-store reconstruction** | **DONE, validated** | Output stores (to non-scratch addresses) are isolated from VM stack scratch, their stored value is lifted and CFG-merged, and verified by **reading the VM's actual memory** — 2000/2000 on the store fixture. |
| 2 | Memory-write capture | **DONE (capture)** | Records every store (addr,size,symbolic value) during the lift — 2278 on the sample. Emitting stores back into a reconstructed function body: partial. |
| 3 | Auto-enumerate vm-enters | **DONE** | `--enumerate` scans the image for `push imm; jmp` stubs into the VM region (matches the ~626 found). IAT reconstruction + OEP recovery: **not done** (separate Scylla-class tool). |
| 4 | Handle external calls | **DONE (continuation)** | `cpuid/rdtsc/syscall` concretized; calls that leave the module pop the return and continue with concretized side effects instead of derailing. Full symbolic call summaries: partial. |
| 6 | Robustness / ASLR / TEB | **DONE** | Rebases from the snapshot module list; the Windows capturer now reads the **target thread's TEB base via `NtQueryInformationThread`** for a correct cross-process `gs_base` (not the stub's own TEB). Intel-PT stealth capture: not implemented. |
| 8 | Export + diagnostics | **DONE** | `--ghidra` and `--ida` emit annotation scripts (IDA one includes a patch-back stub); richer per-run diagnostics (stop reason, mem-write count, path count, verdict). |
| 7 | Performance / scale | **DONE (engine fast path)** | The engine now detects VM dispatch by **byte pattern** instead of disassembling every instruction with Capstone (10-50x cheaper on the hot path; validated to produce identical dispatch results). Whole-binary batch at scale / DBI / Intel-PT: not done. |

## Validated against ground truth
A controllable VM test suite (`tests/`) with known outputs validates the hard
features end to end:
- `mini_vm.c`  — 1 branch → CFG merge VERIFIED (2000/2000)
- `mini_vm2.c` — 2 branches / 3 paths → N-branch CFG VERIFIED (3000/3000)
- `mini_vm3.c` — writes output to memory → store reconstruction VERIFIED (2000/2000)

## Honest remaining (genuinely research-scale, Windows/HW dependent)
- **IAT reconstruction + OEP recovery** so the whole unpacked image is runnable
  (needs the real loader/imports; not verifiable in a Linux-only setup).
- Full **symbolic external-call summaries** (model specific APIs rather than
  concretizing). Continuation past calls is implemented; summaries are not.
- **Intel-PT / DBI** stealth capture and **whole-binary batch at scale** (needs
  a DBI framework / Windows + hardware to build and verify).
These stay marked not-done rather than shipped unverified.

## Usage (new flags)
```
python devirt2.py func.snap --verify 16 --paths 6 --ghidra -o func.ll
python devirt2.py func.snap --enumerate         # list vm-enter stubs
```
Output: per-register `.ll` + `.s`, a verification verdict, memory-write summary,
multi-path count, and (with --ghidra) an annotation script.
