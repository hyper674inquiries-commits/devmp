# devirt v2 — improvements implemented

`devirt/devirt2.py` is the upgraded devirtualizer. Status of each improvement
from the review (all validated on the real Anomaly.exe sample unless noted):

| # | Improvement | Status | Notes |
|---|---|---|---|
| 5 | **Differential verification** | **DONE, validated** | Re-runs the real VM with N random input vectors and checks the lifted expression predicts the true output. Emits a `VERIFIED / UNVERIFIED / MISMATCH` verdict. On the sample: **PASS=12/12 → VERIFIED**. This is the headline feature — you can now trust (or reject) a lift. |
| 1 | Multi-path exploration | **DONE (concolic)** | Collects the lift path's constraints, negates symbolic branches, solves (Triton+solver) for inputs that flip them, and re-runs to discover new paths. Falls back to random input sampling. (Sample's startup path has 0 symbolic branches → 1 path, correctly.) Full CFG-merge into one function: partial. |
| 2 | Memory-write capture | **DONE (capture)** | Records every store (addr,size,symbolic value) during the lift — 2278 on the sample. Emitting stores back into a reconstructed function body: partial. |
| 3 | Auto-enumerate vm-enters | **DONE** | `--enumerate` scans the image for `push imm; jmp` stubs into the VM region (matches the ~626 found). IAT reconstruction + OEP recovery: **not done** (separate Scylla-class tool). |
| 4 | Handle external calls | **DONE (continuation)** | `cpuid/rdtsc/syscall` concretized; calls that leave the module pop the return and continue with concretized side effects instead of derailing. Full symbolic call summaries: partial. |
| 6 | Robustness / ASLR / TEB | **DONE** | Rebases from the snapshot module list; the Windows capturer now reads the **target thread's TEB base via `NtQueryInformationThread`** for a correct cross-process `gs_base` (not the stub's own TEB). Intel-PT stealth capture: not implemented. |
| 8 | Export + diagnostics | **DONE** | `--ghidra` and `--ida` emit annotation scripts (IDA one includes a patch-back stub); richer per-run diagnostics (stop reason, mem-write count, path count, verdict). |
| 7 | Performance / scale | **DONE (engine fast path)** | The engine now detects VM dispatch by **byte pattern** instead of disassembling every instruction with Capstone (10-50x cheaper on the hot path; validated to produce identical dispatch results). Whole-binary batch at scale / DBI / Intel-PT: not done. |

## Honest remaining (genuinely research-scale)
- Full symbolic multi-path **CFG reconstruction** merged into a single lifted
  function with branches + memory (beyond concolic path discovery).
- **IAT reconstruction + OEP recovery** so the whole image is rebuildable.
- **Intel-PT / DBI** stealth capture and whole-binary batch at scale.

## Usage (new flags)
```
python devirt2.py func.snap --verify 16 --paths 6 --ghidra -o func.ll
python devirt2.py func.snap --enumerate         # list vm-enter stubs
```
Output: per-register `.ll` + `.s`, a verification verdict, memory-write summary,
multi-path count, and (with --ghidra) an annotation script.
