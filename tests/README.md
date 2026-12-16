# Ground-truth test suite

Small controllable VMs (computed-goto dispatch = indirect jump, like a real VM)
with known semantics, used to validate the devirtualizer end to end.

| fixture | function | tests |
|---|---|---|
| `mini_vm.c`  | `(a<b)?a+b:a^b`                 | 1 branch → CFG merge |
| `mini_vm2.c` | `(a<b)?a+b:(a<100?a^b:a-b)`     | 2 branches / 3 paths → N-branch CFG |
| `mini_vm3.c` | writes `(a<b)?a+b:a^b` to memory | memory-store reconstruction |
| `mini_vm_call.c` | `helper(a+b)` (external call) | import resolution + call summaries |

Build + snapshot + devirtualize (expect single-path MISMATCH then VERIFIED(CFG)):
```
gcc -O1 -no-pie -fno-pic -fcf-protection=none mini_vm2.c -o mini_vm2
VA=0x$(nm mini_vm2 | awk '/ vm_run$/{print $1}')
python make_snap_elf.py mini_vm2 $VA mini2.snap 3 5
python ../python/devirt.py mini2.snap --verify 20 --paths 6 -o out.ll
```
Standalone validators: `general_cfg.py` (N-branch CFG), `mem_store.py`
(memory-store reconstruction), `iat_summary.py` (import resolution + external-
call summaries) — each prints a PASS/FAIL verdict vs the real VM.
