# Using unvmp on a real target

Analyze protected samples only inside a disposable Windows VM with no access
to your real accounts or network shares.

## 1. Set up the analysis VM

- Windows 10/11 x64, Python 3.10+, `pip install -e .` from this folder.
- The native tool (`vmp_devirt.exe`, see the README build steps) for
  capturing snapshots.
- A debugger such as x64dbg to stop the target where you want.

## 2. Pick a vm-enter

Run the target under the debugger. A VMProtect vm-enter is a short stub,
`push imm32` followed by `call`/`jmp` into the VM. To find candidates:

1. Take a first snapshot anywhere after unpacking (step 3), then run
   `unvmp enumerate first.snap`. Targets shared by many stubs are the VM entries.
2. Set a breakpoint on the stub of the routine you care about and let the
   target hit it, so the registers hold the real arguments of that call.

## 3. Capture

From an elevated prompt, while the target is stopped on the stub:

```
vmp_devirt snapshot --pid <PID> --tid <TID> --start <stub_va> func.snap
```

The capturer suspends every thread, records memory, registers and the
thread's TEB, then resumes the threads. It warns about threads it could not
suspend and regions it skipped (raise the limit with `--max-region-mb`).

## 4. Check the run

```
vmp_devirt trace func.snap        # or: unvmp trace func.snap
```

Look for `stop: vm-exit`. Other stop reasons:

| stop | usually means |
|---|---|
| `instruction-budget`, `timeout` | very long function, or a loop waiting on state the snapshot lacks; raise `--max-insns` / `--max` |
| `fault`, `mapping-budget` | the code read memory the snapshot does not have; capture later, or from a different thread |
| `null-divergence` | a pointer in the snapshot was null where the real run had a value |
| `left-module` | the function left the module without returning (for example a tail jump into a DLL) |

## 5. Devirtualize

```
unvmp lift func.snap -o out/func.ll --json out/func.json --ghidra --ida
```

Read the verdict and its reasons (README, "Verdicts"):

- **PARTIAL** on the single path, followed by a merged **VERIFIED**, is the
  normal result for a branching function.
- **CONSISTENT** lists what could not be checked. Usually `rdtsc` or `cpuid`
  in an anti-debug check, or an exploration cut short (raise `--paths`).
- **UNVERIFIED** because of summarized calls: rerun without `--calls summarize`.
- If the function takes a pointer, pass the memory it reads as inputs with
  `--sym-mem ADDR:SIZE` (repeatable). Otherwise that memory stays at its
  snapshot value.

## 6. Use the output

- `out/func_cfg.ll.s` (or `func_<reg>.ll.s`): x86-64 of the recovered function.
- `func_ghidra.py` / `func_ida.py`: put the expressions in a comment at the vm-enter.
- `func.json`: everything above, for scripts.

## Rebuilding an unpacked image

After dumping an unpacked image and recovering its imports and entry point:

```
python tools/pe_rebuild.py dumped.exe rebuilt.exe --imports imports.json --oep 0x1234
```

`imports.json` maps each DLL to `[["Function", iat_slot_rva], ...]`. Slots
that are not consecutive get their own import descriptor. The tool refuses to
write when the header has no room for another section, so it never overwrites
section data. The result is checked structurally only; run it only inside the VM.

## Linux

Everything runs on Linux: analysis (`unvmp`), the native engine, and capture.

- **Capture a running process:** `sudo vmp_devirt snapshot --pid P --tid T --start VA out.snap`
  or `unvmp capture attach --pid P [--tid T] -o out.snap`. All threads are
  stopped while memory is read, then released.
- **Capture at an address:** `unvmp capture launch --break +0x1149 -o snaps -- ./target args`.
  Use `+offset` for PIE executables (offset from the executable's load base,
  as `nm` or `objdump` show it) or an absolute address for non-PIE ones.
  `--hits N` takes N snapshots per address. Every thread is followed: a hit
  in any thread stops all of them for the snapshot, and signals that arrive
  meanwhile are delivered afterwards. The program is stopped after the last
  capture, or ends on its own if it exits first.
- **Permissions:** ptrace needs root, the parent process (as `capture launch`
  is), or `kernel.yama.ptrace_scope=0`.
- **Without running anything:** `tests/make_snap_elf.py` builds a snapshot of a
  function in a non-PIE ELF.
- **Inputs** default to SysV (`rdi rsi rdx rcx r8 r9`) for Linux snapshots.
  Call targets are named from each module's ELF dynamic symbols
  (`libc!puts`); add `--elf-symbols ./target` to name static functions too.
- **Windows targets on Linux:** capture on Windows, copy the `.snap` file,
  analyse it on Linux. Snapshots are the same format everywhere.
