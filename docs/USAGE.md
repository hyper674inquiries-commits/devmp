# vmp_devirt — how to use

## One-click: Windows Sandbox (does everything automatically)
If you're on Windows 10/11 Pro/Enterprise with the **Windows Sandbox** feature
enabled (Optional Features → Windows Sandbox; virtualization on in BIOS):

1. Copy this entire release folder to your host at **`C:\vmp`**
   (you should then have `C:\vmp\bin`, `C:\vmp\devirt`, `C:\vmp\sample`,
   `C:\vmp\sandbox`, and `C:\vmp\vmp_sandbox.wsb`).
   Using another path? Edit the two `HostFolder`/`SandboxFolder` lines in
   `vmp_sandbox.wsb`.
2. Double-click **`vmp_sandbox.wsb`**.

The sandbox boots, and `sandbox/setup.ps1` auto-installs Python + Triton + LLVM,
decompresses the sample, runs the engine `trace`, and runs the Triton
devirtualizer (`--llc`) — all unattended. Results land in **`C:\vmp\OUTPUT`**
(shared back to your host) and a full log opens in Notepad. The sandbox is
disposable, so running the actual malware there later is safe.

Everything below is the manual/CLI path (and how the sandbox drives it).

## Live analysis of the bundled Anomaly.exe (RUNS THE CHEAT — sandbox only)
`target\Anomaly.exe` is bundled. The auto-setup does NOT run it (it only uses
the safe snapshot). To analyze the live process, **inside the running sandbox**
open `C:\vmp` and run:
```
C:\vmp\ANALYZE_LIVE.cmd                  (default: entry vm-enter 0x142b36297)
C:\vmp\ANALYZE_LIVE.cmd 0x<vm_enter_va>  (a specific routine you picked)
```
It launches Anomaly.exe, waits for the packer to unpack, snapshots the running
process (Anomaly has no ASLR, so it loads at 0x140000000 and the analysis VAs
match), stops it, then traces + devirtualizes → `C:\vmp\OUTPUT\anomaly_live.*`.

Reality check: the default VA is the program entry (constant startup output).
To devirtualize a *real routine*, pick its vm-enter VA — run it under x64dbg in
the sandbox and break where you want, or inspect
`vmp_devirt.exe trace C:\vmp\OUTPUT\anomaly_live.snap` for dispatch sites — then
pass that VA. The cheat injects into AMD/NVIDIA GPU services; in a bare sandbox
those may be absent so it can self-exit early — increase the wait with
`-WaitSeconds` in `snapshot_live.ps1`, or snapshot under x64dbg at a breakpoint.

---

A dynamic VMProtect devirtualizer. Two parts:

- **`bin/vmp_devirt.exe`** — native Windows x64 engine (cross-compiled here with
  MinGW, static). Captures a process snapshot and traces the VM structure.
- **`devirt/devirt_snap.py`** — Triton devirtualizer. Consumes the same snapshot
  and lifts a virtualized function to LLVM IR, then `llc` -> x86-64. No C++ build.

The split is deliberate: the Triton/LLVM stack can't be cross-compiled from
Linux, but it runs on Windows with one `pip install`.

## What was validated vs what you test
- Engine logic: run here natively on the real sample (traces the VM, 2,058
  virtual ops). The Windows `.exe` is the same source cross-compiled to a valid
  PE32+ — I could not run it under Wine in my sandbox (Wine is broken in that
  container, even for hello-world), so you confirm the `.exe` on your box.
- `devirt_snap.py`: validated end-to-end here on `sample/anomaly.snap` —
  emulated the real VM, reached a vm-exit, lifted to LLVM, and `llc` produced
  x86-64. Works today.

## Prerequisites on your sandbox
- Windows x64 (a disposable analysis VM — Anomaly.exe is admin-level game-hack
  code; do not run it on a real machine).
- Python 3.10+ and: `pip install triton-library`
- LLVM `llc` on PATH (for the `--llc` step). From LLVM releases or `winget install LLVM.LLVM`.

## Quick test (no malware needed) — prove the toolchain
```
cd sample && gunzip anomaly.snap.gz        # -> anomaly.snap (a snapshot of this sample)
..\bin\vmp_devirt.exe trace anomaly.snap   # engine: prints dispatch sites / virtual ops
python ..\devirt\devirt_snap.py anomaly.snap --llc   # devirt -> devirt_out_*.ll(.s)
```
`trace` should report thousands of virtual ops; `devirt_snap.py` should drive
the VM, hit a vm-exit, and write per-register LLVM + `.s` x86 files.

## Real workflow — devirtualize a function of Anomaly.exe
1. Launch Anomaly.exe under x64dbg on the sandbox. Set a breakpoint at the
   vm-enter of the routine you care about (e.g. the ECDSA config-auth near the
   `/api/config` handling). Note the PID, the current thread TID (x64dbg shows
   it), and the vm-enter VA.
2. Capture a snapshot (run vmp_devirt.exe as admin so it can read the process):
   ```
   vmp_devirt.exe snapshot --pid <PID> --tid <TID> --start <vm_enter_VA> func.snap
   ```
3. Inspect the VM:
   ```
   vmp_devirt.exe trace func.snap --start <vm_enter_VA>
   ```
4. Devirtualize to x86:
   ```
   python devirt_snap.py func.snap --start <vm_enter_VA> -o func.ll --llc
   ```
   Output: `func_rax.ll`, `func_rax.ll.s`, ... one LLVM module + x86 per output
   register, each expressing that output in terms of the function's inputs
   (rax/rcx/rdx/r8/r9 are symbolized by default — edit the script for others).

## Notes / limits (honest)
- Devirtualizes the **executed path**. For branchy functions, capture snapshots
  with different inputs and lift each, or extend the script to fork at branches.
- External API calls mid-function are stubbed (cpuid/rdtsc/syscall). A function
  that calls OS APIs may need those concretized from the snapshot.
- `snapshot_win.cpp` reads `gs_base` correctly for the common case; for a
  cross-process edge case see the note in `src/snapshot_win.cpp`.
- Output is per-function; it is not a whole-binary rebuild and does not repair
  the IAT. Verify each lifted function by running it against the original.
- The C++ Triton lifter (`src/lifter_triton.cpp` in the source tree) is the
  same algorithm if you want it fully native; build it with `vcpkg install
  triton llvm`. `devirt_snap.py` is the ready-to-run equivalent.

## Rebuild the engine .exe yourself (optional)
Cross-compile from Linux (what I did):
```
# static MinGW builds of capstone + unicorn (x86), then:
x86_64-w64-mingw32-g++-posix -std=c++17 -O2 -DNO_TRITON \
  -I include -I <unicorn>/include -I <capstone>/include \
  src/main.cpp src/engine.cpp src/snapshot_win.cpp \
  <unicorn libs> <capstone lib> -lpsapi -lws2_32 -lwinmm -lbcrypt \
  -static -static-libgcc -static-libstdc++ -o vmp_devirt.exe
```
