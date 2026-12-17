"""unvmp command line.

    python -m unvmp info      SNAP
    python -m unvmp enumerate SNAP [--limit N]
    python -m unvmp trace     SNAP [--start VA]
    python -m unvmp lift      SNAP [--start VA] [-o out.ll] [--json report.json] ...
    python -m unvmp batch     SNAP --entries 0xA,0xB | --enumerate
    python -m unvmp capture   launch --break +0x1149 [--hits N] -o DIR -- PROGRAM [ARGS...]   (Linux)
    python -m unvmp capture   attach --pid PID [--tid TID] [--start VA] -o OUT.snap            (Linux)

`lift` is the full pipeline: single-path lift + verification, then (when the
function branches) path exploration, CFG merge and verification of the merged
function, LLVM IR + x86 output and optional Ghidra/IDA scripts.

Exit status of lift/batch: 0 VERIFIED, 1 error, 2 MISMATCH, 3 anything else.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .snapshot import SnapshotError, load


def _int(s: str) -> int:
    return int(s, 0)


def _mem(s: str) -> tuple[int, int]:
    addr, _, size = s.partition(":")
    return int(addr, 0), int(size or "8", 0)


def _add_emu_args(p):
    p.add_argument("snap")
    p.add_argument("--start", type=_int, help="vm-enter VA (default: snapshot start_rip)")
    p.add_argument("--abi", choices=("win64", "sysv", "all"),
                   help="argument registers to treat as inputs (default: win64 if the snapshot has a TEB, else sysv)")
    p.add_argument("--stack-args", type=int, default=4, help="Win64 stack arguments to treat as inputs (default 4)")
    p.add_argument("--sym-mem", type=_mem, action="append", default=[], metavar="ADDR[:SIZE]",
                   help="also treat this memory as an input (repeatable)")
    p.add_argument("--calls", choices=("execute", "summarize"), default="execute",
                   help="external calls: run the callee from the snapshot (default) or summarize it as a named unknown")
    p.add_argument("--elf-symbols", metavar="ELF", help="name call targets from this ELF's symbol table")
    p.add_argument("--max", type=int, default=2_000_000, help="instruction budget per run")
    p.add_argument("--timeout", type=float, default=120.0, help="seconds per run")


def _emulator(a):
    from .emu import Emulator
    from .resolve import Resolver
    snap = load(a.snap)
    resolver = Resolver.from_snapshot(snap)
    if a.elf_symbols:
        resolver.add_elf_symbols(a.elf_symbols)
    return Emulator(snap, a.start, a.abi, a.stack_args, a.calls, resolver, a.max, a.timeout, a.sym_mem)


def cmd_info(a) -> int:
    snap = load(a.snap)
    lo, hi = snap.module_span()
    total = sum(len(r.data) for r in snap.regions)
    print(f"regions: {len(snap.regions)} ({total} bytes), modules: {len(snap.modules)}")
    print(f"start_rip: {snap.start_rip:#x}  image_base: {snap.image_base:#x}  protected module: [{lo:#x}, {hi:#x})")
    print(f"rip: {snap.ctx['rip']:#x}  rsp: {snap.ctx['rsp']:#x}  return address: {snap.return_address():#x}"
          f"  fs_base: {snap.ctx['fs_base']:#x}  gs_base: {snap.ctx['gs_base']:#x}")
    for m in snap.modules:
        print(f"  module {m.base:#018x} +{m.size:#x} {m.name}")
    return 0


def cmd_enumerate(a) -> int:
    from .enumerate import find_vm_enters, group_by_target
    enters = find_vm_enters(load(a.snap), a.limit)
    for target, group in group_by_target(enters).items():
        kinds = sorted({e.kind for e in group})
        print(f"target {target:#x}: {len(group)} stub(s) ({', '.join(kinds)})")
        for e in group[:a.show]:
            print(f"    {e}")
    print(f"[*] {len(enters)} candidate vm-enter stub(s); confirm each with `trace`")
    return 0


def cmd_trace(a) -> int:
    emu = _emulator(a)
    run = emu.run(emu.new_context())
    print(f"instructions: {run.instructions}\nstop: {run.stop}\nrip: {run.rip:#x}")
    print(f"protected module: [{emu.mod_lo:#x}, {emu.mod_hi:#x})  return address: {emu.caller:#x}")
    print(f"stubbed: {run.stubs}")
    for c in run.external_calls:
        print(f"external call {c.site:#x} -> {c.target:#x} {c.name}")
    print("outputs: " + ", ".join(f"{k}={v:#x}" for k, v in run.outputs.items()))
    return 0 if run.reached_exit else 3


def run_lift(a, emu, out_base: str, quiet: bool = False) -> dict:
    """The full pipeline for one vm-enter; returns the JSON report."""
    from .cfg import emit_asm, explore, merge, verify_merged
    from .lift import lift
    from .verify import verify_lift

    say = (lambda *x: None) if quiet else print
    report = {"start": hex(emu.start), "abi": emu.abi, "calls": emu.calls}
    L = lift(emu)
    say(f"[*] lift: {L.run.instructions} insns, stop={L.run.stop}, external calls={len(L.run.external_calls)}, "
        f"decisions on path={len(L.run.branch_sig)}")
    for k, v in L.exprs.items():
        say(f"    {k} = {str(v)[:160]}")
    report["path"] = {"stop": L.run.stop, "instructions": L.run.instructions,
                      "decisions": len(L.run.branch_sig), "stubs": L.run.stubs,
                      "external_calls": [{"site": hex(c.site), "target": hex(c.target), "name": c.name}
                                         for c in L.run.external_calls],
                      "outputs": {k: str(v) for k, v in L.exprs.items()}}
    v = verify_lift(L, a.verify, a.seed)
    say(f"[*] path verification: {v.summary()}")
    for r in v.reasons:
        say(f"      - {r}")
    report["path_verification"] = vars(v)
    final = v

    files = []
    exprs = dict(L.exprs)
    if L.run.branch_sig and a.paths > 1:
        ex = explore(emu, a.paths)
        say(f"[*] CFG: {len(ex.paths)} path(s), exploration {'complete' if ex.complete else 'INCOMPLETE'}")
        if ex.outputs:
            m = merge(ex)
            mv = verify_merged(ex, m, max(a.verify, 32), a.seed + 1)
            say(f"[*] merged-function verification: {mv.summary()}")
            for r in mv.reasons:
                say(f"      - {r}")
            path = out_base + "_cfg.ll"
            open(path, "w").write(m.ir); files.append(path)
            report["cfg"] = {"paths": len(ex.paths), "complete": ex.complete, "outputs": m.outputs,
                             "inputs": m.inputs, "verification": vars(mv), "ir": path}
            final = mv
            exprs = {f"[{i}]": line for i, line in enumerate(m.description)}
            for line in m.description:
                say(f"    {line}")
            report["cfg"]["description"] = m.description
    else:
        # One path: one LLVM function per output.
        for name, node in L.exprs.items():
            path = f"{out_base}_{name}.ll"
            ir = L.ctx.liftToLLVM(node, fname=f"devirt_{name}")
            open(path, "w").write(ir); files.append(path)
    if not a.no_asm:
        for path in list(files):
            try:
                open(path + ".s", "w").write(emit_asm(open(path).read())); files.append(path + ".s")
            except Exception as e:  # llvmlite missing or IR it cannot lower
                say(f"    x86 for {path} skipped: {e}")
    if a.ghidra or a.ida:
        from .export import ghidra_script, ida_script
        if a.ghidra:
            p = out_base + "_ghidra.py"; open(p, "w").write(ghidra_script(emu.start, final.verdict, exprs)); files.append(p)
        if a.ida:
            p = out_base + "_ida.py"; open(p, "w").write(ida_script(emu.start, final.verdict, exprs)); files.append(p)
    report["verdict"] = final.verdict
    report["files"] = files
    say(f"[*] wrote {len(files)} file(s)")
    say(f"[*] VERDICT: {final.verdict}")
    return report


EXIT = {"VERIFIED": 0, "MISMATCH": 2}


def cmd_lift(a) -> int:
    emu = _emulator(a)
    base, _ = os.path.splitext(a.o)
    os.makedirs(os.path.dirname(os.path.abspath(a.o)), exist_ok=True)
    report = run_lift(a, emu, base)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(report, f, indent=2, default=str)
    return EXIT.get(report["verdict"], 3)


def cmd_batch(a) -> int:
    from .enumerate import find_vm_enters, group_by_target
    snap = load(a.snap)
    if a.entries:
        entries = [int(x, 0) for x in a.entries.split(",") if x.strip()]
    else:
        entries = [g[0].stub for g in group_by_target(find_vm_enters(snap)).values()]
    rows, worst = [], 0
    os.makedirs(os.path.dirname(os.path.abspath(a.o)), exist_ok=True)
    for va in entries:
        a.start = va
        try:
            r = run_lift(a, _emulator(a), f"{os.path.splitext(a.o)[0]}_{va:x}", quiet=True)
            verdict = r["verdict"]
            summary = ", ".join(f"{k}={v[:40]}" for k, v in r["path"]["outputs"].items())
        except Exception as e:
            verdict, summary, r = "ERROR", str(e)[:60], {"error": str(e)}
        rows.append({"entry": hex(va), "verdict": verdict, "report": r})
        print(f"{va:#x}  {verdict:<11} {summary}")
        worst = max(worst, 0 if verdict == "VERIFIED" else 2 if verdict == "MISMATCH" else 3)
    ok = sum(1 for r in rows if r["verdict"] == "VERIFIED")
    print(f"[*] {ok}/{len(rows)} entries VERIFIED")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(rows, f, indent=2, default=str)
    return worst


def cmd_capture(a) -> int:
    from .linux_capture import CaptureError, attach, launch
    try:
        if a.mode == "launch":
            argv = [x for x in a.argv if x != "--"]
            if not argv:
                print("error: give the program to run after --", file=sys.stderr)
                return 1
            written = launch(argv, a.breaks, a.o, a.hits)
            print(f"[*] wrote {len(written)} snapshot(s) to {a.o}")
            return 0 if written else 3
        path = attach(a.pid, a.tid, a.o, a.start or 0)
        print(f"[*] wrote {path}")
        return 0
    except CaptureError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="unvmp", description="Dynamic VMProtect devirtualizer (x64).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("info", help="summarize a snapshot"); p.add_argument("snap"); p.set_defaults(fn=cmd_info)
    p = sub.add_parser("enumerate", help="list candidate vm-enter stubs")
    p.add_argument("snap"); p.add_argument("--limit", type=int, default=10_000)
    p.add_argument("--show", type=int, default=3, help="stubs to print per target")
    p.set_defaults(fn=cmd_enumerate)
    p = sub.add_parser("trace", help="run concretely and report how the function ends")
    _add_emu_args(p); p.set_defaults(fn=cmd_trace)

    def lift_args(p):
        _add_emu_args(p)
        p.add_argument("-o", default="devirt.ll", help="output base name")
        p.add_argument("--verify", type=int, default=32, help="random trials for verification")
        p.add_argument("--paths", type=int, default=32, help="maximum paths to explore for the CFG merge")
        p.add_argument("--seed", type=int, default=0)
        p.add_argument("--no-asm", action="store_true", help="skip x86 output")
        p.add_argument("--ghidra", action="store_true"); p.add_argument("--ida", action="store_true")
        p.add_argument("--json", help="write a machine-readable report")
    p = sub.add_parser("lift", help="devirtualize one function"); lift_args(p); p.set_defaults(fn=cmd_lift)
    p = sub.add_parser("batch", help="devirtualize many entries")
    lift_args(p)
    p.add_argument("--entries", help="comma-separated vm-enter VAs (default: one per enumerated target)")
    p.set_defaults(fn=cmd_batch)

    p = sub.add_parser("capture", help="Linux: snapshot a process with ptrace")
    cap = p.add_subparsers(dest="mode", required=True)
    q = cap.add_parser("launch", help="run a program and snapshot it at breakpoints")
    q.add_argument("--break", dest="breaks", action="append", required=True, metavar="VA|+OFFSET",
                   help="absolute address, or +offset from the main executable's base (PIE); repeatable")
    q.add_argument("--hits", type=int, default=1, help="snapshots per breakpoint (default 1)")
    q.add_argument("-o", default="snapshots", help="output folder")
    q.add_argument("argv", nargs=argparse.REMAINDER, help="-- program [args...]")
    q = cap.add_parser("attach", help="snapshot a running process now")
    q.add_argument("--pid", type=int, required=True)
    q.add_argument("--tid", type=int)
    q.add_argument("--start", type=_int, help="vm-enter VA to record as the start (default: current rip)")
    q.add_argument("-o", required=True, help="output snapshot path")
    p.set_defaults(fn=cmd_capture)
    return ap


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except (SnapshotError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
