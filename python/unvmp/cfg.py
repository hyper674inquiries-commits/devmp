"""Whole-function reconstruction: explore every path, merge them into one
LLVM function per output, and verify the merged function by JIT-compiling it.

Paths are found by iterative concolic execution: each taken decision on a
path (a symbolic conditional jump, or an input-dependent computed jump) is
negated in turn and the solver supplies inputs that take the other side.
"""
from __future__ import annotations

import ctypes
import random
import re
from dataclasses import dataclass, field

from .emu import MASK64, Emulator
from .lift import Lift, lift
from .verify import CONSISTENT, MISMATCH, UNVERIFIED, VERIFIED, Verification, actual_value, decide, stub_reasons


@dataclass
class Exploration:
    paths: list[Lift] = field(default_factory=list)
    complete: bool = False          # every branch side was explored
    unsat_or_failed: int = 0

    @property
    def outputs(self) -> list[str]:
        """Outputs that depend on the inputs in at least one path (registers
        that only keep their own input value are not outputs)."""
        names = []
        for p in self.paths:
            for n, node in p.exprs.items():
                if n in names or not node.isSymbolized() or str(node) == f"in_{n}":
                    continue
                names.append(n)
        return names


def explore(emu: Emulator, max_paths: int = 32, solver_timeout_ms: int = 5000) -> Exploration:
    ex = Exploration()
    seen, work = set(), [{}]
    while work and len(ex.paths) < max_paths:
        inputs = work.pop(0)
        p = lift(emu, inputs, synthesize=False, all_outputs=True)
        sig = (p.run.stop, p.run.branch_sig)
        if sig in seen:
            continue
        seen.add(sig)
        ex.paths.append(p)
        ctx = p.ctx
        try:
            ctx.setSolverTimeout(solver_timeout_ms)
        except Exception:
            pass
        actx = ctx.getAstContext()
        taken = [pc.getTakenPredicate() for pc in ctx.getPathConstraints()]
        for i in range(len(taken)):
            cond = actx.lnot(taken[i]) if i == 0 else actx.land(taken[:i] + [actx.lnot(taken[i])])
            try:
                model = ctx.getModel(cond)
            except Exception:
                model = None
            if not model:
                ex.unsat_or_failed += 1
                continue
            nxt = dict(inputs)
            for vid, m in model.items():
                alias = ctx.getSymbolicVariable(vid).getAlias()
                if alias.startswith("in_"):
                    nxt[alias] = m.getValue()
            work.append(nxt)
    ex.complete = not work
    # Paths that did not end at the vm-exit cannot be merged.
    ex.paths = [p for p in ex.paths if p.run.reached_exit] or ex.paths
    return ex


# ---- LLVM ---------------------------------------------------------------

def _llvm():
    import llvmlite.binding as llvm
    for fn in ("initialize", "initialize_native_target", "initialize_native_asmprinter"):
        try:
            getattr(llvm, fn)()
        except Exception:
            pass
    return llvm


_DEFINE = re.compile(r"define (?:internal )?(\S+) @(\S+)\(([^)]*)\)")


def _lift_fn(p: Lift, node, fname: str):
    """Lift one AST to LLVM; return (ir, return type, [input alias per param])."""
    ir = p.ctx.liftToLLVM(node, fname=fname)
    m = _DEFINE.search(ir)
    names = {v.getName(): v.getAlias() for v in p.ctx.getSymbolicVariables().values()}
    params = [q.strip().split()[-1].lstrip("%") for q in m.group(3).split(",") if q.strip()]
    return ir, m.group(1), [names.get(q, q) for q in params]


@dataclass
class Merged:
    ir: str
    inputs: list[str]
    outputs: list[str]
    widths: dict
    description: list = field(default_factory=list)


def merge(ex: Exploration) -> Merged:
    """One function per output: `devirt_<out>(inputs...)`, choosing between
    the paths with each path's full path condition (the last path is the
    fallback). All functions take the same parameters, in emulator input order."""
    llvm = _llvm()
    emu = ex.paths[0].emu
    inputs = emu.input_names()
    outputs = ex.outputs
    widths = {}
    module = llvm.parse_assembly("")
    wrappers = []
    sig = ", ".join(f"i64 %{a}" for a in inputs)

    def call(name, rtype, params):
        args = ", ".join(f"i64 %{a}" if a in inputs else "i64 0" for a in params)
        return f"call {rtype} @{name}({args})"

    for out in outputs:
        body, k = [], 0
        cur = None
        for i in reversed(range(len(ex.paths))):
            p = ex.paths[i]
            node = p.exprs.get(out)
            if node is None:          # this path does not write the output
                node = p.ctx.getAstContext().bv(0, p.widths.get(out, 64))
            width = node.getBitvectorSize()
            widths[out] = max(widths.get(out, 0), width)
            fname = f"p{i}_{out}"
            ir, rt, params = _lift_fn(p, node, fname)
            module.link_in(llvm.parse_assembly(ir))
            val = f"%v{k}"; k += 1
            body.append(f"  {val} = {call(fname, rt, params)}")
            if width < 64:
                body.append(f"  %z{k} = zext {rt} {val} to i64"); val = f"%z{k}"
            if cur is None:
                cur = val
                continue
            gname = f"g{i}_{out}"
            gir, grt, gparams = _lift_fn(p, p.path_predicate, gname)
            module.link_in(llvm.parse_assembly(gir))
            g = f"%g{k}"; k += 1
            body.append(f"  {g} = {call(gname, grt, gparams)}")
            if grt != "i1":
                body.append(f"  %b{k} = icmp ne {grt} {g}, 0"); g = f"%b{k}"; k += 1
            body.append(f"  %s{k} = select i1 {g}, i64 {val}, i64 {cur}"); cur = f"%s{k}"; k += 1
        wrappers.append(f"define i64 @devirt_{out}({sig}) {{\nentry:\n" + "\n".join(body) +
                        f"\n  ret i64 {cur}\n}}\n")
    # Declarations for the per-path functions, then the wrappers.
    decls = []
    for f in module.functions:
        if not f.is_declaration and not f.name.startswith("devirt_"):
            head = str(f).split("{", 1)[0].replace("define internal", "declare", 1).replace("define", "declare", 1)
            decls.append(re.sub(r"\s#\d+", "", head).strip())
    text = "\n".join(decls) + "\n" + "\n".join(wrappers)
    module.link_in(llvm.parse_assembly(text))
    # Per-path pieces become internal so the optimizer inlines them into the
    # devirt_<output> functions and drops them.
    for f in module.functions:
        if not f.is_declaration and not f.name.startswith("devirt_"):
            f.linkage = llvm.Linkage.internal
    module.verify()
    _optimize(module)
    return Merged(str(module), inputs, outputs, widths, describe(ex, outputs))


def _optimize(module) -> None:
    llvm = _llvm()
    try:
        tm = llvm.Target.from_default_triple().create_target_machine(opt=2)
        pto = llvm.create_pipeline_tuning_options(speed_level=2)
        pb = llvm.create_pass_builder(tm, pto)
        pb.getModulePassManager().run(module, pb)
    except Exception as e:   # older llvmlite: keep the unoptimized (still correct) module
        print(f"    (LLVM optimization skipped: {e})")


def _readable(p: Lift, node) -> str:
    from .lift import _simplify
    return str(_simplify(p.ctx, node, False))[:200]


def describe(ex: "Exploration", outputs: list[str]) -> list[str]:
    """Readable form of the merge: one line per path and output."""
    lines = []
    for i, p in enumerate(ex.paths):
        cond = "otherwise" if i == len(ex.paths) - 1 else f"if {_readable(p, p.path_predicate)}"
        for o in outputs:
            node = p.exprs.get(o)
            lines.append(f"path {i} ({cond}): {o} = {str(node)[:200] if node is not None else 'unchanged'}")
    return lines


def emit_asm(ir: str) -> str:
    llvm = _llvm()
    mod = llvm.parse_assembly(ir)
    mod.verify()
    tm = llvm.Target.from_default_triple().create_target_machine(opt=2)
    return tm.emit_assembly(mod)


def verify_merged(ex: Exploration, merged: Merged, trials: int = 64, seed: int = 1,
                  min_passed: int = 8) -> Verification:
    """Call the JIT-compiled merged functions and compare with fresh runs of
    the protected code, for random inputs on any path."""
    v = Verification(trials=trials)
    unknown = sorted({s for p in ex.paths for s in p.unknown_symbols()})
    if unknown:
        v.reasons.append("the lift depends on summarized external calls; run with --calls execute to verify it")
        return v
    llvm = _llvm()
    mod = llvm.parse_assembly(merged.ir)
    tm = llvm.Target.from_default_triple().create_target_machine()
    engine = llvm.create_mcjit_compiler(mod, tm)
    engine.finalize_object()
    proto = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_uint64] * len(merged.inputs)))
    fns = {o: proto(engine.get_function_address(f"devirt_{o}")) for o in merged.outputs}
    emu = ex.paths[0].emu
    rnd = random.Random(seed)
    for _ in range(trials):
        inputs = emu.random_inputs(rnd)
        ctx = emu.new_context(inputs)
        ref = emu.run(ctx)
        if not ref.reached_exit:
            v.other_stop += 1
            continue
        args = [inputs.get(a, 0) & MASK64 for a in merged.inputs]
        bad = None
        for o, fn in fns.items():
            mask = (1 << merged.widths[o]) - 1
            got, want = fn(*args) & mask, actual_value(emu, ctx, ref, o, merged.widths[o]) & mask
            if got != want:
                bad = (o, got, want)
                break
        if bad:
            v.failed += 1
            if len(v.mismatches) < 5:
                v.mismatches.append({"inputs": inputs, "output": bad[0], "predicted": hex(bad[1]), "actual": hex(bad[2])})
        else:
            v.passed += 1
    caps = sorted({r for p in ex.paths for r in stub_reasons(p.run)})
    if not ex.complete:
        caps.append(f"path exploration stopped at {len(ex.paths)} paths before covering every branch")
    v = decide(v, min_passed, 0.5, caps)
    _keep_alive.append(engine)
    return v


_keep_alive: list = []   # MCJIT engines must outlive the ctypes callables
__all__ = ["explore", "merge", "verify_merged", "emit_asm", "VERIFIED", "CONSISTENT", "UNVERIFIED", "MISMATCH"]
