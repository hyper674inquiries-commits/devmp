"""Symbolic lift of one path of a virtualized function."""
from __future__ import annotations

from dataclasses import dataclass, field

from triton import CPUSIZE, MemoryAccess

from .emu import MASK64, OUT_REGS, Emulator, RunResult


@dataclass
class Lift:
    emu: Emulator
    ctx: object
    run: RunResult
    inputs: dict
    exprs: dict = field(default_factory=dict)    # output name -> simplified AST
    widths: dict = field(default_factory=dict)   # output name -> bits

    @property
    def path_predicate(self):
        return self.ctx.getPathPredicate()

    def symvars(self) -> dict:
        return {v.getAlias(): v for v in self.ctx.getSymbolicVariables().values()}

    def unknown_symbols(self) -> list[str]:
        """Symbols that are not function inputs (summarized calls)."""
        inputs = set(self.emu.input_names())
        return sorted(a for a in self.symvars() if a not in inputs)

    def bind(self, inputs: dict) -> None:
        """Give every input symbol a concrete value for evaluate()."""
        for alias, var in self.symvars().items():
            if alias in inputs:
                self.ctx.setConcreteVariableValue(var, inputs[alias] & ((1 << var.getBitSize()) - 1))

    def evaluate(self, name: str, inputs: dict) -> int:
        self.bind(inputs)
        return self.exprs[name].evaluate() & MASK64

    def on_path(self, inputs: dict) -> bool:
        """Would these inputs follow the same path as this lift?"""
        self.bind(inputs)
        return bool(self.path_predicate.evaluate())


def store_name(addr: int) -> str:
    return f"mem_{addr:x}"


def _simplify(ctx, node, synthesize: bool):
    """Smallest of Triton's simplifiers: the LLVM pass usually undoes the
    bit-sliced form that VM handler chains leave behind, the solver pass
    catches the rest; synthesis can then shorten what remains."""
    candidates = []
    for args in ((False, True), (True,)):
        try:
            candidates.append(ctx.simplify(node, *args))
        except Exception:
            pass
    if not candidates:
        candidates.append(ctx.getAstContext().unroll(node))
    best = min(candidates, key=lambda n: len(str(n)))
    if synthesize and best.isSymbolized():
        try:
            syn = ctx.synthesize(best, True, True, False)
            if syn is not None:
                syn = getattr(syn, "getOutput", lambda: syn)()
                if len(str(syn)) < len(str(best)):
                    best = syn
        except Exception:
            pass
    return best


def _unchanged(node, reg: str) -> bool:
    return str(node) == f"in_{reg}"


def lift(emu: Emulator, inputs: dict | None = None, synthesize: bool = True,
         all_outputs: bool = False) -> Lift:
    """Run the function with symbolic inputs (concrete values `inputs` steer
    the path) and collect the output registers and output memory stores.

    Registers that do not depend on the inputs are left out unless
    `all_outputs` (the CFG merge needs every path to define every output)."""
    inputs = dict(inputs or {})
    ctx = emu.new_context(inputs, symbolic=True)
    run = emu.run(ctx, record_stores=True)
    out = Lift(emu, ctx, run, inputs)
    for reg in OUT_REGS:
        node = ctx.getRegisterAst(getattr(ctx.registers, reg))
        if not (all_outputs or node.isSymbolized()):
            continue
        node = _simplify(ctx, node, synthesize)
        if not all_outputs and _unchanged(node, reg):
            continue        # still holds its own input: not an output
        out.exprs[reg] = node
        out.widths[reg] = 64
    for addr, size in run.stores:
        size = min(size, CPUSIZE.QWORD)
        node = ctx.getMemoryAst(MemoryAccess(addr, size))
        if all_outputs or node.isSymbolized():
            out.exprs[store_name(addr)] = _simplify(ctx, node, synthesize)
            out.widths[store_name(addr)] = 8 * size
    return out
