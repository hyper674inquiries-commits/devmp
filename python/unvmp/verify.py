"""Differential verification of a lift.

For random inputs the protected code is run again (concretely, in the same
emulator, with external callees executed from the snapshot) and every lifted
output register and output store is compared with the real result.

What it proves, and what it does not:
  * Trials only count when the inputs follow the lifted path. A single-path
    lift of a branchy function is at best PARTIAL (correct on its path, not
    the whole function); only the merged CFG can be VERIFIED for all inputs.
  * The reference is an emulation of the code in the snapshot, not the native
    CPU. Fixed results for syscall/cpuid/rdtsc and summarized external calls
    are shared by the lift and the reference, so they cannot be checked here:
    such lifts are capped at CONSISTENT, with the reasons listed.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from .lift import Lift

VERIFIED = "VERIFIED"           # every comparable trial matched, nothing stubbed
PARTIAL = "PARTIAL"             # this path verified; other inputs take other paths
CONSISTENT = "CONSISTENT"       # matched, but parts of the path were stubbed/summarized
UNVERIFIED = "UNVERIFIED"       # not enough comparable trials to say
MISMATCH = "MISMATCH"           # at least one output differed


@dataclass
class Verification:
    trials: int = 0
    passed: int = 0
    failed: int = 0
    off_path: int = 0               # inputs took another path
    other_stop: int = 0             # reference run ended differently (fault, budget)
    mismatches: list = field(default_factory=list)
    verdict: str = UNVERIFIED
    reasons: list = field(default_factory=list)

    @property
    def comparable(self) -> int:
        return self.passed + self.failed

    def summary(self) -> str:
        return (f"{self.verdict}: passed {self.passed}, failed {self.failed}, other path {self.off_path}, "
                f"ended differently {self.other_stop} (of {self.trials})")


def stub_reasons(run) -> list[str]:
    reasons = [f"{n} {k} instruction(s) given fixed results" for k, n in run.stubs.items() if n]
    summarized = [c for c in run.external_calls if c.policy == "summarize"]
    if summarized:
        names = sorted({c.name for c in summarized})
        reasons.append(f"{len(summarized)} external call(s) summarized, not executed: {', '.join(names[:5])}")
    return reasons


def decide(v: Verification, min_passed: int, min_comparable: float, caps: list[str]) -> Verification:
    if v.failed:
        v.verdict = MISMATCH
    # Off-path trials say nothing about this lift (that is what PARTIAL
    # reports); the comparable share is of the trials that took its path.
    elif v.passed < min_passed or v.comparable < min_comparable * (v.trials - v.off_path):
        v.verdict = UNVERIFIED
        if v.off_path:
            v.reasons.append(f"only {v.comparable} of {v.trials} trials followed the lifted path; "
                             "merge all paths (CFG) to verify the whole function")
        else:
            v.reasons.append(f"only {v.passed} passing trials (need {min_passed})")
    elif caps:
        v.verdict = CONSISTENT
    elif v.off_path:
        v.verdict = PARTIAL
        v.reasons.append(f"verified on its own path only: {v.off_path} of {v.trials} trials took other paths; "
                         "merge all paths (CFG) for the whole function")
    else:
        v.verdict = VERIFIED
    v.reasons.extend(caps)
    return v


def verify_lift(lift: Lift, trials: int = 32, seed: int = 0, min_passed: int = 8,
                min_comparable: float = 0.5) -> Verification:
    v = Verification(trials=trials)
    emu = lift.emu
    unknown = lift.unknown_symbols()
    if unknown:
        v.reasons.append("the lift depends on summarized external calls (" + ", ".join(unknown[:4]) +
                         "); run with --calls execute to verify it")
        return v
    if not lift.run.reached_exit:
        v.reasons.append(f"the lift run did not reach the vm-exit ({lift.run.stop})")
        return v
    rnd = random.Random(seed)
    for _ in range(trials):
        inputs = emu.random_inputs(rnd)
        if not lift.on_path(inputs):
            v.off_path += 1
            continue
        ref_ctx = emu.new_context(inputs)
        ref = emu.run(ref_ctx)
        if ref.stop != lift.run.stop:
            v.other_stop += 1
            continue
        bad = None
        for name in lift.exprs:
            predicted = lift.evaluate(name, inputs)
            actual = actual_value(emu, ref_ctx, ref, name, lift.widths[name])
            if predicted != actual:
                bad = (name, predicted, actual)
                break
        if bad:
            v.failed += 1
            if len(v.mismatches) < 5:
                v.mismatches.append({"inputs": inputs, "output": bad[0],
                                     "predicted": hex(bad[1]), "actual": hex(bad[2])})
        else:
            v.passed += 1
    return decide(v, min_passed, min_comparable, stub_reasons(lift.run))


def actual_value(emu, ctx, run, name: str, bits: int) -> int:
    if name.startswith("mem_"):
        return emu.read_u64(ctx, int(name[4:], 16), bits // 8)
    return run.outputs[name]
