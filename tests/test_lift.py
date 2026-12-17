import random

import pytest

import fixtures
from unvmp.emu import Emulator
from unvmp.lift import lift
from unvmp.verify import CONSISTENT, MISMATCH, PARTIAL, UNVERIFIED, VERIFIED, verify_lift

M = (1 << 64) - 1


def inputs(a, b, c=7):
    return {"in_rcx": a, "in_rdx": b, "in_r8": 0, "in_r9": 0, "in_arg5": c, "in_arg6": 0, "in_arg7": 0, "in_arg8": 0}


def check_against_reference(L, name, trials=200, seed=5):
    """The lifted expression must equal the fixture's Python reference (not
    the emulator) for every input that follows the lifted path."""
    rnd = random.Random(seed)
    checked = 0
    for _ in range(trials):
        a, b, c = (rnd.choice([rnd.getrandbits(64), rnd.randrange(256)]) for _ in range(3))
        iv = inputs(a, b, c)
        if not L.on_path(iv):
            continue
        rax, out = fixtures.reference(name, a, b, c)
        assert L.evaluate("rax", iv) == rax, (name, hex(a), hex(b))
        if out is not None:
            assert L.evaluate(f"mem_{fixtures.OUT:x}", iv) == out
        checked += 1
    assert checked >= 20


@pytest.mark.parametrize("name", ["linear", "branch", "call", "stackarg", "store", "selj"])
def test_lift_matches_reference(snaps, name):
    L = lift(Emulator(snaps[name]))
    assert L.run.reached_exit
    check_against_reference(L, name)


def test_linear_is_verified_and_simplified(snaps):
    L = lift(Emulator(snaps["linear"]))
    assert str(L.exprs["rax"]) == "(bvxor (bvadd in_rdx in_rcx) (_ bv90 64))"
    assert list(L.exprs) == ["rax"]           # untouched argument registers are not outputs
    assert verify_lift(L).verdict == VERIFIED


def test_single_path_of_branchy_function_is_partial_not_verified(snaps):
    v = verify_lift(lift(Emulator(snaps["branch"])), trials=32)
    assert v.verdict == PARTIAL
    assert v.off_path > 0 and v.failed == 0


def test_computed_jump_branch_is_a_recorded_decision(snaps):
    L = lift(Emulator(snaps["selj"]))
    assert len(L.run.branch_sig) == 1         # no jcc: the cmov-selected handler jump
    assert verify_lift(L).verdict == PARTIAL


def test_stubbed_instruction_caps_verdict(snaps):
    L = lift(Emulator(snaps["tsc"]))
    assert L.run.stubs["rdtsc"] == 1
    check_against_reference(L, "tsc")
    v = verify_lift(L)
    assert v.verdict == CONSISTENT
    assert any("rdtsc" in r for r in v.reasons)


def test_external_call_executes_callee(snaps):
    L = lift(Emulator(snaps["call"]))
    assert [c.name for c in L.run.external_calls] == ["helper!helper"]
    assert verify_lift(L).verdict == VERIFIED


def test_summarized_call_is_named_and_not_verified(snaps):
    L = lift(Emulator(snaps["call"], calls="summarize"))
    assert "call_helper!helper_1" in str(L.exprs["rax"])
    v = verify_lift(L)
    assert v.verdict == UNVERIFIED
    assert any("--calls execute" in r for r in v.reasons)


def test_wrong_lift_is_caught(snaps):
    L = lift(Emulator(snaps["linear"]))
    actx = L.ctx.getAstContext()
    L.exprs["rax"] = actx.bvadd(L.exprs["rax"], actx.bv(1, 64))
    v = verify_lift(L)
    assert v.verdict == MISMATCH and v.mismatches


def test_too_few_trials_is_unverified(snaps):
    v = verify_lift(lift(Emulator(snaps["linear"])), trials=3, min_passed=8)
    assert v.verdict == UNVERIFIED


def test_stack_argument_is_an_input(snaps):
    L = lift(Emulator(snaps["stackarg"]))
    assert "in_arg5" in str(L.exprs["rax"])
    assert verify_lift(L).verdict == VERIFIED


def test_internal_caller_is_recognized_as_exit(snaps):
    # The return address lies inside the protected module; the old C++ engine
    # could never detect this exit.
    e = Emulator(snaps["linear"])
    assert e.mod_lo <= e.caller < e.mod_hi
    assert e.run(e.new_context()).stop == "vm-exit"


def test_missing_return_address_is_reported(snaps):
    s = snaps["linear"]
    e = Emulator(s, max_instructions=5000)
    e.caller = 0
    assert e.run(e.new_context()).stop != "vm-exit"
