import ctypes
import json
import random

import pytest

import fixtures
from unvmp import cli
from unvmp.cfg import _keep_alive, _llvm, explore, merge, verify_merged
from unvmp.emu import Emulator
from unvmp.export import ghidra_script, ida_script
from unvmp.verify import MISMATCH, UNVERIFIED, VERIFIED


def jit(merged, output):
    llvm = _llvm()
    mod = llvm.parse_assembly(merged.ir)
    engine = llvm.create_mcjit_compiler(mod, llvm.Target.from_default_triple().create_target_machine())
    engine.finalize_object()
    _keep_alive.append(engine)
    proto = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_uint64] * len(merged.inputs)))
    return proto(engine.get_function_address(f"devirt_{output}"))


@pytest.mark.parametrize("name,paths", [("branch", 2), ("branch3", 3), ("selj", 2), ("store", 2), ("linear", 1)])
def test_merged_function_matches_reference(snaps, name, paths):
    ex = explore(Emulator(snaps[name]))
    assert ex.complete and len(ex.paths) == paths
    m = merge(ex)
    assert verify_merged(ex, m).verdict == VERIFIED
    # Independent ground truth: the fixture's Python reference.
    f = jit(m, "rax")
    store = f"mem_{fixtures.OUT:x}"
    g = jit(m, store) if store in m.outputs else None
    rnd = random.Random(11)
    for _ in range(300):
        a, b, c = (rnd.choice([rnd.getrandbits(64), rnd.randrange(256), rnd.randrange(120)]) for _ in range(3))
        args = {"in_rcx": a, "in_rdx": b, "in_arg5": c}
        vec = [args.get(i, 0) for i in m.inputs]
        rax, out = fixtures.reference(name, a, b, c)
        assert f(*vec) == rax, (name, hex(a), hex(b))
        if g is not None:
            assert g(*vec) == out


def test_incomplete_exploration_is_never_verified(snaps):
    ex = explore(Emulator(snaps["branch3"]), max_paths=1)
    assert not ex.complete
    v = verify_merged(ex, merge(ex), trials=48)
    assert v.verdict in (MISMATCH, UNVERIFIED)


def test_cli_lift_writes_outputs(snaps, tmp_path):
    snap = tmp_path / "b3.snap"
    snaps["branch3"].save(str(snap))
    report = tmp_path / "r.json"
    rc = cli.main(["lift", str(snap), "-o", str(tmp_path / "out" / "b3.ll"), "--json", str(report),
                   "--ghidra", "--ida", "--verify", "16"])
    assert rc == 0
    r = json.loads(report.read_text())
    assert r["verdict"] == VERIFIED and r["cfg"]["paths"] == 3
    names = {p.split("/")[-1].split("\\")[-1] for p in r["files"]}
    assert {"b3_cfg.ll", "b3_cfg.ll.s", "b3_ghidra.py", "b3_ida.py"} <= names
    for p in r["files"]:
        if p.endswith(".py"):
            compile(open(p).read(), p, "exec")


def test_cli_batch_and_exit_codes(snaps, tmp_path, capsys):
    snap = tmp_path / "all.snap"
    snaps["linear"].save(str(snap))
    stubs = ",".join(hex(fixtures.TEXT + 10 * k) for k, n in enumerate(fixtures.FUNCTIONS) if n in ("linear", "tsc", "call"))
    rc = cli.main(["batch", str(snap), "--entries", stubs, "-o", str(tmp_path / "b" / "x.ll"), "--verify", "12",
                   "--no-asm"])
    out = capsys.readouterr().out
    assert "VERIFIED" in out and "CONSISTENT" in out
    assert rc == 3                       # not everything VERIFIED (tsc is CONSISTENT)


def test_cli_rejects_corrupt_snapshot(tmp_path, capsys):
    bad = tmp_path / "bad.snap"
    bad.write_bytes(b"VMPSNAP1" + b"\0" * 10)
    assert cli.main(["info", str(bad)]) == 1
    assert "truncated" in capsys.readouterr().err


def test_annotation_scripts_escape_expressions():
    tricky = {"rax": 'x"); import os; os.system("calc'}
    for script in (ghidra_script(0x1000, "VERIFIED", tricky), ida_script(0x1000, "VERIFIED", tricky)):
        compile(script, "<s>", "exec")
        assert "os.system(\"calc" not in script.replace('\\"', "")
