import sys
from pathlib import Path

import pefile
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import pe_rebuild  # noqa: E402


def sample_pe():
    """A real 64-bit PE: the Windows Python executable. On Linux and macOS the
    interpreter is not a PE, so these tests are skipped there."""
    exe = Path(sys.executable)
    if exe.read_bytes()[:2] != b"MZ":
        pytest.skip("needs a Windows PE executable as the sample")
    pe = pefile.PE(str(exe), fast_load=True)
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        pytest.skip("needs a 64-bit Python executable as the sample PE")
    return str(exe)


def test_round_trip_imports_and_entry_point(tmp_path):
    src = sample_pe()
    spec, oep = pe_rebuild.imports_of(src)
    out = tmp_path / "rebuilt.exe"
    pe_rebuild.rebuild(src, str(out), spec, oep + 0x10)
    got, new_oep = pe_rebuild.imports_of(str(out))
    assert new_oep == oep + 0x10
    norm = lambda s: {(d.lower(), f, slot) for d, v in s.items() for f, slot in v}
    assert norm(got) == norm(spec)
    assert not pefile.PE(str(out)).get_warnings()


def test_non_contiguous_slots_get_separate_descriptors():
    runs = pe_rebuild.thunk_runs({"k.dll": [("B", 0x2010), ("A", 0x2000), ("C", 0x3000), ("Bx", 0x2008)]})
    assert runs == [("k.dll", [("A", 0x2000), ("Bx", 0x2008), ("B", 0x2010)]), ("k.dll", [("C", 0x3000)])]


def test_scattered_slots_rebuild_correctly(tmp_path):
    src = sample_pe()
    spec, oep = pe_rebuild.imports_of(src)
    dll, funcs = next(iter(spec.items()))
    scrambled = {dll: list(reversed(funcs))}
    out = tmp_path / "r.exe"
    pe_rebuild.rebuild(src, str(out), scrambled, oep)
    got, _ = pe_rebuild.imports_of(str(out))
    assert {(f, s) for f, s in next(iter(got.values()))} == set(funcs)
