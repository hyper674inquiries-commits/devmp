import struct

import pytest

import fixtures
from unvmp.enumerate import find_vm_enters, group_by_target
from unvmp.resolve import Resolver
from unvmp.snapshot import Module, Region, Snapshot, SnapshotError, loads


def test_roundtrip(snaps):
    s = snaps["linear"]
    t = loads(s.dumps())
    assert t.dumps() == s.dumps()
    assert t.start_rip == s.start_rip and t.image_base == fixtures.BASE
    assert [m.name for m in t.modules] == ["fixture.exe", "helper.dll"]


@pytest.mark.parametrize("cut", [10, 36 + 5, 36 + 24 + 100])
def test_truncated_file_is_rejected(snaps, cut):
    with pytest.raises(SnapshotError, match="truncated"):
        loads(snaps["linear"].dumps()[:cut])


def test_trailing_bytes_are_rejected(snaps):
    with pytest.raises(SnapshotError, match="trailing"):
        loads(snaps["linear"].dumps() + b"x")


def test_bad_magic_and_version():
    good = Snapshot([], start_rip=1).dumps()
    with pytest.raises(SnapshotError, match="magic"):
        loads(b"NOTASNAP" + good[8:])
    with pytest.raises(SnapshotError, match="version"):
        loads(good[:8] + struct.pack("<I", 2) + good[12:])


def test_absurd_region_size_fails_without_allocating():
    raw = bytearray(Snapshot([Region(0x1000, b"abcd")]).dumps())
    struct.pack_into("<Q", raw, 36 + 8, 1 << 60)        # region size field
    with pytest.raises(SnapshotError, match="truncated"):
        loads(bytes(raw))


def test_module_span_prefers_image_base_then_start(snaps):
    s = snaps["linear"]
    assert s.module_span() == (fixtures.BASE, fixtures.BASE + fixtures.MOD_SIZE)
    s2 = Snapshot(s.regions, s.modules, s.ctx, s.start_rip, image_base=0)
    assert s2.module_span() == (fixtures.BASE, fixtures.BASE + fixtures.MOD_SIZE)
    s3 = Snapshot(s.regions, [], s.ctx, s.start_rip, 0)
    lo, hi = s3.module_span()
    assert lo <= s.start_rip < hi


def test_return_address(snaps):
    assert snaps["linear"].return_address() == fixtures.CALLER


@pytest.mark.parametrize("kind", ["call", "jmp"])
def test_enumerate_finds_both_stub_styles(kind):
    s = fixtures.build("linear", stub_kind=kind)
    enters = find_vm_enters(s)
    stubs = {e.stub for e in enters}
    expected = {fixtures.TEXT + 10 * k for k in range(len(fixtures.FUNCTIONS))}
    assert expected <= stubs
    assert all(e.kind == f"push-{kind}" for e in enters if e.stub in expected)
    assert len(group_by_target(enters)) >= len(fixtures.FUNCTIONS)


def test_enumerate_skips_non_executable_and_outside_targets():
    data = b"\x68\0\0\0\0\xE8" + struct.pack("<i", 0x100) + b"\x68\0\0\0\0\xE9" + struct.pack("<i", 0x7FFFFFF0)
    exe = Snapshot([Region(0x1000, data + bytes(0x200), 0x20)], [Module(0x1000, 0x1000, "m")], image_base=0x1000)
    assert [e.kind for e in find_vm_enters(exe)] == ["push-call"]          # second target is outside
    rw = Snapshot([Region(0x1000, data + bytes(0x200), 0x04)], [Module(0x1000, 0x1000, "m")], image_base=0x1000)
    assert find_vm_enters(rw) == []


def test_pe_export_resolution(snaps):
    names = Resolver.from_snapshot(snaps["call"]).names
    assert names == {fixtures.HELPER_BASE + 0x1000: "helper!helper"}
