#!/usr/bin/env python3
# pe_rebuild.py — Scylla-lite: rebuild a PE's import table from a resolved
# import list and set the recovered OEP, producing a standalone PE.
#
# Inputs:
#   base PE (the dumped image; its IMPORT data-directory may be wiped)
#   imports: { dll_name: [ (func_name, first_thunk_rva), ... ] }
#     first_thunk_rva is the IAT slot the code references for that import
#     (recovered by the resolver); the loader fills it at load time.
#   oep_rva: recovered original entry point
#
# Output: a new PE with a valid import directory + EP=oep. Structural validity
# (parses, imports resolve, EP set) is checkable here; running it needs Windows.
import sys, struct
import pefile

def align(x,a): return (x + a - 1) & ~(a - 1)

class RebuildError(Exception):
    pass


def thunk_runs(imports):
    """Split each DLL's (func, iat_slot_rva) list into runs of consecutive
    8-byte slots. One import descriptor covers one run: the loader fills
    FirstThunk[i] from ILT[i], so a descriptor's slots must be contiguous and
    in the same order as its names."""
    runs = []
    for dll, funcs in imports.items():
        run = []
        for fn, slot in sorted(funcs, key=lambda f: f[1]):
            if run and slot != run[-1][1] + 8:
                runs.append((dll, run)); run = []
            run.append((fn, slot))
        if run:
            runs.append((dll, run))
    return runs


def rebuild(base_path, out_path, imports, oep_rva):
    pe = pefile.PE(base_path)
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        raise RebuildError("only PE32+ (x64) images are supported")
    runs = thunk_runs(imports)
    SA = pe.OPTIONAL_HEADER.SectionAlignment
    FA = pe.OPTIONAL_HEADER.FileAlignment
    last = pe.sections[-1]
    new_rva = align(last.VirtualAddress + last.Misc_VirtualSize, SA)
    new_off = align(len(pe.__data__), FA)

    # ---- lay out the new import section in memory (RVA space) ----
    # order: [descriptors][dll names][per-dll: ILT][hint/name entries]
    desc_sz = 20 * (len(runs) + 1)                 # +1 null terminator
    buf = bytearray()
    def put(off, b):
        if len(buf) < off + len(b): buf.extend(b'\x00' * (off + len(b) - len(buf)))
        buf[off:off+len(b)] = b

    cur = desc_sz
    # dll name strings
    dll_name_rva = {}
    for dll in imports:
        dll_name_rva[dll] = new_rva + cur
        s = dll.encode() + b'\x00'
        put(cur, s); cur += len(s)
    cur = align(cur, 2)
    # hint/name entries + ILTs
    ilt_rva = []
    for dll, funcs in runs:
        # hint/name entries first
        name_rva = {}
        for fn,_slot in funcs:
            name_rva[fn] = new_rva + cur
            e = struct.pack('<H', 0) + fn.encode() + b'\x00'   # hint=0
            if len(e) & 1: e += b'\x00'
            put(cur, e); cur += len(e)
        # ILT (OriginalFirstThunk): array of 8-byte RVAs to hint/name, null-term
        ilt_rva.append(new_rva + cur)
        for fn,_slot in funcs:
            put(cur, struct.pack('<Q', name_rva[fn])); cur += 8
        put(cur, struct.pack('<Q', 0)); cur += 8

    # descriptors
    descs = bytearray()
    for (dll, funcs), ilt in zip(runs, ilt_rva):
        first_thunk = funcs[0][1]                 # first IAT slot of this run
        descs += struct.pack('<IIIII',
            ilt & 0xffffffff,                     # OriginalFirstThunk (ILT)
            0, 0,
            dll_name_rva[dll] & 0xffffffff,       # Name
            first_thunk & 0xffffffff)             # FirstThunk (IAT)
    descs += b'\x00'*20
    put(0, bytes(descs))

    sec_vsize = len(buf)
    sec_rawsz = align(sec_vsize, FA)
    raw = bytes(buf) + b'\x00'*(sec_rawsz - sec_vsize)

    # ---- add section header ----
    # build an IMAGE_SECTION_HEADER
    name = b'.unvmp\x00\x00'
    CHAR = 0xC0000040  # INITIALIZED_DATA | READ | WRITE
    sh = struct.pack('<8sIIIIIIHHI', name, sec_vsize, new_rva, sec_rawsz, new_off,
                     0,0,0,0, CHAR)
    # locate section table end
    file_hdr_off = pe.DOS_HEADER.e_lfanew + 4
    opt_sz = pe.FILE_HEADER.SizeOfOptionalHeader
    sectbl = file_hdr_off + 20 + opt_sz
    nsec = pe.FILE_HEADER.NumberOfSections
    sh_off = sectbl + nsec*40

    data = bytearray(pe.__data__)
    # ensure there's room for one more section header (before first raw section)
    first_raw = min(s.PointerToRawData for s in pe.sections if s.PointerToRawData)
    if sh_off + 40 > min(first_raw, pe.OPTIONAL_HEADER.SizeOfHeaders):
        # Writing the header here would overwrite the first section's bytes.
        raise RebuildError("no room in the PE header for another section header")
    data[sh_off:sh_off+40] = sh
    # bump NumberOfSections
    struct.pack_into('<H', data, file_hdr_off + 2, nsec + 1)
    # set EP
    ep_off = file_hdr_off + 20 + 16   # AddressOfEntryPoint @ opt+16
    struct.pack_into('<I', data, ep_off, oep_rva)
    # SizeOfImage @ opt + 56
    soi_off = file_hdr_off + 20 + 56
    struct.pack_into('<I', data, soi_off, align(new_rva + sec_vsize, SA))
    # IMPORT data directory (index 1): RVA=descriptors(new_rva), size
    # data dir starts at opt + 112 for PE32+
    dd = file_hdr_off + 20 + 112
    struct.pack_into('<II', data, dd + 1*8, new_rva, len(descs))
    # append the new section raw bytes
    if len(data) < new_off: data.extend(b'\x00'*(new_off-len(data)))
    data.extend(raw)
    open(out_path,'wb').write(data)
    return out_path

def imports_of(path):
    """The import spec of an existing PE, in rebuild()'s format."""
    pe = pefile.PE(path)
    spec = {}
    for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        lst = [(imp.name.decode(), imp.address - pe.OPTIONAL_HEADER.ImageBase) for imp in d.imports if imp.name]
        if lst:
            spec.setdefault(d.dll.decode(), []).extend(lst)
    return spec, pe.OPTIONAL_HEADER.AddressOfEntryPoint


if __name__ == '__main__':
    import argparse, json
    ap = argparse.ArgumentParser(description="Rebuild the import table of a dumped PE and set its entry point.")
    ap.add_argument("dump"); ap.add_argument("out")
    ap.add_argument("--imports", help='JSON {"dll": [["func", iat_slot_rva], ...]} (default: the dump\'s own imports)')
    ap.add_argument("--oep", type=lambda v: int(v, 0), help="entry point RVA (default: the dump\'s own)")
    a = ap.parse_args()
    spec, oep = imports_of(a.dump)
    if a.imports:
        spec = {dll: [tuple(x) for x in v] for dll, v in json.load(open(a.imports)).items()}
    if a.oep is not None:
        oep = a.oep
    try:
        rebuild(a.dump, a.out, spec, oep)
    except RebuildError as e:
        sys.exit(f"error: {e}")
    print("[*] rebuilt %s (EP=%#x, %d DLLs, %d descriptors)" % (a.out, oep, len(spec), len(thunk_runs(spec))))
