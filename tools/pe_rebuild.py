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

def rebuild(base_path, out_path, imports, oep_rva):
    pe = pefile.PE(base_path)
    SA = pe.OPTIONAL_HEADER.SectionAlignment
    FA = pe.OPTIONAL_HEADER.FileAlignment
    last = pe.sections[-1]
    new_rva = align(last.VirtualAddress + last.Misc_VirtualSize, SA)
    new_off = align(len(pe.__data__), FA)

    # ---- lay out the new import section in memory (RVA space) ----
    # order: [descriptors][dll names][per-dll: ILT][hint/name entries]
    ndll = len(imports)
    desc_sz = 20 * (ndll + 1)                      # +1 null terminator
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
    ilt_rva = {}
    for dll, funcs in imports.items():
        # hint/name entries first
        name_rva = {}
        for fn,_slot in funcs:
            name_rva[fn] = new_rva + cur
            e = struct.pack('<H', 0) + fn.encode() + b'\x00'   # hint=0
            if len(e) & 1: e += b'\x00'
            put(cur, e); cur += len(e)
        # ILT (OriginalFirstThunk): array of 8-byte RVAs to hint/name, null-term
        ilt_rva[dll] = new_rva + cur
        for fn,_slot in funcs:
            put(cur, struct.pack('<Q', name_rva[fn])); cur += 8
        put(cur, struct.pack('<Q', 0)); cur += 8

    # descriptors
    descs = bytearray()
    for dll, funcs in imports.items():
        first_thunk = funcs[0][1]                 # IAT RVA (code's slots) for this dll
        descs += struct.pack('<IIIII',
            ilt_rva[dll] & 0xffffffff,            # OriginalFirstThunk (ILT)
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
    if sh_off + 40 > first_raw:
        print("[!] no room in header for a new section (would need to relocate); demo stops")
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

if __name__ == '__main__':
    base, out = sys.argv[1], sys.argv[2]
    # recover the import spec (resolver output) from the ORIGINAL, incl IAT slots
    pe = pefile.PE(base)
    oep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    spec = {}
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        dll = d.dll.decode()
        lst = []
        for imp in d.imports:
            if imp.name: lst.append((imp.name.decode(), imp.address - pe.OPTIONAL_HEADER.ImageBase))
        if lst: spec[dll] = lst
    rebuild(base, out, spec, oep)
    print("[*] rebuilt %s (EP=%#x, %d DLLs)" % (out, oep, len(spec)))
