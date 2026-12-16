#!/usr/bin/env python3
# Build a VMPSNAP1 snapshot from a PE (Linux test harness for the C++ engine).
import sys, struct
import pefile
pe=pefile.PE(sys.argv[1], fast_load=False)
IB=pe.OPTIONAL_HEADER.ImageBase
EP=IB+pe.OPTIONAL_HEADER.AddressOfEntryPoint
IMG=pe.OPTIONAL_HEADER.SizeOfImage
raw=open(sys.argv[1],'rb').read()
out=sys.argv[2]
start=int(sys.argv[3],16) if len(sys.argv)>3 else EP

regions=[]
for s in pe.sections:
    d=raw[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    if d: regions.append((IB+s.VirtualAddress, s.Misc_VirtualSize or len(d), 0x40, d))
# stack region
STK_BASE=0x7ffd0000; STK_SZ=0x10000
stack=bytearray(STK_SZ)
rsp=STK_BASE+0xf000
struct.pack_into('<Q', stack, rsp-STK_BASE, IB+0x1000)
regions.append((STK_BASE, STK_SZ, 0x04, bytes(stack)))

# synthesize minimal OS state so the Linux self-test runs like a real snapshot
# (a real Windows snapshot captures these for real).
TEB=0x600000000000; PEB=0x600000002000; LDR=0x600000004000
teb=bytearray(0x2000); struct.pack_into('<Q', teb, 0x30, TEB); struct.pack_into('<Q', teb, 0x60, PEB)
peb=bytearray(0x1000); struct.pack_into('<Q', peb, 0x18, LDR)
ldr=bytearray(0x1000); struct.pack_into('<Q', ldr, 0x10, LDR+0x100); struct.pack_into('<Q', ldr, 0x110, LDR+0x100)
regions.append((TEB, 0x2000, 0x04, bytes(teb)))
regions.append((PEB, 0x1000, 0x04, bytes(peb)))
regions.append((LDR, 0x1000, 0x04, bytes(ldr)))
kuser=bytearray(0x1000); struct.pack_into('<Q', kuser, 0x14, 0x01d00000)
regions.append((0x7ffe0000, 0x1000, 0x04, bytes(kuser)))
GS_BASE=TEB

mods=[(IB, IMG, b"Anomaly_unpacked.exe")]

with open(out,'wb') as f:
    # FileHeader: magic[8] ver u32 rcount u32 mcount u32 start u64 imagebase u64
    f.write(b"VMPSNAP1")
    f.write(struct.pack('<III', 1, len(regions), len(mods)))
    f.write(struct.pack('<QQ', start, IB))
    for base,size,prot,data in regions:
        # RegionHeader: base u64 size u64 prot u32 pad u32
        f.write(struct.pack('<QQII', base, len(data), prot, 0))
        f.write(data)
    for base,size,name in mods:
        nm=name[:255]+b'\x00'*(256-len(name[:255]))
        f.write(struct.pack('<QQ', base, size)); f.write(nm)
    # Context: 20 x u64 (rax..r15, rip, rflags, gs_base, fs_base)
    ctx=[0]*16
    ctx+= [start, 0x202, GS_BASE, 0]  # rip, rflags, gs_base, fs_base
    # set rsp (index 7)
    ctx[7]=rsp
    f.write(struct.pack('<20Q', *ctx))
print(f"wrote {out}: {len(regions)} regions, start={start:#x}, rsp={rsp:#x}")
