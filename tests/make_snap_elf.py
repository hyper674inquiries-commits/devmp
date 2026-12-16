#!/usr/bin/env python3
# make_snap_elf.py — build a VMPSNAP1 snapshot of a function in a (no-pie) ELF,
# for validating the devirtualizer on a ground-truth fixture.
#   python make_snap_elf.py mini_vm 0x401126 out.snap [a] [b]
import sys, struct
elf_path=sys.argv[1]; start=int(sys.argv[2],16); out=sys.argv[3]
a_in=int(sys.argv[4],0) if len(sys.argv)>4 else 3
b_in=int(sys.argv[5],0) if len(sys.argv)>5 else 5
raw=open(elf_path,'rb').read()
assert raw[:4]==b'\x7fELF' and raw[4]==2, "need ELF64"
e_phoff=struct.unpack_from('<Q',raw,0x20)[0]
e_phentsize=struct.unpack_from('<H',raw,0x36)[0]
e_phnum=struct.unpack_from('<H',raw,0x38)[0]
regions=[]; lo=1<<63; hi=0
for i in range(e_phnum):
    off=e_phoff+i*e_phentsize
    p_type,p_flags,p_offset,p_vaddr,p_paddr,p_filesz,p_memsz,p_align=struct.unpack_from('<IIQQQQQQ',raw,off)
    if p_type!=1: continue  # PT_LOAD
    data=bytearray(raw[p_offset:p_offset+p_filesz]); data += b'\x00'*(p_memsz-p_filesz)
    regions.append((p_vaddr, bytes(data), p_flags))
    lo=min(lo,p_vaddr); hi=max(hi,p_vaddr+p_memsz)
# stack
STK=0x7ffff0000000; STK_SZ=0x20000
SENTINEL=0x4b4b0000  # outside module -> engine treats as vm-exit
stack=bytearray(STK_SZ); rsp=STK+0x18000
struct.pack_into('<Q',stack,rsp-STK, SENTINEL)
regions.append((STK, bytes(stack), 6))

mods=[(lo, hi-lo, b"fixture")]
with open(out,'wb') as f:
    f.write(b"VMPSNAP1"); f.write(struct.pack('<III',1,len(regions),len(mods)))
    f.write(struct.pack('<QQ', start, lo))
    for base,data,prot in regions:
        f.write(struct.pack('<QQII', base, len(data), prot, 0)); f.write(data)
    for base,size,name in mods:
        nm=name[:255]+b'\x00'*(256-len(name[:255])); f.write(struct.pack('<QQ',base,size)); f.write(nm)
    ctx=[0]*16
    # index: rax0 rbx1 rcx2 rdx3 rsi4 rdi5 rbp6 rsp7 r8..r15
    ctx[5]=a_in   # rdi = a (SysV arg0)
    ctx[4]=b_in   # rsi = b (SysV arg1)
    ctx[7]=rsp
    ctx += [start, 0x202, 0, 0]  # rip, rflags, gs_base, fs_base
    f.write(struct.pack('<20Q', *ctx))
print("wrote %s: module=[%#x,%#x) start=%#x rsp=%#x rdi(a)=%d rsi(b)=%d" % (out,lo,hi,start,rsp,a_in,b_in))
