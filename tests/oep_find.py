#!/usr/bin/env python3
# oep_find.py — automatic OEP recovery via the write-then-execute heuristic.
# Emulates the unpacker stub; the OEP is the first address executed that lies in
# a region written during this run (self-modifying unpack). Validated on
# oep_fixture (recovered OEP must equal &buf).
import sys, struct
from unicorn import *
from unicorn.x86_const import *

ELF=sys.argv[1]; START=int(sys.argv[2],16); EXPECT=int(sys.argv[3],16) if len(sys.argv)>3 else None

raw=open(ELF,'rb').read()
e_phoff=struct.unpack_from('<Q',raw,0x20)[0]; e_phentsize=struct.unpack_from('<H',raw,0x36)[0]; e_phnum=struct.unpack_from('<H',raw,0x38)[0]
def al(x,a=0x1000): return (x+a-1)&~(a-1)
uc=Uc(UC_ARCH_X86,UC_MODE_64)
loaded=[]
for i in range(e_phnum):
    o=e_phoff+i*e_phentsize
    p_type,p_flags,p_off,p_vaddr,p_paddr,p_filesz,p_memsz,p_align=struct.unpack_from('<IIQQQQQQ',raw,o)
    if p_type!=1: continue
    b=al(p_vaddr & ~0xFFF); e=al(p_vaddr+p_memsz)
    for a in range(b,e,0x1000):
        try: uc.mem_map(a,0x1000,UC_PROT_ALL)
        except UcError: pass
    uc.mem_write(p_vaddr, raw[p_off:p_off+p_filesz])
    loaded.append((p_vaddr,p_vaddr+p_memsz))
# stack
STK=0x7ffff0000000; uc.mem_map(STK-0x200000,0x200000)
uc.reg_write(UC_X86_REG_RSP, STK-0x1000)
HALT=0x5555000000; uc.mem_map(HALT,0x1000); uc.mem_write(HALT,b'\xf4')
uc.mem_write(uc.reg_read(UC_X86_REG_RSP), struct.pack('<Q',HALT))

written=set(); state={'oep':None,'ins':0}
def hook_mem_write(u,access,addr,size,value,ud):
    for a in range(addr,addr+size): written.add(a)
def hook_code(u,addr,size,ud):
    state['ins']+=1
    if state['ins']>5_000_000: u.emu_stop(); return
    if state['oep'] is None and addr in written:
        state['oep']=addr; u.emu_stop()   # first execution of a just-written byte
def hook_unmapped(u,access,addr,size,value,ud):
    try: u.mem_map(addr&~0xFFF,0x1000,UC_PROT_ALL); return True
    except UcError: return False
uc.hook_add(UC_HOOK_MEM_WRITE, hook_mem_write)
uc.hook_add(UC_HOOK_CODE, hook_code)
uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED|UC_HOOK_MEM_FETCH_UNMAPPED, hook_unmapped)
try: uc.emu_start(START, HALT, 0, 0)
except UcError as e: pass

oep=state['oep']
print("[*] recovered OEP: %s after %d instructions" % (hex(oep) if oep else "none", state['ins']))
if EXPECT is not None:
    print("[*] expected OEP (&buf): %#x  ->  %s" % (EXPECT, "MATCH" if oep==EXPECT else "MISMATCH"))
