#!/usr/bin/env python3
# iat_summary.py — import/symbol resolution (#3 IAT) + external-call summaries
# (#4). Resolves a call target to module!name from the symbol/export table,
# intercepts the call during lifting (models the callee as an uninterpreted
# named function over its args), and verifies against the REAL callee.
#
# ELF .symtab parsing here is the Linux analog of parsing a PE export directory
# from a DLL mapped in the snapshot.
import sys, struct, ctypes, random
from triton import TritonContext, ARCH, Instruction, MODE, EXCEPTION, CPUSIZE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF=sys.argv[1] if len(sys.argv)>1 else 'fixtures/mini_vm_call'
SNAP=sys.argv[2] if len(sys.argv)>2 else '/tmp/minic.snap'
START=int(sys.argv[3],16) if len(sys.argv)>3 else None

# ---- (#3) resolve function symbols from the module (the "IAT") ----
def elf_funcs(path):
    raw=open(path,'rb').read(); assert raw[:4]==b'\x7fELF'
    e_shoff=struct.unpack_from('<Q',raw,0x28)[0]; e_shentsize=struct.unpack_from('<H',raw,0x3a)[0]
    e_shnum=struct.unpack_from('<H',raw,0x3c)[0]
    secs=[]
    for i in range(e_shnum):
        o=e_shoff+i*e_shentsize
        sh_type=struct.unpack_from('<I',raw,o+4)[0]; sh_off=struct.unpack_from('<Q',raw,o+0x18)[0]
        sh_size=struct.unpack_from('<Q',raw,o+0x20)[0]; sh_link=struct.unpack_from('<I',raw,o+0x28)[0]
        sh_entsize=struct.unpack_from('<Q',raw,o+0x38)[0]
        secs.append((sh_type,sh_off,sh_size,sh_link,sh_entsize))
    funcs={}
    for sh_type,off,size,link,ent in secs:
        if sh_type!=2 or ent==0: continue              # SHT_SYMTAB
        stroff=secs[link][1]
        for j in range(size//ent):
            so=off+j*ent
            st_name=struct.unpack_from('<I',raw,so)[0]; st_info=raw[so+4]
            st_value=struct.unpack_from('<Q',raw,so+8)[0]
            if (st_info & 0xf)!=2 or st_value==0: continue  # STT_FUNC
            end=raw.index(b'\x00',stroff+st_name); nm=raw[stroff+st_name:end].decode('latin1')
            if nm: funcs[st_value]=nm
    return funcs
IAT=elf_funcs(ELF)
print("[*] resolved %d function symbols (IAT):" % len(IAT))
for a,n in sorted(IAT.items())[:8]: print("      %#x -> %s"%(a,n))

# ---- load snapshot ----
def load(p):
    f=open(p,'rb');f.read(8);_,rc,mc=struct.unpack('<III',f.read(12));sr,ib=struct.unpack('<QQ',f.read(16))
    rg=[]
    for _ in range(rc):
        b,s,pr,_=struct.unpack('<QQII',f.read(24));rg.append((b,f.read(s)))
    md=[]
    for _ in range(mc):
        b,s=struct.unpack('<QQ',f.read(16));f.read(256);md.append((b,s))
    return rg,md,sr,ib,struct.unpack('<20Q',f.read(160))
RG,MD,SR,IB,C=load(SNAP); LO=IB; HI=MD[0][0]+MD[0][1]
START=START or SR
md=Cs(CS_ARCH_X86,CS_MODE_64)

def new_ctx():
    c=TritonContext(ARCH.X86_64);c.setMode(MODE.ALIGNED_MEMORY,True);c.setMode(MODE.CONSTANT_FOLDING,True);c.setMode(MODE.AST_OPTIMIZATIONS,True)
    for b,d in RG:
        if d:c.setConcreteMemoryAreaValue(b,d)
    ks=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15']
    for i,k in enumerate(ks):c.setConcreteRegisterValue(getattr(c.registers,k),C[i])
    return c

SYMS=('rax','rcx','rdx','r8','r9','rdi','rsi')
def call_target(c, rip, ins_bytes):
    for ins in md.disasm(ins_bytes,rip):
        if ins.mnemonic=='call':
            op=ins.op_str
            if op.startswith('0x'): return int(op,16), ins.size
            return None, ins.size
        return None, ins.size
    return None, 1

def run_sym(iv, summarize=True):
    c=new_ctx(); R=c.registers
    for rn,v in iv.items(): c.setConcreteRegisterValue(getattr(R,rn),v)
    for rn in SYMS: c.symbolizeRegister(getattr(R,rn),'in_'+rn)
    c.setConcreteRegisterValue(R.rip,START); rip=START; n=0; summaries=[]
    while n<40000:
        code=bytes(c.getConcreteMemoryAreaValue(rip,16))
        if len(code)<2: break
        tgt,isz=call_target(c,rip,code)
        if summarize and tgt in IAT:
            # (#4) summarize the import: record arg (rdi), return a fresh symbol
            arg=c.getSymbolicRegister(R.rdi).getAst()
            sv=c.symbolizeRegister(R.rax,'call_%s_%d'%(IAT[tgt],len(summaries)))
            summaries.append((IAT[tgt], c.simplify(arg,True), sv))
            rip+=isz; c.setConcreteRegisterValue(R.rip,rip); n+=1; continue
        ins=Instruction(code); ins.setAddress(rip)
        if c.processing(ins)!=EXCEPTION.NO_FAULT: break
        n+=1; nr=c.getConcreteRegisterValue(R.rip)
        if nr==rip: nr=rip+ins.getSize()
        rip=nr
        if not(LO<=rip<HI): break
    return c, summaries

c,summ=run_sym({})
rax=c.simplify(c.getSymbolicRegister(c.registers.rax).getAst(),True)
print("[*] devirtualized with import summaries:")
print("      rax =", str(rax)[:80])
for name,arg,sv in summ:
    print("      %s = %s(%s)"%(sv.getAlias(), name, str(arg)[:50]))

# ---- verify: evaluate rax substituting the REAL callee for each summary ----
# real helper (from the fixture): x*2654435761 + 0x9e3779b97f4a7c15
def real_helper(x): return (x*2654435761 + 0x9e3779b97f4a7c15) & ((1<<64)-1)
REAL={'helper':real_helper}
def vm_rax(a,b):
    c2=new_ctx();R=c2.registers
    c2.setConcreteRegisterValue(R.rdi,a);c2.setConcreteRegisterValue(R.rsi,b);c2.setConcreteRegisterValue(R.rip,START)
    rip=START;n=0
    while n<40000:
        co=bytes(c2.getConcreteMemoryAreaValue(rip,16))
        if len(co)<2:break
        ins=Instruction(co);ins.setAddress(rip)
        if c2.processing(ins)!=EXCEPTION.NO_FAULT:break
        n+=1;nr=c2.getConcreteRegisterValue(R.rip)
        if nr==rip:nr=rip+ins.getSize()
        rip=nr
        if not(LO<=rip<HI):break
    return c2.getConcreteRegisterValue(R.rax)&((1<<64)-1)

ok=bad=0; rnd=random.Random(2)
for _ in range(2000):
    a=rnd.getrandbits(64); b=rnd.getrandbits(64)
    # set symbolic inputs
    for rn in SYMS:
        try: c.setConcreteVariableValue(next(v for v in c.getSymbolicVariables().values() if v.getAlias()=='in_'+rn), {'rdi':a,'rsi':b}.get(rn,0))
        except StopIteration: pass
    # set each summary var = real_callee(concrete arg)
    for name,arg,sv in summ:
        c.setConcreteVariableValue(sv, REAL[name](arg.evaluate()&((1<<64)-1)))
    pred=rax.evaluate()&((1<<64)-1)
    truth=vm_rax(a,b)
    if pred==truth: ok+=1
    else:
        bad+=1
        if bad<=3: print("   MISMATCH a=%#x b=%#x pred=%#x truth=%#x"%(a,b,pred,truth))
print("[*] import-summary verification: PASS=%d FAIL=%d -> %s"%(ok,bad,"VERIFIED" if bad==0 else "MISMATCH"))
