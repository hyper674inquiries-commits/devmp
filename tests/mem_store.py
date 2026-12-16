#!/usr/bin/env python3
# mem_store.py — demonstrate memory-store reconstruction (#2):
# capture the OUTPUT store (to a non-stack address), lift its value across all
# paths, and verify the VM's actual stored memory matches the lifted value.
import struct, ctypes, random
from triton import TritonContext, ARCH, Instruction, MODE, EXCEPTION
import llvmlite.binding as llvm
for fn in ('initialize_native_target','initialize_native_asmprinter'):
    try: getattr(llvm,fn)()
    except Exception: pass

SNAP='/tmp/mini3.snap'; OUT=int(open('/tmp/outaddr.txt').read().strip(),16)
SYMS=('rax','rcx','rdx','r8','r9','rdi','rsi')
def load(p):
    f=open(p,'rb');f.read(8);_,rc,mc=struct.unpack('<III',f.read(12));sr,ib=struct.unpack('<QQ',f.read(16))
    rg=[]
    for _ in range(rc):
        b,s,pr,_=struct.unpack('<QQII',f.read(24));rg.append((b,f.read(s)))
    md=[]
    for _ in range(mc):
        b,s=struct.unpack('<QQ',f.read(16));f.read(256);md.append((b,s))
    return rg,md,sr,ib,struct.unpack('<20Q',f.read(160))
RG,MD,START,IB,C=load(SNAP);LO=IB;HI=MD[0][0]+MD[0][1]
STKLO=0x7ffff0000000; STKHI=STKLO+0x20000
def new_ctx():
    c=TritonContext(ARCH.X86_64);c.setMode(MODE.ALIGNED_MEMORY,True);c.setMode(MODE.CONSTANT_FOLDING,True);c.setMode(MODE.AST_OPTIMIZATIONS,True)
    for b,d in RG:
        if d:c.setConcreteMemoryAreaValue(b,d)
    ks=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15']
    for i,k in enumerate(ks):c.setConcreteRegisterValue(getattr(c.registers,k),C[i])
    return c
def run_sym(iv):
    c=new_ctx();R=c.registers
    for rn,v in iv.items():c.setConcreteRegisterValue(getattr(R,rn),v)
    for rn in SYMS:c.symbolizeRegister(getattr(R,rn),'in_'+rn)
    c.setConcreteRegisterValue(R.rip,START);rip=START;n=0;stores=[]
    while n<40000:
        co=bytes(c.getConcreteMemoryAreaValue(rip,16))
        if len(co)<2:break
        ins=Instruction(co);ins.setAddress(rip)
        if c.processing(ins)!=EXCEPTION.NO_FAULT:break
        for mem,ast in ins.getStoreAccess():
            stores.append((mem.getAddress(), mem.getSize()))
        n+=1;nr=c.getConcreteRegisterValue(R.rip)
        if nr==rip:nr=rip+ins.getSize()
        rip=nr
        if not(LO<=rip<HI):break
    return c,stores

c0,stores=run_sym({})
# output stores = stores to addresses OUTSIDE the scratch stack (globals/pointers)
out_addrs=sorted({a for a,s in stores if not (STKLO<=a<STKHI)})
print("[*] captured %d stores; output (non-stack) store addresses: %s" % (len(stores), [hex(x) for x in out_addrs]))
assert OUT in out_addrs, "expected store to OUT not captured"

# lift the VALUE stored at OUT (symbolic memory expr) for the canonical path
from triton import MemoryAccess, CPUSIZE
def out_value_expr(c):
    ma=MemoryAccess(OUT, CPUSIZE.QWORD)
    ast=c.getMemoryAst(ma)
    return c.simplify(ast, True) if ast is not None else None
print("[*] OUT value (path A) =", str(out_value_expr(c0))[:60])

# Reuse CFG enumeration to get the merged OUT-value across paths
def psig(c):
    s=[]
    for pc in c.getPathConstraints():
        for br in pc.getBranchConstraints():
            if br['isTaken']: s.append(br['dstAddr'])
    return tuple(s)
paths=[]; seen=set(); work=[{}]
while work and len(paths)<16:
    iv=work.pop(0); c,_=run_sym(iv); sg=psig(c)
    if sg in seen: continue
    seen.add(sg); ax=c.getAstContext(); pcs=c.getPathConstraints(); tk=[p.getTakenPredicate() for p in pcs]
    val=out_value_expr(c)
    gd=None if not tk else (tk[0] if len(tk)==1 else ax.land(tk))
    paths.append({'c':c,'val':val,'gd':gd})
    for i in range(len(tk)):
        cons=ax.lnot(tk[i]) if i==0 else ax.land(tk[:i]+[ax.lnot(tk[i])])
        try: md=c.getModel(cons)
        except Exception: md=None
        if not md: continue
        niv=dict(iv)
        for vid,m in md.items(): niv[c.getSymbolicVariable(vid).getAlias().replace('in_','')]=m.getValue()
        work.append(niv)
print("[*] OUT-value CFG: %d paths" % len(paths))

import re
def lift(c,ast,nm): return c.liftToLLVM(c.newSymbolicExpression(ast)).replace('@__triton','@'+nm)
def sigp(ir,nm):
    m=re.search(r'define (\S+) @%s\(([^)]*)\)'%nm,ir); ps=[q.strip().split()[-1].lstrip('%') for q in m.group(2).split(',') if q.strip()]; return m.group(1),ps
def strip(ir): return "\n".join(l for l in ir.splitlines() if l.strip() and not l.startswith(('; ModuleID','source_filename')))
decls="";allp=set();spec=[]
for i,p in enumerate(paths):
    ire=lift(p['c'],p['val'],'val%d'%i); rte,pe=sigp(ire,'val%d'%i); decls+=strip(ire)+"\n";allp|=set(pe);g=None
    if p['gd'] is not None and i<len(paths)-1:
        irg=lift(p['c'],p['gd'],'g%d'%i); rtg,pg=sigp(irg,'g%d'%i); decls+=strip(irg)+"\n";allp|=set(pg);g=(rtg,pg)
    spec.append((('val%d'%i,pe),g))
allp=sorted(allp)
def caa(ps): return ", ".join("i64 %%%s"%n for n in ps)
body="define i64 @out_value(%s){\nentry:\n"%(", ".join("i64 %%%s"%n for n in allp))
for i,((en,pe),g) in enumerate(spec): body+="  %%e%d=call i64 @%s(%s)\n"%(i,en,caa(pe))
for i,((en,pe),g) in enumerate(spec):
    if g is not None:
        rtg,pg=g; body+="  %%gc%d=call %s @g%d(%s)\n"%(i,rtg,i,caa(pg))
cur="%%e%d"%(len(spec)-1)
for i in range(len(spec)-2,-1,-1):
    body+="  %%s%d=select i1 %%gc%d, i64 %%e%d, i64 %s\n"%(i,i,i,cur);cur="%%s%d"%i
M=decls+body+("  ret i64 %s\n}\n"%cur)
mod=llvm.parse_assembly(M);mod.verify()
tm=llvm.Target.from_default_triple().create_target_machine();ee=llvm.create_mcjit_compiler(mod,tm);ee.finalize_object()
CF=ctypes.CFUNCTYPE(*([ctypes.c_uint64]*(1+len(allp))))(ee.get_function_address('out_value'))
pregs=[SYMS[int(p.split('_')[1])] for p in allp]

def vm_out(rdi,rsi):
    c=new_ctx();R=c.registers
    c.setConcreteRegisterValue(R.rdi,rdi);c.setConcreteRegisterValue(R.rsi,rsi);c.setConcreteRegisterValue(R.rip,START)
    rip=START;n=0
    while n<40000:
        co=bytes(c.getConcreteMemoryAreaValue(rip,16))
        if len(co)<2:break
        ins=Instruction(co);ins.setAddress(rip)
        if c.processing(ins)!=EXCEPTION.NO_FAULT:break
        n+=1;nr=c.getConcreteRegisterValue(R.rip)
        if nr==rip:nr=rip+ins.getSize()
        rip=nr
        if not(LO<=rip<HI):break
    return struct.unpack('<Q',bytes(c.getConcreteMemoryAreaValue(OUT,8)))[0]  # read stored memory

rnd=random.Random(3);ok=bad=0
for _ in range(2000):
    a=rnd.choice([rnd.getrandbits(64),rnd.randrange(0,200)]);b=rnd.choice([rnd.getrandbits(64),rnd.randrange(0,200)])
    iv={'rdi':a,'rsi':b}
    pv=CF(*[iv.get(r,0)&((1<<64)-1) for r in pregs])&((1<<64)-1)
    tv=vm_out(a,b)&((1<<64)-1)
    if pv==tv:ok+=1
    else:
        bad+=1
        if bad<=3:print("  MISMATCH a=%#x b=%#x pred=%#x mem=%#x"%(a,b,pv,tv))
print("[*] MEMORY-STORE reconstruction verify (reads VM memory at OUT): PASS=%d FAIL=%d -> %s"%(ok,bad,"VERIFIED" if bad==0 else "MISMATCH"))
