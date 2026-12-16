#!/usr/bin/env python3
# cfg_merge.py — prototype: devirtualize a 2-path (one-branch) function by
# lifting both paths + the branch condition and merging with an LLVM `select`.
# Validates on the mini_vm fixture where ground truth is known.
import struct, ctypes
from triton import TritonContext, ARCH, Instruction, MODE, EXCEPTION

SNAP='/tmp/mini.snap'
SYMS=('rax','rcx','rdx','r8','r9','rdi','rsi')  # fixed symbolization order

def load(path):
    f=open(path,'rb');f.read(8);ver,rc,mc=struct.unpack('<III',f.read(12));sr,ib=struct.unpack('<QQ',f.read(16))
    regs=[]
    for _ in range(rc):
        b,s,p,_=struct.unpack('<QQII',f.read(24));regs.append((b,f.read(s)))
    mods=[]
    for _ in range(mc):
        b,s=struct.unpack('<QQ',f.read(16));f.read(256);mods.append((b,s))
    return regs,mods,sr,ib,struct.unpack('<20Q',f.read(160))
REGS,MODS,START,IB,C=load(SNAP); MOD_LO=IB;MOD_HI=MODS[0][0]+MODS[0][1]

def new_ctx():
    c=TritonContext(ARCH.X86_64);c.setMode(MODE.ALIGNED_MEMORY,True);c.setMode(MODE.CONSTANT_FOLDING,True);c.setMode(MODE.AST_OPTIMIZATIONS,True)
    for b,d in REGS:
        if d:c.setConcreteMemoryAreaValue(b,d)
    ks=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15']
    for i,k in enumerate(ks):c.setConcreteRegisterValue(getattr(c.registers,k),C[i])
    return c

def run_symbolic(rdi, rsi):
    c=new_ctx(); R=c.registers
    # set concrete inputs FIRST, then symbolize (symbolize keeps concrete as the
    # variable's value; setting concrete AFTER symbolize would clear the var).
    c.setConcreteRegisterValue(R.rdi,rdi); c.setConcreteRegisterValue(R.rsi,rsi)
    for rn in SYMS: c.symbolizeRegister(getattr(R,rn),'in_'+rn)
    c.setConcreteRegisterValue(R.rip,START); rip=START; n=0
    while n<20000:
        code=bytes(c.getConcreteMemoryAreaValue(rip,16))
        if len(code)<2: break
        ins=Instruction(code); ins.setAddress(rip)
        if c.processing(ins)!=EXCEPTION.NO_FAULT: break
        n+=1; nr=c.getConcreteRegisterValue(R.rip)
        if nr==rip: nr=rip+ins.getSize()
        rip=nr
        if not(MOD_LO<=rip<MOD_HI): break
    return c

# Path A: snapshot inputs (3,5 -> a<b)
ca=run_symbolic(3,5)
seA=ca.getSymbolicRegister(ca.registers.rax)
exprA=ca.simplify(seA.getAst(), True)
# branch predicate from path A
pcs=ca.getPathConstraints()
pred=None
for pc in pcs:
    if pc.isMultipleBranches():
        for br in pc.getBranchConstraints():
            if br['isTaken']: pred=br['constraint']
print("[*] pathA rax =", str(exprA)[:80])
print("[*] branch predicate =", str(pred)[:80])

# find inputs that flip the branch -> path B
modelB=None
for pc in pcs:
    if pc.isMultipleBranches():
        for br in pc.getBranchConstraints():
            if not br['isTaken']:
                modelB=ca.getModel(br['constraint']); break
rdiB=3; rsiB=5
if modelB:
    for sid,m in modelB.items():
        al=ca.getSymbolicVariable(sid).getAlias()
        if al=='in_rdi': rdiB=m.getValue()
        if al=='in_rsi': rsiB=m.getValue()
print("[*] path B inputs: rdi=%#x rsi=%#x (a>=b: %s)"%(rdiB,rsiB,rdiB>=rsiB))
cb=run_symbolic(rdiB, rsiB)
seB=cb.getSymbolicRegister(cb.registers.rax)
exprB=cb.simplify(seB.getAst(), True)
print("[*] pathB rax =", str(exprB)[:80])

# lift the three to LLVM (consistent SymVar names across contexts)
def lift(ctx, ast, name):
    se=ctx.newSymbolicExpression(ast)
    ir=ctx.liftToLLVM(se)
    return ir.replace('@__triton','@'+name)
irA=lift(ca, exprA, 'pathA')
irB=lift(cb, exprB, 'pathB')
irC=lift(ca, pred,  'cond')

import re
def sig(ir, name):
    m=re.search(r'define [^@]*@%s\(([^)]*)\)'%name, ir)
    params=[p.strip() for p in m.group(1).split(',') if p.strip()] if m else []
    names=[p.split()[-1].lstrip('%') for p in params]
    rtype=re.search(r'define (\S+) @%s'%name, ir).group(1)
    return rtype, names, m.group(0)
rtA,pA,_=sig(irA,'pathA'); rtB,pB,_=sig(irB,'pathB'); rtC,pC,_=sig(irC,'cond')
print("[*] sigs: pathA%s pathB%s cond ret=%s%s"%(pA,pB,rtC,pC))

# merged function params = union of all SymVars (here SymVar_5,6 = rdi,rsi)
allp=[];
for p in pA+pB+pC:
    if p not in allp: allp.append(p)
allp.sort()
def body(ir,name): # strip module header, keep the define
    return "\n".join(l for l in ir.splitlines() if l.strip() and not l.startswith(('; ModuleID','source_filename')))
merged  = body(irA,'pathA')+"\n"+body(irB,'pathB')+"\n"+body(irC,'cond')+"\n"
# call helpers with their own param subset
def callargs(pnames): return ", ".join("i64 %%%s"%n for n in pnames)
cond_i1 = rtC.strip()
merged += "define i64 @devirt_rax(%s) {\nentry:\n"%(", ".join("i64 %%%s"%n for n in allp))
merged += "  %%cv = call %s @cond(%s)\n"%(cond_i1, callargs(pC))
if cond_i1!='i1':
    merged += "  %cb = trunc %s %%cv to i1\n".replace('%s',cond_i1)
    csel='%cb'
else:
    csel='%cv'
merged += "  %%ra = call i64 @pathA(%s)\n"%callargs(pA)
merged += "  %%rb = call i64 @pathB(%s)\n"%callargs(pB)
merged += "  %%r = select i1 %s, i64 %%ra, i64 %%rb\n  ret i64 %%r\n}\n"%csel
open('/tmp/merged.ll','w').write(merged)
print("[*] wrote /tmp/merged.ll")

# verify merged via llvmlite JIT vs the real VM
import llvmlite.binding as llvm
for fn in ('initialize_native_target','initialize_native_asmprinter'):
    try: getattr(llvm,fn)()
    except Exception: pass
mod=llvm.parse_assembly(merged); mod.verify()
tm=llvm.Target.from_default_triple().create_target_machine()
ee=llvm.create_mcjit_compiler(mod, tm)
ee.finalize_object()
fp=ee.get_function_address('devirt_rax')
CF=ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64)(fp)

def vm(rdi,rsi):
    c=new_ctx(); R=c.registers
    c.setConcreteRegisterValue(R.rdi,rdi);c.setConcreteRegisterValue(R.rsi,rsi);c.setConcreteRegisterValue(R.rip,START)
    rip=START;n=0
    while n<20000:
        code=bytes(c.getConcreteMemoryAreaValue(rip,16))
        if len(code)<2:break
        ins=Instruction(code);ins.setAddress(rip)
        if c.processing(ins)!=EXCEPTION.NO_FAULT:break
        n+=1;nr=c.getConcreteRegisterValue(R.rip)
        if nr==rip:nr=rip+ins.getSize()
        rip=nr
        if not(MOD_LO<=rip<MOD_HI):break
    return c.getConcreteRegisterValue(R.rax)&((1<<64)-1)

import random
ok=bad=0; rnd=random.Random(1)
# SymVar_5=rdi is first param? allp sorted -> ['SymVar_5','SymVar_6']; devirt_rax(SymVar_5=rdi, SymVar_6=rsi)
for _ in range(2000):
    a=rnd.getrandbits(64); b=rnd.getrandbits(64)
    pred_=CF(a,b)&((1<<64)-1); truth=vm(a,b)
    if pred_==truth: ok+=1
    else:
        bad+=1
        if bad<=3: print("   MISMATCH a=%#x b=%#x pred=%#x truth=%#x"%(a,b,pred_,truth))
print("[*] MERGED verification: PASS=%d FAIL=%d  -> %s"%(ok,bad,"VERIFIED" if bad==0 else "MISMATCH"))
