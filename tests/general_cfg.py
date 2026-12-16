#!/usr/bin/env python3
# general_cfg.py — N-branch CFG reconstruction: enumerate all paths via
# iterative concolic, lift each path's output + full guard, and merge into a
# nested LLVM select. Validated on the 3-path mini_vm2 fixture.
import sys, struct, ctypes, random
from triton import TritonContext, ARCH, Instruction, MODE, EXCEPTION
import llvmlite.binding as llvm
for fn in ('initialize_native_target','initialize_native_asmprinter'):
    try: getattr(llvm,fn)()
    except Exception: pass

SNAP=sys.argv[1] if len(sys.argv)>1 else '/tmp/mini2.snap'
SYMS=('rax','rcx','rdx','r8','r9','rdi','rsi')
MAXPATHS=32

def load(p):
    f=open(p,'rb');f.read(8);_,rc,mc=struct.unpack('<III',f.read(12));sr,ib=struct.unpack('<QQ',f.read(16))
    rg=[]
    for _ in range(rc):
        b,s,pr,_=struct.unpack('<QQII',f.read(24));rg.append((b,f.read(s)))
    md=[]
    for _ in range(mc):
        b,s=struct.unpack('<QQ',f.read(16));f.read(256);md.append((b,s))
    return rg,md,sr,ib,struct.unpack('<20Q',f.read(160))
RG,MD,START,IB,C=load(SNAP); LO=IB; HI=MD[0][0]+MD[0][1]

def new_ctx():
    c=TritonContext(ARCH.X86_64);c.setMode(MODE.ALIGNED_MEMORY,True);c.setMode(MODE.CONSTANT_FOLDING,True);c.setMode(MODE.AST_OPTIMIZATIONS,True)
    for b,d in RG:
        if d:c.setConcreteMemoryAreaValue(b,d)
    ks=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15']
    for i,k in enumerate(ks):c.setConcreteRegisterValue(getattr(c.registers,k),C[i])
    return c

def run_symbolic(iv):
    c=new_ctx(); R=c.registers
    for rn,v in iv.items(): c.setConcreteRegisterValue(getattr(R,rn),v)
    for rn in SYMS: c.symbolizeRegister(getattr(R,rn),'in_'+rn)
    c.setConcreteRegisterValue(R.rip,START); rip=START; n=0
    while n<40000:
        code=bytes(c.getConcreteMemoryAreaValue(rip,16))
        if len(code)<2: break
        ins=Instruction(code); ins.setAddress(rip)
        if c.processing(ins)!=EXCEPTION.NO_FAULT: break
        n+=1; nr=c.getConcreteRegisterValue(R.rip)
        if nr==rip: nr=rip+ins.getSize()
        rip=nr
        if not(LO<=rip<HI): break
    return c

def path_sig(ctx):
    # all virtual branches share one native srcAddr; distinguish by the taken
    # branch's dstAddr sequence.
    sig=[]
    for pc in ctx.getPathConstraints():
        for br in pc.getBranchConstraints():
            if br['isTaken']: sig.append(br['dstAddr'])
    return tuple(sig)

# ---- enumerate paths (iterative concolic) ----
paths=[]; seen=set()
work=[{}]  # start with snapshot-default inputs
while work and len(paths)<MAXPATHS:
    iv=work.pop(0)
    ctx=run_symbolic(iv)
    sig=path_sig(ctx)
    if sig in seen: continue
    seen.add(sig)
    actx=ctx.getAstContext()
    pcs=ctx.getPathConstraints()
    taken=[pc.getTakenPredicate() for pc in pcs]
    rax=ctx.getSymbolicRegister(ctx.registers.rax)
    expr=ctx.simplify(rax.getAst(), True)
    guard = None if not taken else (taken[0] if len(taken)==1 else actx.land(taken))
    paths.append({'ctx':ctx,'expr':expr,'guard':guard,'sig':sig})
    # fork each branch: keep prefix taken, negate branch i
    for i in range(len(taken)):
        cons = actx.lnot(taken[i]) if i==0 else actx.land(taken[:i]+[actx.lnot(taken[i])])
        try: model=ctx.getModel(cons)
        except Exception: model=None
        if not model: continue
        niv=dict(iv)
        for vid,m in model.items():
            al=ctx.getSymbolicVariable(vid).getAlias().replace('in_','')
            niv[al]=m.getValue()
        work.append(niv)
print("[*] enumerated %d distinct paths" % len(paths))
for i,p in enumerate(paths):
    print("    path %d: guard=%s  expr=%s" % (i, ('true' if p['guard'] is None else str(p['guard'])[:46]), str(p['expr'])[:46]))

# ---- lift + build nested select ----
import re
def lift(ctx, ast, nm):
    return ctx.liftToLLVM(ctx.newSymbolicExpression(ast)).replace('@__triton','@'+nm)
def sigp(ir,nm):
    m=re.search(r'define (\S+) @%s\(([^)]*)\)'%nm,ir)
    ps=[q.strip().split()[-1].lstrip('%') for q in m.group(2).split(',') if q.strip()]
    return m.group(1),ps
def strip(ir): return "\n".join(l for l in ir.splitlines() if l.strip() and not l.startswith(('; ModuleID','source_filename')))

decls=""; allp=set(); callspec=[]
for i,p in enumerate(paths):
    ire=lift(p['ctx'],p['expr'],'expr%d'%i); rte,pe=sigp(ire,'expr%d'%i)
    decls+=strip(ire)+"\n"; allp|=set(pe)
    g=None
    if p['guard'] is not None and i<len(paths)-1:   # last path = default (else)
        irg=lift(p['ctx'],p['guard'],'g%d'%i); rtg,pg=sigp(irg,'g%d'%i)
        decls+=strip(irg)+"\n"; allp|=set(pg); g=(rtg,pg)
    callspec.append((('expr%d'%i,rte,pe), g))
allp=sorted(allp)
def ca(ps): return ", ".join("i64 %%%s"%n for n in ps)
body="define i64 @devirt_cfg(%s) {\nentry:\n"%(", ".join("i64 %%%s"%n for n in allp))
# evaluate all exprs
for i,((en,rte,pe),g) in enumerate(callspec):
    body+="  %%e%d = call i64 @%s(%s)\n"%(i,en,ca(pe))
# evaluate guards
for i,((en,rte,pe),g) in enumerate(callspec):
    if g is not None:
        rtg,pg=g; body+="  %%gc%d = call %s @g%d(%s)\n"%(i,rtg,i,ca(pg))
        if rtg.strip()!='i1': body+="  %%gi%d = trunc %s %%gc%d to i1\n"%(i,rtg,i)
# nested select from last to first
cur="%%e%d"%(len(callspec)-1)
for i in range(len(callspec)-2,-1,-1):
    sel = ("%%gi%d"%i) if (callspec[i][1] and callspec[i][1][0].strip()!='i1') else ("%%gc%d"%i)
    body+="  %%s%d = select i1 %s, i64 %%e%d, i64 %s\n"%(i,sel,i,cur)
    cur="%%s%d"%i
body+="  ret i64 %s\n}\n"%cur
M=decls+body
open('/tmp/general_cfg.ll','w').write(M)
mod=llvm.parse_assembly(M); mod.verify()
tm=llvm.Target.from_default_triple().create_target_machine()
ee=llvm.create_mcjit_compiler(mod,tm); ee.finalize_object()
CF=ctypes.CFUNCTYPE(*([ctypes.c_uint64]*(1+len(allp))))(ee.get_function_address('devirt_cfg'))

def vm(rdi,rsi):
    c=new_ctx(); R=c.registers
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
    return c.getConcreteRegisterValue(R.rax)&((1<<64)-1)

# allp sorted: SymVar_5=rdi, SymVar_6=rsi (if both present)
rnd=random.Random(7); ok=bad=0
for _ in range(3000):
    # mix ranges so all 3 paths get exercised
    a=rnd.choice([rnd.getrandbits(64), rnd.randrange(0,200), rnd.randrange(0,50)])
    b=rnd.choice([rnd.getrandbits(64), rnd.randrange(0,200)])
    pv=CF(a,b)&((1<<64)-1); tv=vm(a,b)
    if pv==tv: ok+=1
    else:
        bad+=1
        if bad<=3: print("   MISMATCH a=%#x b=%#x pred=%#x truth=%#x"%(a,b,pv,tv))
print("[*] N-branch CFG verification: PASS=%d FAIL=%d -> %s"%(ok,bad,"VERIFIED" if bad==0 else "MISMATCH"))
