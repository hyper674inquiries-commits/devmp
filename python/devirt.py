#!/usr/bin/env python3
# devirt2.py — upgraded VMProtect devirtualizer.
# Adds over devirt_snap.py:
#   (#6) ASLR rebasing from the snapshot module list
#   (#4) external-call continuation (concretize cpuid/rdtsc/syscall + ret past calls)
#   (#2) memory-write capture (not just output registers)
#   (#1) input-driven multi-path sampling (discover distinct executed paths)
#   (#5) DIFFERENTIAL VERIFICATION: re-run the VM with fresh random inputs and
#        check the lifted expression predicts the real output  <-- the key one
#   (#3) --enumerate: batch-list vm-enter stubs in the image
#   (#8) --ghidra: emit a Ghidra annotation script
# Honest scope: single-function, executed-path lifting; multi-path is sampled,
# not exhaustive symbolic exploration; no IAT/OEP repair.
import sys, struct, time, argparse, random, os

ap = argparse.ArgumentParser()
ap.add_argument("snap")
ap.add_argument("--start", default=None, help="vm-enter VA (hex); default=snapshot start_rip")
ap.add_argument("--max", type=int, default=400000)
ap.add_argument("--timeout", type=float, default=90.0)
ap.add_argument("-o", default="devirt.ll")
ap.add_argument("--verify", type=int, default=16, help="differential-verification random input trials")
ap.add_argument("--paths", type=int, default=6, help="input-driven path-sampling runs")
ap.add_argument("--enumerate", action="store_true", help="list vm-enter stubs and exit")
ap.add_argument("--ghidra", action="store_true", help="also emit a Ghidra annotation script")
ap.add_argument("--ida", action="store_true", help="also emit an IDAPython annotation + patch-back script")
a = ap.parse_args()

from triton import (TritonContext, ARCH, Instruction, MODE, EXCEPTION, AST_REPRESENTATION)

INPUT_REGS = ('rax','rcx','rdx','r8','r9','rbx','rsi','rdi')
OUT_REGS   = ('rax','rbx','rcx','rdx','rsi','rdi')

def load_snapshot(path):
    f = open(path,'rb'); assert f.read(8)==b"VMPSNAP1","bad snapshot magic"
    ver,rc,mc = struct.unpack('<III', f.read(12))
    start_rip,image_base = struct.unpack('<QQ', f.read(16))
    regions=[]
    for _ in range(rc):
        base,size,prot,_p = struct.unpack('<QQII', f.read(24)); regions.append((base,f.read(size),prot))
    mods=[]
    for _ in range(mc):
        base,size = struct.unpack('<QQ', f.read(16)); name=f.read(256).split(b'\x00')[0].decode('latin1','replace'); mods.append((base,size,name))
    ctx = struct.unpack('<20Q', f.read(160))
    keys=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15','rip','rflags','gs_base','fs_base']
    return dict(regions=regions,mods=mods,start_rip=start_rip,image_base=image_base,ctx=dict(zip(keys,ctx)))

SNAP = load_snapshot(a.snap)

# ---------- (#6) module span + rebase helper ----------
def module_span():
    lo = SNAP['image_base']; hi = lo
    for b,s,n in SNAP['mods']:
        if b==SNAP['image_base']: hi=b+s
    if hi==lo and SNAP['mods']:
        b,s,n = SNAP['mods'][0]; lo,hi=b,b+s
    return lo,hi
MOD_LO,MOD_HI = module_span()

def fresh_ctx():
    ctx = TritonContext(ARCH.X86_64)
    ctx.setMode(MODE.ALIGNED_MEMORY, True)
    ctx.setMode(MODE.AST_OPTIMIZATIONS, True)
    ctx.setMode(MODE.CONSTANT_FOLDING, True)
    for base,data,prot in SNAP['regions']:
        if data: ctx.setConcreteMemoryAreaValue(base, data)
    R=ctx.registers; C=SNAP['ctx']
    for rn in ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15'):
        ctx.setConcreteRegisterValue(getattr(R,rn), C[rn])
    try: ctx.setConcreteRegisterValue(R.gs, C['gs_base'])
    except Exception: pass
    return ctx

def caller_of(ctx):
    try: return struct.unpack('<Q', bytes(ctx.getConcreteMemoryAreaValue(SNAP['ctx']['rsp'],8)))[0]
    except Exception: return 0

# ---------- core VM driver: returns outputs, mem writes, path trace ----------
def drive(ctx, start, caller, record_mem=False, max_i=a.max, timeout=a.timeout):
    R=ctx.registers
    ctx.setConcreteRegisterValue(R.rip, start)
    rip=start; n=0; t0=time.time(); stop=''; path=[]; mems=[]
    while n<max_i:
        if time.time()-t0>timeout: stop='timeout'; break
        code=bytes(ctx.getConcreteMemoryAreaValue(rip,16))
        if len(code)<2: stop='fetch'; break
        b0,b1=code[0],code[1]
        if b0==0x0f and b1 in (0x05,0xa2,0x31):  # syscall/cpuid/rdtsc -> concretize
            if b1==0xa2:
                for rr in (R.rax,R.rbx,R.rcx,R.rdx): ctx.setConcreteRegisterValue(rr,0)
            if b1==0x31:
                ctx.setConcreteRegisterValue(R.rax,0x10000); ctx.setConcreteRegisterValue(R.rdx,0)
            rip+=2; ctx.setConcreteRegisterValue(R.rip,rip); n+=1; continue
        inst=Instruction(code); inst.setAddress(rip)
        if ctx.processing(inst)!=EXCEPTION.NO_FAULT: stop='fault@%x'%rip; break
        n+=1
        if record_mem:
            for mem,ast in inst.getStoreAccess():
                mems.append((mem.getAddress(), mem.getSize(), ast))
        # (#4) external call that leaves the module: execute ret (skip the callee)
        nrip=ctx.getConcreteRegisterValue(R.rip)
        if nrip==rip: nrip=rip+inst.getSize()
        rip=nrip
        if MOD_HI>MOD_LO and not (MOD_LO<=rip<MOD_HI):
            if caller and rip==caller: stop='vm-exit'; break
            # external call: pop return addr, continue (concretized side effects kept)
            try:
                sp=ctx.getConcreteRegisterValue(R.rsp)
                ret=struct.unpack('<Q', bytes(ctx.getConcreteMemoryAreaValue(sp,8)))[0]
                if MOD_LO<=ret<MOD_HI:
                    ctx.setConcreteRegisterValue(R.rsp, sp+8); ctx.setConcreteRegisterValue(R.rax,0)
                    rip=ret; ctx.setConcreteRegisterValue(R.rip,rip); path.append(('extcall',nrip)); continue
            except Exception: pass
            stop='left-module'; break
        if rip<0x10000: stop='null'; break
        path.append(rip)
    outs={rn:ctx.getConcreteRegisterValue(getattr(R,rn)) for rn in OUT_REGS}
    return dict(n=n,stop=stop,rip=rip,outs=outs,mems=mems,path=path)

# ---------- (#3) enumerate vm-enter stubs ----------
if a.enumerate:
    # scan module memory for: 68 imm32 E9 rel32 (push imm; jmp) landing in-module
    data_by_region=[(b,d) for b,d,p in SNAP['regions']]
    found=0
    for base,data in data_by_region:
        if not (MOD_LO<=base<MOD_HI): continue
        i=0; n=len(data)
        while True:
            j=data.find(b'\x68', i)
            if j<0 or j+10>n: break
            if data[j+5]==0xe9:
                disp=struct.unpack_from('<i', data, j+6)[0]
                tgt=base+j+10+disp
                if MOD_LO<=tgt<MOD_HI:
                    print("vm-enter stub @ %#x -> %#x" % (base+j, tgt)); found+=1
                    if found>=200: print("... (capped)"); break
            i=j+1
        if found>=200: break
    print("[*] total vm-enter stubs:", found); sys.exit(0)

start = int(a.start,16) if a.start else (SNAP['start_rip'] or SNAP['ctx']['rip'])
print("[*] snapshot: %d regions, module=[%#x,%#x), start=%#x" % (len(SNAP['regions']),MOD_LO,MOD_HI,start))

# ---------- canonical symbolic run (lift) ----------
ctx = fresh_ctx(); caller = caller_of(ctx)
for rn in ('rax','rcx','rdx','r8','r9','rdi','rsi'):
    ctx.symbolizeRegister(getattr(ctx.registers,rn), "in_"+rn)
res = drive(ctx, start, caller, record_mem=True)
print("[*] lift run: %d insns, stop=%s, rip=%#x, mem-writes=%d" % (res['n'],res['stop'],res['rip'],len(res['mems'])))

ctx.setAstRepresentationMode(AST_REPRESENTATION.PYTHON)
base_o,ext = os.path.splitext(a.o); ext = ext or ".ll"
files=[]; exprs={}
for rn in OUT_REGS:
    se=ctx.getSymbolicRegister(getattr(ctx.registers,rn))
    if se is None: continue
    ast=se.getAst(); simp=ctx.simplify(ast,True)
    try:
        syn=ctx.synthesize(simp,True,True)
        if syn is not None: simp=syn
    except Exception: pass
    exprs[rn]=simp
    print("    %s = %s" % (rn, str(simp)[:120]))
    try:
        ir=ctx.liftToLLVM(se).replace("@__triton","@devirt_"+rn)
        fp="%s_%s%s"%(base_o,rn,ext); open(fp,'w').write(ir); files.append((rn,fp))
    except Exception as e:
        print("     (liftToLLVM %s: %s)"%(rn,e))

# (#2) report symbolic memory writes
if res['mems']:
    print("[*] %d memory writes captured (addr,size):" % len(res['mems']))
    seen=set()
    for addr,size,ast in res['mems'][:8]:
        if addr in seen: continue
        seen.add(addr); print("      [%#x] (%d bytes)" % (addr,size))

# ---------- x86 via llvmlite ----------
def llvmlite_emitter():
    try: import llvmlite.binding as llvm
    except Exception as e: print("[*] llvmlite missing (%s); .s skipped"%e); return None
    for fn in ('initialize_native_target','initialize_native_asmprinter'):
        try: getattr(llvm,fn)()
        except Exception: pass
    def emit(ir):
        m=llvm.parse_assembly(ir); m.verify()
        return llvm.Target.from_default_triple().create_target_machine().emit_assembly(m)
    return emit
emit=llvmlite_emitter(); asmn=0
for rn,fp in files:
    try:
        if emit:
            open(fp+".s",'w').write(emit(open(fp).read())); asmn+=1
    except Exception as e: print("    asm %s FAILED: %s"%(rn,e))
print("[*] wrote %d LLVM modules, %d x86 .s files" % (len(files),asmn))

# ---------- (#1) multi-path: concolic exploration (with random fallback) ----------
def input_vector(seed):
    rnd=random.Random(seed); return {rn:rnd.getrandbits(64) for rn in ('rax','rcx','rdx','r8','r9','rdi','rsi')}

# concolic: use the lift run's path constraints; negate symbolic branches and
# solve for inputs that take the other side, then re-run to discover new paths.
concolic_paths=0; sym_branches=0
try:
    pcs = ctx.getPathConstraints()
    for pc in pcs:
        if hasattr(pc,'isMultipleBranches') and pc.isMultipleBranches():
            sym_branches += 1
    print("[*] concolic: %d path constraints, %d symbolic branches on the lifted path" % (len(pcs), sym_branches))
    astctxt = ctx.getAstContext()
    tried=0
    for pc in pcs:
        if not (hasattr(pc,'isMultipleBranches') and pc.isMultipleBranches()): continue
        for br in pc.getBranchConstraints():
            if br['isTaken']: continue
            try:
                model = ctx.getModel(br['constraint'])
            except Exception:
                model=None
            if not model: continue
            # build input vector from the model (symvar -> value), fill rest random
            iv=input_vector(9000+tried)
            for sid,m in model.items():
                sv=ctx.getSymbolicVariable(sid); alias=sv.getAlias(); rn=alias.replace('in_','')
                if rn in iv: iv[rn]=m.getValue()
            c=fresh_ctx()
            for rn,v in iv.items(): c.setConcreteRegisterValue(getattr(c.registers,rn), v)
            r=drive(c, start, caller_of(c), max_i=a.max, timeout=max(10,a.timeout/2))
            concolic_paths+=1
            tried+=1
            if tried>=a.paths: break
        if tried>=a.paths: break
except Exception as e:
    print("[*] concolic unavailable (%s); using random sampling" % e)

paths=set()
for k in range(a.paths):
    c=fresh_ctx(); iv=input_vector(1000+k)
    for rn,v in iv.items(): c.setConcreteRegisterValue(getattr(c.registers,rn), v)
    r=drive(c, start, caller_of(c), max_i=a.max, timeout=max(10,a.timeout/2))
    paths.add(hash(tuple(r['path'][-200:])))
print("[*] multi-path: %d symbolic branches, %d concolic re-runs, %d distinct sampled paths" % (sym_branches, concolic_paths, len(paths)))

# ---------- (#5) DIFFERENTIAL VERIFICATION ----------
# For K random input vectors: run the REAL VM with those inputs (truth), and
# evaluate the lifted symbolic expression with the same inputs (predicted).
# They must match if the lift is correct and input-complete for that path.
print("[*] differential verification (%d trials) ..." % a.verify)
symvars={}  # map input reg -> triton symbolic variable from the lift ctx
for sv in ctx.getSymbolicVariables().values():
    symvars[sv.getAlias()] = sv
ok=0; bad=0; skipped=0; mism=[]
for k in range(a.verify):
    iv=input_vector(k)
    # truth: concrete VM run
    c=fresh_ctx()
    for rn,v in iv.items(): c.setConcreteRegisterValue(getattr(c.registers,rn), v)
    tr=drive(c, start, caller_of(c), max_i=a.max, timeout=max(10,a.timeout/2))
    if tr['stop']!=res['stop']:
        skipped+=1; continue   # different path/term reason -> not comparable to this lift
    # predicted: set symvar concrete values and evaluate the lifted AST for rax
    if 'rax' not in exprs: skipped+=1; continue
    for alias,sv in symvars.items():
        rn=alias.replace('in_','')
        if rn in iv: ctx.setConcreteVariableValue(sv, iv[rn])
    try:
        pred = exprs['rax'].evaluate() & ((1<<64)-1)
    except Exception as e:
        skipped+=1; continue
    truth = tr['outs']['rax'] & ((1<<64)-1)
    if pred==truth: ok+=1
    else: bad+=1; mism.append((iv,hex(pred),hex(truth)))
print("[*] verification: PASS=%d FAIL=%d skipped=%d" % (ok,bad,skipped))
if mism:
    for iv,p,t in mism[:3]: print("      mismatch inputs=%s pred=%s truth=%s" % ({k:hex(v) for k,v in iv.items()},p,t))
verdict = "VERIFIED" if (ok>0 and bad==0) else ("UNVERIFIED" if bad==0 else "MISMATCH")
print("[*] VERDICT for rax lift: %s" % verdict)

# ---------- (#1) CFG reconstruction: enumerate all paths via iterative
# concolic, lift each path's output + full guard, and merge into a nested LLVM
# select. Re-verify the merged function. Generalizes to N branches.
if sym_branches>=1:
    print("[*] reconstructing CFG (N-branch) ...")
    try:
        import ctypes, re, llvmlite.binding as llvm
        for fn in ('initialize_native_target','initialize_native_asmprinter'):
            try: getattr(llvm,fn)()
            except Exception: pass
        SYMS=('rax','rcx','rdx','r8','r9','rdi','rsi')
        def run_sym(iv):
            c=fresh_ctx(); R=c.registers
            for rn,v in iv.items(): c.setConcreteRegisterValue(getattr(R,rn),v)
            for rn in SYMS: c.symbolizeRegister(getattr(R,rn),'in_'+rn)
            drive(c, start, caller_of(c), max_i=a.max, timeout=max(10,a.timeout/2))
            return c
        def psig(c):
            s=[]
            for pc in c.getPathConstraints():
                for br in pc.getBranchConstraints():
                    if br['isTaken']: s.append(br['dstAddr'])
            return tuple(s)
        paths=[]; seen=set(); work=[{}]
        while work and len(paths)<32:
            iv=work.pop(0); c=run_sym(iv); sg=psig(c)
            if sg in seen: continue
            seen.add(sg)
            ax=c.getAstContext(); pcs=c.getPathConstraints(); tk=[pc.getTakenPredicate() for pc in pcs]
            ex=c.simplify(c.getSymbolicRegister(c.registers.rax).getAst(),True)
            gd=None if not tk else (tk[0] if len(tk)==1 else ax.land(tk))
            paths.append({'c':c,'ex':ex,'gd':gd})
            for i in range(len(tk)):
                cons=ax.lnot(tk[i]) if i==0 else ax.land(tk[:i]+[ax.lnot(tk[i])])
                try: md=c.getModel(cons)
                except Exception: md=None
                if not md: continue
                niv=dict(iv)
                for vid,m in md.items():
                    niv[c.getSymbolicVariable(vid).getAlias().replace('in_','')]=m.getValue()
                work.append(niv)
        print("[*] CFG: %d distinct paths" % len(paths))
        def lift_as(c,ast,nm): return c.liftToLLVM(c.newSymbolicExpression(ast)).replace('@__triton','@'+nm)
        def sigp(ir,nm):
            m=re.search(r'define (\S+) @%s\(([^)]*)\)'%nm,ir)
            ps=[q.strip().split()[-1].lstrip('%') for q in m.group(2).split(',') if q.strip()]
            return m.group(1),ps
        def strip(ir): return "\n".join(l for l in ir.splitlines() if l.strip() and not l.startswith(('; ModuleID','source_filename')))
        decls=""; allp=set(); spec=[]
        for i,p in enumerate(paths):
            ire=lift_as(p['c'],p['ex'],'expr%d'%i); rte,pe=sigp(ire,'expr%d'%i)
            decls+=strip(ire)+"\n"; allp|=set(pe); g=None
            if p['gd'] is not None and i<len(paths)-1:
                irg=lift_as(p['c'],p['gd'],'g%d'%i); rtg,pg=sigp(irg,'g%d'%i)
                decls+=strip(irg)+"\n"; allp|=set(pg); g=(rtg,pg)
            spec.append((('expr%d'%i,pe),g))
        allp=sorted(allp)
        def caa(ps): return ", ".join("i64 %%%s"%n for n in ps)
        body="define i64 @devirt_cfg(%s) {\nentry:\n"%(", ".join("i64 %%%s"%n for n in allp))
        for i,((en,pe),g) in enumerate(spec): body+="  %%e%d = call i64 @%s(%s)\n"%(i,en,caa(pe))
        for i,((en,pe),g) in enumerate(spec):
            if g is not None:
                rtg,pg=g; body+="  %%gc%d = call %s @g%d(%s)\n"%(i,rtg,i,caa(pg))
                if rtg.strip()!='i1': body+="  %%gi%d = trunc %s %%gc%d to i1\n"%(i,rtg,i)
        cur="%%e%d"%(len(spec)-1)
        for i in range(len(spec)-2,-1,-1):
            sel=("%%gi%d"%i) if (spec[i][1] and spec[i][1][0].strip()!='i1') else ("%%gc%d"%i)
            body+="  %%s%d = select i1 %s, i64 %%e%d, i64 %s\n"%(i,sel,i,cur); cur="%%s%d"%i
        M=decls+body+("  ret i64 %s\n}\n"%cur)
        open(base_o+"_cfg.ll",'w').write(M)
        if emit:
            try: open(base_o+"_cfg.ll.s",'w').write(emit(M))  # (#CFG->x86) merged assembly
            except Exception as e: print("    cfg .s emit: %s"%e)
        mod=llvm.parse_assembly(M); mod.verify()
        tm=llvm.Target.from_default_triple().create_target_machine()
        ee=llvm.create_mcjit_compiler(mod,tm); ee.finalize_object()
        CF=ctypes.CFUNCTYPE(*([ctypes.c_uint64]*(1+len(allp))))(ee.get_function_address('devirt_cfg'))
        pregs=[SYMS[int(p.split('_')[1])] for p in allp]
        def vm_rax(iv):
            c=fresh_ctx()
            for rn,v in iv.items(): c.setConcreteRegisterValue(getattr(c.registers,rn),v)
            return drive(c,start,caller_of(c),max_i=a.max,timeout=max(10,a.timeout/2))['outs']['rax']&((1<<64)-1)
        mok=mbad=0
        for k in range(max(a.verify,48)):
            iv=input_vector(7000+k)
            pv=CF(*[iv.get(r,0)&((1<<64)-1) for r in pregs])&((1<<64)-1)
            if pv==vm_rax(iv): mok+=1
            else: mbad+=1
        verdict="VERIFIED(CFG)" if mbad==0 else "MISMATCH(CFG)"
        print("[*] CFG merged -> %s_cfg.ll (+.s); re-verify PASS=%d FAIL=%d -> %s"%(base_o,mok,mbad,verdict))
    except Exception as e:
        import traceback; print("[*] CFG reconstruction failed: %s"%e)

# ---------- (#8) Ghidra annotation script ----------
if a.ghidra:
    g=base_o+"_ghidra.py"
    with open(g,'w') as f:
        f.write("# Ghidra: annotate the devirtualized vm-enter. Run in Ghidra's Python console.\n")
        f.write("start = %#x\n"%start)
        for rn in exprs:
            f.write("# %s = %s\n"%(rn,str(exprs[rn])[:200]))
        f.write("addr = toAddr(start)\n")
        f.write("setPreComment(addr, 'DEVIRT %s: ' + %r)\n"%('rax', str(exprs.get('rax',''))[:400]))
    print("[*] wrote Ghidra script:", g)

# (#8) IDAPython: annotate the vm-enter and (optionally) patch the lifted x86
# bytes back over the function so you read real code in IDA.
if a.ida:
    ida=base_o+"_ida.py"
    with open(ida,'w') as f:
        f.write("# IDAPython: run in IDA (File > Script file). Annotates the vm-enter\n")
        f.write("# with the devirtualized expressions and marks it for patch-back.\n")
        f.write("import ida_bytes, idc\n")
        f.write("start = %#x\n"%start)
        f.write("lines = [\n")
        for rn in exprs:
            f.write("  %r,\n"%("%s = %s"%(rn, str(exprs[rn])[:200])))
        f.write("]\n")
        f.write("idc.set_cmt(start, 'DEVIRT ('+%r+'):\\n' + '\\n'.join(lines), 1)\n"%verdict)
        f.write("print('annotated vm-enter at %#x' % start)\n")
        f.write("# To patch-back assembled x86 for a register expr, assemble its\n")
        f.write("# devirt_<reg>.ll.s and ida_bytes.patch_bytes(start, <bytes>).\n")
    print("[*] wrote IDAPython script:", ida)

print("[*] done. verdict=%s" % verdict)
