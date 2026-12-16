#!/usr/bin/env python3
# devirt_snap.py — Triton devirtualizer that consumes a VMPSNAP1 snapshot
# (produced by vmp_devirt.exe `snapshot`) and lifts the virtualized function to
# LLVM IR (-> llc -> x86). This is the ready-to-run devirtualizer: no C++ build.
#
#   pip install triton-library
#   python devirt_snap.py anomaly.snap [--start 0xVA] [-o out.ll] [--llc]
import sys, struct, time, argparse

ap=argparse.ArgumentParser()
ap.add_argument("snap")
ap.add_argument("--start", default=None, help="vm-enter VA (hex); default=snapshot start_rip")
ap.add_argument("--max", type=int, default=2_000_000)
ap.add_argument("--timeout", type=float, default=120.0)
ap.add_argument("-o", default="devirt_out.ll")
ap.add_argument("--llc", action="store_true")
a=ap.parse_args()

from triton import TritonContext, ARCH, Instruction, MODE, EXCEPTION, AST_REPRESENTATION

def load_snapshot(path):
    f=open(path,'rb');
    magic=f.read(8)
    assert magic==b"VMPSNAP1", "bad snapshot magic"
    ver,rcount,mcount=struct.unpack('<III', f.read(12))
    start_rip,image_base=struct.unpack('<QQ', f.read(16))
    regions=[]
    for _ in range(rcount):
        base,size,prot,_pad=struct.unpack('<QQII', f.read(24))
        data=f.read(size); regions.append((base,data,prot))
    mods=[]
    for _ in range(mcount):
        base,size=struct.unpack('<QQ', f.read(16)); name=f.read(256).split(b'\x00')[0].decode('latin1','replace')
        mods.append((base,size,name))
    ctx=struct.unpack('<20Q', f.read(160))
    keys=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15','rip','rflags','gs_base','fs_base']
    return dict(regions=regions,mods=mods,start_rip=start_rip,image_base=image_base,ctx=dict(zip(keys,ctx)))

snap=load_snapshot(a.snap)
start = int(a.start,16) if a.start else (snap['start_rip'] or snap['ctx']['rip'])
print(f"[*] snapshot: {len(snap['regions'])} regions, {len(snap['mods'])} modules, start={start:#x}")

ctx=TritonContext(ARCH.X86_64)
ctx.setMode(MODE.ALIGNED_MEMORY, True)
ctx.setMode(MODE.AST_OPTIMIZATIONS, True)
ctx.setMode(MODE.CONSTANT_FOLDING, True)
for base,data,prot in snap['regions']:
    if data: ctx.setConcreteMemoryAreaValue(base, data)
R=ctx.registers
C=snap['ctx']
for rn in ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15'):
    ctx.setConcreteRegisterValue(getattr(R,rn), C[rn])
# segment bases (Triton models gs/fs base via these registers on x86-64)
try: ctx.setConcreteRegisterValue(R.gs, C['gs_base'])
except Exception: pass
ctx.setConcreteRegisterValue(R.rip, start)

# symbolize VM input registers so output expressions are the function's semantics
for rn in ('rax','rcx','rdx','r8','r9'):
    ctx.symbolizeRegister(getattr(R,rn), "in_"+rn)

# vm-exit target = return address at [rsp]
try:
    caller=struct.unpack('<Q', bytes(ctx.getConcreteMemoryAreaValue(C['rsp'],8)))[0]
except Exception:
    caller=0
mod_lo=snap['image_base']; mod_hi=mod_lo
for b,s,n in snap['mods']:
    if b==snap['image_base']: mod_hi=b+s
print(f"[*] vm-exit target (caller) = {caller:#x}; module=[{mod_lo:#x},{mod_hi:#x})")

rip=start; n=0; t0=time.time(); stop=''
while n<a.max:
    if time.time()-t0>a.timeout: stop='timeout'; break
    code=bytes(ctx.getConcreteMemoryAreaValue(rip,16))
    if len(code)<2: stop='fetch-fail'; break
    if code[:2] in (b'\x0f\x05',):
        rip+=2; ctx.setConcreteRegisterValue(R.rip,rip); n+=1; continue
    if code[:2]==b'\x0f\xa2':
        for rr in (R.rax,R.rbx,R.rcx,R.rdx): ctx.setConcreteRegisterValue(rr,0)
        rip+=2; ctx.setConcreteRegisterValue(R.rip,rip); n+=1; continue
    if code[:2]==b'\x0f\x31':
        ctx.setConcreteRegisterValue(R.rax,0x10000); ctx.setConcreteRegisterValue(R.rdx,0)
        rip+=2; ctx.setConcreteRegisterValue(R.rip,rip); n+=1; continue
    insn=Instruction(code); insn.setAddress(rip)
    exc=ctx.processing(insn); n+=1
    if exc!=EXCEPTION.NO_FAULT: stop=f'fault@{rip:#x}'; break
    nrip=ctx.getConcreteRegisterValue(R.rip)
    if nrip==rip: nrip=rip+insn.getSize(); ctx.setConcreteRegisterValue(R.rip,nrip)
    rip=nrip
    if (caller and rip==caller) or (mod_hi>mod_lo and not (mod_lo<=rip<mod_hi)):
        stop='vm-exit'; break
    if rip<0x10000: stop='null-diverge'; break
print(f"[*] drove {n} instructions in {time.time()-t0:.1f}s; stop={stop}; rip={rip:#x}")

# lift output registers — one LLVM module (and one llc x86 file) per register,
# because each liftToLLVM() emits a self-contained module.
ctx.setAstRepresentationMode(AST_REPRESENTATION.PYTHON)
import os, subprocess
base,ext = os.path.splitext(a.o); ext = ext or ".ll"
lifted=0; files=[]
for rn in ('rax','rbx','rcx','rdx','rsi','rdi'):
    se=ctx.getSymbolicRegister(getattr(R,rn))
    if se is None: continue
    ast=se.getAst()
    simp=ctx.simplify(ast, True)
    try:
        syn=ctx.synthesize(simp, True, True)
        if syn is not None: simp=syn
    except Exception: pass
    print(f"    {rn} = {str(simp)[:140]}")
    try:
        ir=ctx.liftToLLVM(se)
    except Exception as e:
        print(f"      (liftToLLVM {rn}: {e})"); continue
    # give the function a per-register name so multiple files don't collide
    ir=ir.replace("@__triton", "@devirt_"+rn)
    fp=f"{base}_{rn}{ext}"; open(fp,'w').write(ir); files.append((rn,fp)); lifted+=1
print(f"[*] wrote {lifted} LLVM modules: {', '.join(f for _,f in files)}")

# Emit x86-64 assembly. Prefer in-process llvmlite (bundled, no llc.exe needed);
# fall back to the llc binary only if explicitly asked and llvmlite is absent.
def _llvmlite_emitter():
    try:
        import llvmlite.binding as llvm
    except Exception as e:
        print(f"[*] llvmlite not available ({e}); .s emission via llvmlite skipped")
        return None
    for fn in ('initialize_native_target','initialize_native_asmprinter'):
        try: getattr(llvm, fn)()
        except Exception: pass
    def emit(ir_text):
        mod = llvm.parse_assembly(ir_text); mod.verify()
        tm = llvm.Target.from_default_triple().create_target_machine()
        return tm.emit_assembly(mod)
    return emit

emit = _llvmlite_emitter()
asm_count = 0
for rn,fp in files:
    sp = fp + ".s"
    try:
        if emit is not None:
            with open(fp) as fh: ir_text = fh.read()
            open(sp,'w').write(emit(ir_text)); asm_count += 1
            print(f"[*] x86 asm (llvmlite) {rn} -> {sp}")
        elif a.llc:
            r = subprocess.run(["llc","-O2","-filetype=asm",fp,"-o",sp])
            if r.returncode==0: asm_count += 1; print(f"[*] x86 asm (llc) {rn} -> {sp}")
    except Exception as e:
        print(f"[*] asm emit {rn} FAILED: {e}")
if asm_count:
    print(f"[*] wrote {asm_count} x86-64 .s files")
else:
    print("[*] no .s produced (install llvmlite, or pass --llc with llc on PATH). .ll is recompilable as-is.")
