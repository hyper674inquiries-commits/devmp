#!/usr/bin/env python3
# ctx_capture.py — capture each function's REAL runtime context with ptrace
# breakpoints, writing one VMPSNAP1 snapshot per function entry hit. This is the
# "per-function real context" mechanism (a lightweight debugger, not a DBI
# framework) and doubles as a Linux live-process snapshotter.
#
#   python ctx_capture.py ./target 0x<fn1> [0x<fn2> ...]
import sys, os, ctypes, struct, signal

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
TRACEME,PEEK,POKE,CONT,SINGLESTEP,GETREGS,SETREGS = 0,1,4,7,9,12,13

class user_regs(ctypes.Structure):
    _fields_=[(n,ctypes.c_ulonglong) for n in
      ("r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx",
       "rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss","fs_base",
       "gs_base","ds","es","fs","gs")]

def ptrace(req,pid,addr,data):
    r=libc.ptrace(req,pid,ctypes.c_void_p(addr),data)
    return r

def getregs(pid):
    r=user_regs(); ptrace(GETREGS,pid,0,ctypes.byref(r)); return r
def setregs(pid,r): ptrace(SETREGS,pid,0,ctypes.byref(r))
def peek(pid,addr): return ptrace(PEEK,pid,addr,0) & 0xFFFFFFFFFFFFFFFF
def poke(pid,addr,val): ptrace(POKE,pid,addr,ctypes.c_void_p(val))

def read_maps(pid):
    regs=[]
    for ln in open("/proc/%d/maps"%pid):
        parts=ln.split()
        if len(parts)<5: continue
        rng,perms=parts[0],parts[1]
        if 'r' not in perms: continue
        a,b=rng.split('-'); lo=int(a,16); hi=int(b,16)
        if hi-lo > (256<<20): continue
        path=parts[5] if len(parts)>5 else ''
        regs.append((lo,hi,perms,path))
    return regs

def read_mem(pid, lo, size):
    try:
        with open("/proc/%d/mem"%pid,'rb',0) as f:
            f.seek(lo); return f.read(size)
    except Exception: return b''

def write_snapshot(path, regs_obj, pid, image_base, start_rip, bp_orig):
    maps=read_maps(pid)
    regions=[]; mods=[]
    exe=os.path.realpath("/proc/%d/exe"%pid)
    for lo,hi,perms,p in maps:
        data=bytearray(read_mem(pid,lo,hi-lo))
        if not data: continue
        # restore original bytes where we planted int3 breakpoints
        for va,orig in bp_orig.items():
            if lo<=va<lo+len(data): data[va-lo]=orig & 0xFF
        regions.append((lo,bytes(data),0x40))
        if p==exe:
            if not mods: mods.append((lo, hi-lo, os.path.basename(exe).encode()))
    if not mods and regions: mods.append((regions[0][0], len(regions[0][1]), b"target"))
    with open(path,'wb') as f:
        f.write(b"VMPSNAP1"); f.write(struct.pack('<III',1,len(regions),len(mods)))
        f.write(struct.pack('<QQ', start_rip, mods[0][0]))
        for base,data,prot in regions:
            f.write(struct.pack('<QQII',base,len(data),prot,0)); f.write(data)
        for base,size,name in mods:
            nm=name[:255]+b'\x00'*(256-len(name[:255])); f.write(struct.pack('<QQ',base,size)); f.write(nm)
        order=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15']
        ctx=[getattr(regs_obj,n) for n in order]+[start_rip, regs_obj.eflags, regs_obj.gs_base, regs_obj.fs_base]
        f.write(struct.pack('<20Q', *ctx))

def main():
    target=sys.argv[1]; bps=[int(x,16) for x in sys.argv[2:]]
    pid=os.fork()
    if pid==0:
        ptrace(TRACEME,0,0,0); os.execv(target,[target]); os._exit(1)
    os.waitpid(pid,0)                       # initial exec stop
    orig={}
    for va in bps:
        w=peek(pid,va); orig[va]=w
        poke(pid,va,(w & ~0xFF) | 0xCC)     # int3
    captured={}
    while len(captured)<len(bps):
        ptrace(CONT,pid,0,0)
        _,status=os.waitpid(pid,0)
        if os.WIFEXITED(status): break
        r=getregs(pid); hit=r.rip-1
        if hit in orig and hit not in captured:
            out="/tmp/ctx_%x.snap"%hit
            write_snapshot(out, r, pid, 0, hit, orig)
            captured[hit]=out
            print("[*] captured %#x: rdi=%#x rsi=%#x rsp=%#x -> %s"%(hit,r.rdi,r.rsi,r.rsp,out))
            # step over bp: restore, set rip back, single-step, re-arm
            poke(pid,hit,orig[hit]); r.rip=hit; setregs(pid,r)
            ptrace(SINGLESTEP,pid,0,0); os.waitpid(pid,0)
            poke(pid,hit,(orig[hit] & ~0xFF)|0xCC)
    try: ptrace(CONT,pid,0,0); os.waitpid(pid,0)
    except Exception: pass
    print("[*] captured %d/%d function contexts"%(len(captured),len(bps)))
    for va,p in captured.items(): print("   %#x -> %s"%(va,p))

main()
