#!/usr/bin/env python3
# batch.py — whole-binary batch devirtualization: devirt every function entry
# (from the symbol/export table or --enumerate) and report a per-function
# verdict. Scope: batches over the entries it's given, each devirtualized from
# the snapshot context with symbolized inputs. (Auto-capturing each function's
# real invocation context at scale is the DBI-dependent part; not that.)
import sys, struct, subprocess, re, os

ELF=sys.argv[1]; SNAP=sys.argv[2]
DEVIRT=os.path.join(os.path.dirname(__file__),'..','python','devirt.py')

def elf_funcs(path):
    raw=open(path,'rb').read()
    e_shoff=struct.unpack_from('<Q',raw,0x28)[0]; e_she=struct.unpack_from('<H',raw,0x3a)[0]; e_shn=struct.unpack_from('<H',raw,0x3c)[0]
    secs=[]
    for i in range(e_shn):
        o=e_shoff+i*e_she
        t=struct.unpack_from('<I',raw,o+4)[0]; off=struct.unpack_from('<Q',raw,o+0x18)[0]
        sz=struct.unpack_from('<Q',raw,o+0x20)[0]; lk=struct.unpack_from('<I',raw,o+0x28)[0]; ent=struct.unpack_from('<Q',raw,o+0x38)[0]
        secs.append((t,off,sz,lk,ent))
    funcs={}
    for t,off,sz,lk,ent in secs:
        if t!=2 or ent==0: continue
        stroff=secs[lk][1]
        for j in range(sz//ent):
            so=off+j*ent; nm=struct.unpack_from('<I',raw,so)[0]; info=raw[so+4]; val=struct.unpack_from('<Q',raw,so+8)[0]
            if (info&0xf)!=2 or val==0: continue
            end=raw.index(b'\x00',stroff+nm); name=raw[stroff+nm:end].decode('latin1')
            if name.startswith('f_'): funcs[name]=val   # only user functions for the demo
    return funcs

funcs=elf_funcs(ELF)
print("[*] batch devirtualizing %d functions\n" % len(funcs))
rows=[]
for name,va in sorted(funcs.items(), key=lambda kv:kv[1]):
    try:
        out=subprocess.run([sys.executable,'-I',DEVIRT,SNAP,'--start',hex(va),
                            '--max','20000','--timeout','30','--verify','16','--paths','4',
                            '-o','/tmp/_b.ll'], capture_output=True, text=True, timeout=120).stdout
    except Exception as e:
        out=''
    expr=''; verdict='?'
    for ln in out.splitlines():
        m=re.match(r'\s+rax = (.*)', ln)
        if m: expr=m.group(1)[:48]
        if 'VERDICT for rax lift' in ln: verdict=ln.split(':')[-1].strip()
        if 'VERIFIED(CFG)' in ln or 'MISMATCH(CFG)' in ln:
            verdict=re.search(r'-> (\S+)',ln).group(1)
    rows.append((name,va,verdict,expr))

print("%-10s %-12s %-14s %s" % ("function","entry","verdict","rax"))
print("-"*70)
for name,va,verdict,expr in rows:
    print("%-10s %#-12x %-14s %s" % (name,va,verdict,expr))
nverif=sum(1 for _,_,v,_ in rows if v.startswith('VERIFIED'))
print("\n[*] %d/%d functions devirtualized + VERIFIED" % (nverif,len(rows)))
