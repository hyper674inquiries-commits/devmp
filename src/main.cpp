// main.cpp — CLI for the VMProtect dynamic devirtualizer.
//
//   vmp_devirt snapshot --pid P --tid T --start VA [--image-base B] out.snap
//   vmp_devirt trace    snap.bin [--start VA]
//   vmp_devirt devirt   snap.bin [--func VA] [-o out.ll] [--llc]
#include "snapshot.hpp"
#include "engine.hpp"
#ifndef NO_TRITON
#include "lifter.hpp"
#endif
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>

namespace vmp { int do_snapshot(unsigned long pid, unsigned long tid,
                                uint64_t start, uint64_t image_base, const char* out); }

static uint64_t hx(const char* s){ return (uint64_t)strtoull(s,nullptr,0); }

static const char* opt(int argc,char**argv,const char* k){
    for(int i=0;i<argc;i++) if(!strcmp(argv[i],k) && i+1<argc) return argv[i+1];
    return nullptr;
}
static bool has(int argc,char**argv,const char* k){
    for(int i=0;i<argc;i++) if(!strcmp(argv[i],k)) return true; return false;
}

int main(int argc, char** argv){
    if(argc<2){
        fprintf(stderr,
          "usage:\n"
          "  %s snapshot --pid P --tid T --start VA [--image-base B] out.snap\n"
          "  %s trace    snap.bin [--start VA]\n"
          "  %s devirt   snap.bin [--func VA] [-o out.ll] [--llc]\n", argv[0],argv[0],argv[0]);
        return 1;
    }
    std::string cmd = argv[1];

    if(cmd=="snapshot"){
        const char* ps=opt(argc,argv,"--pid"); const char* ts=opt(argc,argv,"--tid");
        const char* st=opt(argc,argv,"--start"); const char* ib=opt(argc,argv,"--image-base");
        const char* out=argv[argc-1];
        if(!ps||!ts){ fprintf(stderr,"snapshot needs --pid and --tid\n"); return 1; }
        return vmp::do_snapshot(strtoul(ps,0,0), strtoul(ts,0,0),
                                st?hx(st):0, ib?hx(ib):0, out);
    }

    if(cmd=="trace"){
        auto snap = vmp::Snapshot::load(argv[2]);
        uint64_t start = 0; if(const char* s=opt(argc,argv,"--start")) start=hx(s);
        vmp::Engine eng(snap);
        auto r = eng.run(start);
        printf("instructions: %llu\n", (unsigned long long)r.instructions);
        printf("dispatch sites: %zu\n", r.dispatch.size());
        printf("virtual ops (handlers): %zu\n", r.handlers.size());
        printf("reached vm-exit: %s\n", r.reached_exit?"yes":"no");
        printf("native return (vm-exit target): 0x%llx\n", (unsigned long long)r.native_return);
        return 0;
    }

    if(cmd=="devirt"){
#ifdef NO_TRITON
        fprintf(stderr,"this build has no Triton (NO_TRITON). Build with vcpkg triton.\n");
        return 2;
#else
        auto snap = vmp::Snapshot::load(argv[2]);
        uint64_t func = 0; if(const char* s=opt(argc,argv,"--func")) func=hx(s);
        if(!func) func = snap.hdr.start_rip;
        // 1) engine pass: locate the vm-exit return target for a clean boundary
        vmp::Engine eng(snap);
        auto tr = eng.run(func);
        // 2) symbolic lift
        vmp::LiftConfig lc; lc.native_return = tr.native_return;
        auto lr = vmp::lift_function(snap, func, lc);
        fprintf(stderr,"lifted %llu insns; note=%s; out-exprs=%zu\n",
                (unsigned long long)lr.instructions, lr.note.c_str(), lr.exprs.size());
        const char* o = opt(argc,argv,"-o"); std::string outp = o? o : "devirt_out.ll";
        FILE* f=fopen(outp.c_str(),"wb");
        if(f){ fwrite(lr.llvm_ir.data(),1,lr.llvm_ir.size(),f); fclose(f); }
        fprintf(stderr,"wrote LLVM IR -> %s\n", outp.c_str());
        if(has(argc,argv,"--llc")){
            std::string cc = "llc -O2 -filetype=asm \""+outp+"\" -o \""+outp+".s\"";
            fprintf(stderr,"running: %s\n", cc.c_str());
            if(system(cc.c_str())==0) fprintf(stderr,"wrote x86 asm -> %s.s\n", outp.c_str());
        }
        return 0;
#endif
    }

    fprintf(stderr,"unknown command: %s\n", cmd.c_str());
    return 1;
}
