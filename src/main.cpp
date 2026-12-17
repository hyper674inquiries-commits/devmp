// main.cpp — CLI for the VMProtect dynamic devirtualizer.
//
//   vmp_devirt snapshot --pid P --tid T --start VA [--image-base B] [--max-region-mb N] out.snap
//   vmp_devirt info     snap.bin
//   vmp_devirt trace    snap.bin [--start VA] [--max-insns N] [--json]
//   vmp_devirt devirt   snap.bin [--func VA] [-o out.ll] [--llc]
#include "snapshot.hpp"
#include "engine.hpp"
#ifndef NO_TRITON
#include "lifter.hpp"
#endif
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>
#ifdef _WIN32
#include <process.h>
#else
#include <spawn.h>
#include <sys/wait.h>
extern char** environ;
#endif

namespace vmp { int do_snapshot(unsigned long pid, unsigned long tid, uint64_t start,
                                uint64_t image_base, uint64_t max_region_mb, const char* out); }

namespace {

// Flags that take a value; everything else that does not start with "--" (or
// is "-o"'s value) is positional.
const char* const VALUE_FLAGS[] = {"--pid","--tid","--start","--image-base","--max-region-mb",
                                   "--max-insns","--func","-o"};

struct Args {
    std::vector<std::string> pos;
    std::vector<std::pair<std::string,std::string>> kv;
    std::vector<std::string> flags;
    const char* get(const char* k) const {
        for(const auto& p : kv) if(p.first == k) return p.second.c_str();
        return nullptr;
    }
    bool has(const char* k) const {
        for(const auto& f : flags) if(f == k) return true;
        return false;
    }
};

Args parse(int argc, char** argv){
    Args a;
    for(int i = 2; i < argc; i++){
        std::string s = argv[i];
        bool takes = false;
        for(const char* f : VALUE_FLAGS) if(s == f) takes = true;
        if(takes){
            if(i + 1 >= argc) throw std::runtime_error("missing value for " + s);
            a.kv.push_back({s, argv[++i]});
        } else if(s.size() > 1 && s[0] == '-') a.flags.push_back(s);
        else a.pos.push_back(s);
    }
    return a;
}

uint64_t number(const char* s, const char* what){
    if(!s || !*s) throw std::runtime_error(std::string("missing ") + what);
    errno = 0; char* end = nullptr;
    unsigned long long v = std::strtoull(s, &end, 0);
    if(errno || *end) throw std::runtime_error(std::string("invalid number for ") + what + ": " + s);
    return v;
}

// Run llc without a shell, so file names are never interpreted as commands.
[[maybe_unused]] int run_llc(const std::string& in, const std::string& out){
    const char* argv[] = {"llc", "-O2", "-filetype=asm", in.c_str(), "-o", out.c_str(), nullptr};
#ifdef _WIN32
    intptr_t rc = _spawnvp(_P_WAIT, "llc", argv);
    return rc < 0 ? -1 : (int)rc;
#else
    pid_t pid;
    if(posix_spawnp(&pid, "llc", nullptr, nullptr, const_cast<char* const*>(argv), environ) != 0) return -1;
    int st = 0; if(waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
#endif
}

void usage(const char* p){
    std::fprintf(stderr,
      "usage:\n"
      "  %s snapshot --pid P --tid T [--start VA] [--image-base B] [--max-region-mb N] out.snap\n"
      "  %s info     snap.bin\n"
      "  %s trace    snap.bin [--start VA] [--max-insns N] [--json]\n"
      "  %s devirt   snap.bin [--func VA] [-o out.ll] [--llc]\n", p, p, p, p);
}

int cmd_info(const Args& a){
    if(a.pos.size() != 1) throw std::runtime_error("info needs one snapshot path");
    auto s = vmp::Snapshot::load(a.pos[0]);
    uint64_t bytes = 0; for(const auto& r : s.regions) bytes += r.data.size();
    std::printf("regions: %zu (%llu bytes)\nmodules: %zu\nstart_rip: 0x%llx\nimage_base: 0x%llx\n"
                "rip: 0x%llx rsp: 0x%llx fs_base: 0x%llx gs_base: 0x%llx\n", s.regions.size(), (unsigned long long)bytes,
                s.modules.size(), (unsigned long long)s.hdr.start_rip, (unsigned long long)s.hdr.image_base,
                (unsigned long long)s.ctx.rip, (unsigned long long)s.ctx.rsp, (unsigned long long)s.ctx.fs_base, (unsigned long long)s.ctx.gs_base);
    for(const auto& m : s.modules)
        std::printf("  module 0x%016llx +0x%llx %s\n", (unsigned long long)m.base, (unsigned long long)m.size, m.name);
    return 0;
}

int cmd_trace(const Args& a){
    if(a.pos.size() != 1) throw std::runtime_error("trace needs one snapshot path");
    auto snap = vmp::Snapshot::load(a.pos[0]);
    vmp::EngineConfig cfg;
    if(const char* m = a.get("--max-insns")) cfg.max_instructions = number(m, "--max-insns");
    vmp::Engine eng(snap, cfg);
    auto r = eng.run(a.get("--start") ? number(a.get("--start"), "--start") : 0);
    if(a.has("--json")){
        std::printf("{\"instructions\":%llu,\"dispatch_sites\":%zu,\"virtual_ops\":%zu,"
                    "\"reached_exit\":%s,\"stop\":\"%s\",\"native_return\":%llu,"
                    "\"module_lo\":%llu,\"module_hi\":%llu,\"stubbed\":{\"syscall\":%llu,\"cpuid\":%llu,\"rdtsc\":%llu},"
                    "\"demand_mappings\":%llu,\"trace_truncated\":%s}\n",
            (unsigned long long)r.instructions, r.dispatch.size(), r.handlers.size(),
            r.reached_exit ? "true" : "false", vmp::stop_reason_name(r.stop), (unsigned long long)r.native_return,
            (unsigned long long)r.module_lo, (unsigned long long)r.module_hi,
            (unsigned long long)r.stubbed_syscalls, (unsigned long long)r.stubbed_cpuid, (unsigned long long)r.stubbed_rdtsc,
            (unsigned long long)r.demand_mappings, r.trace_truncated ? "true" : "false");
    } else {
        std::printf("instructions: %llu\n", (unsigned long long)r.instructions);
        std::printf("module: [0x%llx, 0x%llx)\n", (unsigned long long)r.module_lo, (unsigned long long)r.module_hi);
        std::printf("dispatch sites: %zu\n", r.dispatch.size());
        std::printf("virtual ops (handlers): %zu\n", r.handlers.size());
        std::printf("stop: %s%s%s\n", vmp::stop_reason_name(r.stop), r.fault.empty() ? "" : " - ", r.fault.c_str());
        std::printf("reached vm-exit: %s\n", r.reached_exit ? "yes" : "no");
        std::printf("native return (vm-exit target): 0x%llx\n", (unsigned long long)r.native_return);
        std::printf("stubbed: syscall=%llu cpuid=%llu rdtsc=%llu; demand-mapped blocks: %llu\n",
            (unsigned long long)r.stubbed_syscalls, (unsigned long long)r.stubbed_cpuid,
            (unsigned long long)r.stubbed_rdtsc, (unsigned long long)r.demand_mappings);
    }
    return r.reached_exit ? 0 : 3;
}

int cmd_devirt(const Args& a){
#ifdef NO_TRITON
    (void)a;
    std::fprintf(stderr, "this build has no Triton (NO_TRITON); use python/devirt.py instead.\n");
    return 2;
#else
    if(a.pos.size() != 1) throw std::runtime_error("devirt needs one snapshot path");
    auto snap = vmp::Snapshot::load(a.pos[0]);
    uint64_t func = a.get("--func") ? number(a.get("--func"), "--func") : snap.hdr.start_rip;
    vmp::Engine eng(snap);
    auto tr = eng.run(func);
    if(!tr.reached_exit)
        std::fprintf(stderr, "warning: engine did not reach the vm-exit (%s); the lift may be partial\n",
                     vmp::stop_reason_name(tr.stop));
    vmp::LiftConfig lc; lc.native_return = tr.native_return;
    lc.module_lo = tr.module_lo; lc.module_hi = tr.module_hi;
    auto lr = vmp::lift_function(snap, func, lc);
    std::fprintf(stderr, "lifted %llu insns; stop=%s; external calls stepped over=%llu; out-exprs=%zu\n",
        (unsigned long long)lr.instructions, lr.note.c_str(), (unsigned long long)lr.external_calls, lr.exprs.size());
    for(const auto& e : lr.exprs) std::printf("%s = %s\n", e.first.c_str(), e.second.c_str());
    std::string outp = a.get("-o") ? a.get("-o") : "devirt_out.ll";
    FILE* f = std::fopen(outp.c_str(), "wb");
    if(!f){ std::fprintf(stderr, "cannot write %s\n", outp.c_str()); return 1; }
    std::fwrite(lr.llvm_ir.data(), 1, lr.llvm_ir.size(), f); std::fclose(f);
    std::fprintf(stderr, "wrote LLVM IR -> %s\n", outp.c_str());
    if(a.has("--llc")){
        int rc = run_llc(outp, outp + ".s");
        if(rc != 0){ std::fprintf(stderr, "llc failed (%d); is LLVM on PATH?\n", rc); return 1; }
        std::fprintf(stderr, "wrote x86 asm -> %s.s\n", outp.c_str());
    }
    return lr.ok ? 0 : 1;
#endif
}

} // namespace

int main(int argc, char** argv){
    if(argc < 2){ usage(argv[0]); return 1; }
    const std::string cmd = argv[1];
    try {
        Args a = parse(argc, argv);
        if(cmd == "snapshot"){
            if(a.pos.size() != 1) throw std::runtime_error("snapshot needs one output path");
            return vmp::do_snapshot((unsigned long)number(a.get("--pid"), "--pid"),
                                    (unsigned long)number(a.get("--tid"), "--tid"),
                                    a.get("--start") ? number(a.get("--start"), "--start") : 0,
                                    a.get("--image-base") ? number(a.get("--image-base"), "--image-base") : 0,
                                    a.get("--max-region-mb") ? number(a.get("--max-region-mb"), "--max-region-mb") : 512,
                                    a.pos[0].c_str());
        }
        if(cmd == "info") return cmd_info(a);
        if(cmd == "trace") return cmd_trace(a);
        if(cmd == "devirt") return cmd_devirt(a);
        if(cmd == "-h" || cmd == "--help"){ usage(argv[0]); return 0; }
        std::fprintf(stderr, "unknown command: %s\n", cmd.c_str());
        usage(argv[0]);
        return 1;
    } catch(const std::exception& e){
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
}
