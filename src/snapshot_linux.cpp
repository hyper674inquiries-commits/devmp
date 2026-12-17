// snapshot_linux.cpp — Linux process snapshot capturer.
// Stops every thread of the target with ptrace, records the chosen thread's
// registers (including fs_base/gs_base), every readable mapping and the
// file-backed modules from /proc/<pid>/maps, then lets the threads run again.
//
//   vmp_devirt snapshot --pid <PID> --tid <TID> --start <va> out.snap
//
// Needs permission to ptrace the target: run as root, as the parent of the
// target, or with kernel.yama.ptrace_scope=0. Capture in a disposable VM.
#include "snapshot.hpp"
#include <cstdio>
#include <cstring>

#if defined(__linux__)
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace vmp {

namespace {

// Windows PAGE_* values, so tools that read `prot` see the same meaning for
// snapshots from either OS.
uint32_t page_protection(bool r, bool w, bool x){
    if(x) return w ? 0x40 : (r ? 0x20 : 0x10);     // EXECUTE_READWRITE / EXECUTE_READ / EXECUTE
    if(w) return 0x04;                               // READWRITE
    return r ? 0x02 : 0x01;                          // READONLY / NOACCESS
}

struct Mapping { uint64_t lo, hi; bool r, w, x; uint64_t offset; std::string path; };

std::vector<Mapping> read_maps(pid_t pid){
    std::vector<Mapping> out;
    std::ifstream f("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while(std::getline(f, line)){
        Mapping m{};
        char perms[8] = {};
        unsigned long long lo = 0, hi = 0, off = 0;
        int consumed = 0;
        if(std::sscanf(line.c_str(), "%llx-%llx %7s %llx %*s %*s%n", &lo, &hi, perms, &off, &consumed) < 4) continue;
        m.lo = lo; m.hi = hi; m.offset = off;
        m.r = perms[0] == 'r'; m.w = perms[1] == 'w'; m.x = perms[2] == 'x';
        std::string rest = consumed < (int)line.size() ? line.substr(consumed) : "";
        const auto start = rest.find_first_not_of(' ');
        m.path = start == std::string::npos ? "" : rest.substr(start);
        out.push_back(m);
    }
    return out;
}

std::vector<pid_t> threads_of(pid_t pid){
    std::vector<pid_t> out;
    const std::string dir = "/proc/" + std::to_string(pid) + "/task";
    if(DIR* d = opendir(dir.c_str())){
        while(dirent* e = readdir(d)) if(e->d_name[0] != '.') out.push_back((pid_t)std::atoi(e->d_name));
        closedir(d);
    }
    return out;
}

// Attaches to every thread and detaches them all again on destruction.
class Freeze {
public:
    explicit Freeze(pid_t pid){
        for(pid_t t : threads_of(pid)){
            if(ptrace(PTRACE_SEIZE, t, nullptr, nullptr) != 0){ failed_++; continue; }
            if(ptrace(PTRACE_INTERRUPT, t, nullptr, nullptr) != 0){ ptrace(PTRACE_DETACH, t, nullptr, nullptr); failed_++; continue; }
            int status = 0;
            if(waitpid(t, &status, __WALL) != t){ ptrace(PTRACE_DETACH, t, nullptr, nullptr); failed_++; continue; }
            // A signal-delivery-stop (no event in the high bits) can be reported
            // before our interrupt: the thread is stopped either way, but that
            // signal must be handed back on detach or it is lost.
            const long sig = (WIFSTOPPED(status) && (status >> 16) == 0) ? WSTOPSIG(status) : 0;
            stopped_.push_back({t, sig});
        }
    }
    ~Freeze(){ for(const auto& [t, sig] : stopped_) ptrace(PTRACE_DETACH, t, nullptr, reinterpret_cast<void*>(sig)); }
    bool holds(pid_t t) const { for(const auto& s : stopped_) if(s.first == t) return true; return false; }
    size_t failed() const { return failed_; }
private:
    std::vector<std::pair<pid_t, long>> stopped_;
    size_t failed_ = 0;
};

bool get_context(pid_t tid, Context& c){
    user_regs_struct r{};
    if(ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) return false;
    c.rax = r.rax; c.rbx = r.rbx; c.rcx = r.rcx; c.rdx = r.rdx;
    c.rsi = r.rsi; c.rdi = r.rdi; c.rbp = r.rbp; c.rsp = r.rsp;
    c.r8 = r.r8; c.r9 = r.r9; c.r10 = r.r10; c.r11 = r.r11;
    c.r12 = r.r12; c.r13 = r.r13; c.r14 = r.r14; c.r15 = r.r15;
    c.rip = r.rip; c.rflags = r.eflags;
    c.fs_base = r.fs_base; c.gs_base = r.gs_base;   // glibc TLS lives in fs on Linux
    return true;
}

// Read a mapping; if the bulk read comes up short, keep each readable page run.
size_t read_mapping(pid_t pid, const Mapping& m, std::vector<Region>& out){
    const uint32_t prot = page_protection(m.r, m.w, m.x);
    auto read = [&](uint64_t at, void* buf, size_t n) -> size_t {
        iovec local{buf, n}, remote{reinterpret_cast<void*>(at), n};
        const ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        return got < 0 ? 0 : (size_t)got;
    };
    const size_t size = m.hi - m.lo;
    Region r; r.hdr.base = m.lo; r.hdr.prot = prot; r.data.resize(size);
    if(read(m.lo, r.data.data(), size) == size){ r.hdr.size = size; out.push_back(std::move(r)); return size; }
    size_t total = 0;
    Region run; run.hdr.prot = prot;
    std::vector<uint8_t> page(0x1000);
    auto flush = [&]{ if(!run.data.empty()){ run.hdr.size = run.data.size(); total += run.data.size(); out.push_back(std::move(run)); run = Region{}; run.hdr.prot = prot; } };
    for(uint64_t p = m.lo; p < m.hi; p += 0x1000){
        if(read(p, page.data(), page.size()) == page.size()){
            if(run.data.empty()) run.hdr.base = p;
            run.data.insert(run.data.end(), page.begin(), page.end());
        } else flush();
    }
    flush();
    return total;
}

} // namespace

int do_snapshot(unsigned long pid_arg, unsigned long tid_arg, uint64_t start, uint64_t image_base,
                uint64_t max_region_mb, const char* outpath){
    const pid_t pid = (pid_t)pid_arg, tid = (pid_t)tid_arg;
    if(kill(pid, 0) != 0){ std::fprintf(stderr, "process %d: %s\n", pid, std::strerror(errno)); return 1; }
    if(access(("/proc/" + std::to_string(pid) + "/task/" + std::to_string(tid)).c_str(), F_OK) != 0){
        std::fprintf(stderr, "thread %d does not belong to process %d\n", tid, pid); return 1;
    }
    Snapshot s;
    size_t total = 0, skipped_large = 0, skipped_special = 0;
    {
        Freeze freeze(pid);
        if(!freeze.holds(tid)){
            std::fprintf(stderr, "could not stop thread %d (ptrace: %s). Run as root or relax kernel.yama.ptrace_scope.\n",
                         tid, std::strerror(errno));
            return 1;
        }
        if(freeze.failed())
            std::fprintf(stderr, "warning: %zu thread(s) could not be stopped; memory may change during capture\n", freeze.failed());
        if(!get_context(tid, s.ctx)){ std::fprintf(stderr, "PTRACE_GETREGS failed: %s\n", std::strerror(errno)); return 1; }

        const uint64_t limit = max_region_mb << 20;
        const auto maps = read_maps(pid);
        std::map<std::string, std::pair<uint64_t,uint64_t>> modules;   // path -> [lo, hi)
        for(const auto& m : maps){
            if(!m.path.empty() && m.path[0] == '/'){
                auto& span = modules.emplace(m.path, std::make_pair(m.lo, m.hi)).first->second;
                span.first = std::min(span.first, m.lo); span.second = std::max(span.second, m.hi);
            }
            if(!m.r) continue;
            if(m.path == "[vvar]" || m.path == "[vvar_vclock]"){ skipped_special++; continue; }   // not readable by peers
            if(m.hi - m.lo > limit){ skipped_large++; continue; }
            total += read_mapping(pid, m, s.regions);
        }
        for(const auto& [path, span] : modules){
            Module mod{}; mod.base = span.first; mod.size = span.second - span.first;
            const auto slash = path.rfind('/');
            std::snprintf(mod.name, sizeof(mod.name), "%s", path.c_str() + (slash == std::string::npos ? 0 : slash + 1));
            s.modules.push_back(mod);
        }
    } // threads continue here

    s.hdr.start_rip = start;
    if(image_base) s.hdr.image_base = image_base;
    else if(const Module* m = start ? s.module_at(start) : s.module_at(s.ctx.rip)) s.hdr.image_base = m->base;
    if(start && !s.module_at(start))
        std::fprintf(stderr, "warning: start 0x%llx is not inside any file-backed module\n", (unsigned long long)start);
    if(skipped_large)
        std::fprintf(stderr, "warning: skipped %zu mapping(s) larger than %llu MiB (raise --max-region-mb)\n",
                     skipped_large, (unsigned long long)max_region_mb);
    try { s.save(outpath); }
    catch(const std::exception& e){ std::fprintf(stderr, "%s\n", e.what()); return 1; }
    std::fprintf(stderr, "snapshot: %zu regions (%zu MiB), %zu modules, start=0x%llx, image_base=0x%llx -> %s\n",
                 s.regions.size(), total >> 20, s.modules.size(), (unsigned long long)s.hdr.start_rip,
                 (unsigned long long)s.hdr.image_base, outpath);
    (void)skipped_special;
    return 0;
}

} // namespace vmp
#endif
