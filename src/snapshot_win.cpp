// snapshot_win.cpp — Windows process snapshot capturer.
// Suspends the target, dumps its committed readable memory, the chosen
// thread's registers (with that thread's own TEB as gs_base) and the module
// list into a portable snapshot for the OS-independent engine.
//
//   vmp_devirt snapshot --pid <PID> --tid <TID> --start <vm_enter_va> out.snap
//
// Capture in a disposable VM. The target keeps running after the capture.
#include "snapshot.hpp"
#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <vector>

namespace vmp {

namespace {

struct Handle {
    HANDLE h = nullptr;
    explicit Handle(HANDLE v = nullptr) : h(v) {}
    ~Handle(){ if(h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    explicit operator bool() const { return h && h != INVALID_HANDLE_VALUE; }
};

void enable_debug_privilege(){
    HANDLE tok = nullptr;
    if(!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY, &tok)) return;
    Handle t(tok);
    TOKEN_PRIVILEGES tp{};
    if(!LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid)) return;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(t.h, FALSE, &tp, sizeof(tp), nullptr, nullptr);
}

// Suspends every thread of `pid` and remembers exactly which ones were
// suspended, so only those are resumed (and each only once).
class ProcessFreeze {
public:
    explicit ProcessFreeze(DWORD pid){
        Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
        if(!snap) return;
        THREADENTRY32 te{}; te.dwSize = sizeof(te);
        for(BOOL ok = Thread32First(snap.h, &te); ok; ok = Thread32Next(snap.h, &te)){
            if(te.th32OwnerProcessID != pid) continue;
            HANDLE t = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
            if(!t){ failed_++; continue; }
            if(SuspendThread(t) == (DWORD)-1){ CloseHandle(t); failed_++; continue; }
            threads_.push_back(t);
        }
    }
    ~ProcessFreeze(){
        for(HANDLE t : threads_){ ResumeThread(t); CloseHandle(t); }
    }
    size_t suspended() const { return threads_.size(); }
    size_t failed() const { return failed_; }
private:
    std::vector<HANDLE> threads_;
    size_t failed_ = 0;
};

typedef LONG NTSTATUS_;
struct THREAD_BASIC_INFORMATION_ {
    NTSTATUS_ ExitStatus; PVOID TebBaseAddress; struct { PVOID p, t; } ClientId;
    ULONG_PTR AffinityMask; LONG Priority; LONG BasePriority;
};

// The target thread's TEB (= its gs_base on x64), read cross-process.
uint64_t query_teb_base(HANDLE thread){
    typedef NTSTATUS_ (NTAPI *Fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static Fn fn = (Fn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
    if(!fn) return 0;
    THREAD_BASIC_INFORMATION_ tbi{};
    return fn(thread, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), nullptr) == 0
        ? (uint64_t)tbi.TebBaseAddress : 0;
}

bool thread_belongs_to(DWORD tid, DWORD pid){
    Handle t(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid));
    return t && GetProcessIdOfThread(t.h) == pid;
}

bool get_thread_context(DWORD tid, Context& out){
    Handle t(OpenThread(THREAD_GET_CONTEXT|THREAD_QUERY_INFORMATION, FALSE, tid));
    if(!t) return false;
    CONTEXT c{}; c.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
    if(!GetThreadContext(t.h, &c)) return false;
    out.rax=c.Rax; out.rbx=c.Rbx; out.rcx=c.Rcx; out.rdx=c.Rdx;
    out.rsi=c.Rsi; out.rdi=c.Rdi; out.rbp=c.Rbp; out.rsp=c.Rsp;
    out.r8=c.R8; out.r9=c.R9; out.r10=c.R10; out.r11=c.R11;
    out.r12=c.R12; out.r13=c.R13; out.r14=c.R14; out.r15=c.R15;
    out.rip=c.Rip; out.rflags=c.EFlags;
    out.gs_base = query_teb_base(t.h);
    out.fs_base = 0;                       // unused by x64 user-mode code
    return out.gs_base != 0;
}

bool readable(const MEMORY_BASIC_INFORMATION& m){
    const DWORD r = PAGE_READONLY|PAGE_READWRITE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|
                    PAGE_WRITECOPY|PAGE_EXECUTE_WRITECOPY;
    return m.State == MEM_COMMIT && (m.Protect & r) && !(m.Protect & (PAGE_GUARD|PAGE_NOACCESS));
}

// Read a region; if the bulk read fails (part of it became unreadable), fall
// back to page-by-page reads and keep each contiguous readable run.
size_t read_region(HANDLE ph, uint64_t base, size_t size, DWORD prot, std::vector<Region>& out){
    Region r; r.hdr.base = base; r.hdr.prot = prot; r.data.resize(size);
    SIZE_T got = 0;
    if(ReadProcessMemory(ph, (LPCVOID)base, r.data.data(), size, &got) && got == size){
        r.hdr.size = size; out.push_back(std::move(r)); return size;
    }
    size_t total = 0;
    Region run; run.hdr.prot = prot;
    std::vector<uint8_t> page(0x1000);
    auto flush = [&]{ if(!run.data.empty()){ run.hdr.size = run.data.size(); total += run.data.size(); out.push_back(std::move(run)); run = Region{}; run.hdr.prot = prot; } };
    for(uint64_t p = base; p < base + size; p += 0x1000){
        SIZE_T n = 0;
        if(ReadProcessMemory(ph, (LPCVOID)p, page.data(), 0x1000, &n) && n == 0x1000){
            if(run.data.empty()) run.hdr.base = p;
            run.data.insert(run.data.end(), page.begin(), page.end());
        } else flush();
    }
    flush();
    return total;
}

} // namespace

int do_snapshot(DWORD pid, DWORD tid, uint64_t start, uint64_t image_base,
                uint64_t max_region_mb, const char* outpath){
    enable_debug_privilege();
    Handle ph(OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ, FALSE, pid));
    if(!ph){ std::fprintf(stderr, "OpenProcess(%lu) failed: %lu\n", pid, GetLastError()); return 1; }
    BOOL wow64 = FALSE;
    if(IsWow64Process(ph.h, &wow64) && wow64){
        std::fprintf(stderr, "target is a 32-bit process; only x64 targets are supported\n"); return 1;
    }
    if(!thread_belongs_to(tid, pid)){
        std::fprintf(stderr, "thread %lu does not belong to process %lu\n", tid, pid); return 1;
    }

    Snapshot s;
    size_t total = 0, skipped_large = 0;
    {
        ProcessFreeze freeze(pid);
        if(freeze.failed())
            std::fprintf(stderr, "warning: %zu thread(s) could not be suspended; memory may change during capture\n", freeze.failed());
        if(!get_thread_context(tid, s.ctx)){
            std::fprintf(stderr, "GetThreadContext/TEB query for thread %lu failed: %lu\n", tid, GetLastError());
            return 1;
        }
        MEMORY_BASIC_INFORMATION mbi{};
        const uint64_t limit = max_region_mb << 20;
        for(uint64_t addr = 0; VirtualQueryEx(ph.h, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi); ){
            const uint64_t base = (uint64_t)mbi.BaseAddress, size = mbi.RegionSize;
            if(readable(mbi) && size){
                if(size > limit) skipped_large++;
                else total += read_region(ph.h, base, (size_t)size, mbi.Protect, s.regions);
            }
            if(base + size <= addr) break;
            addr = base + size;
        }
        HMODULE mods[1024]; DWORD need = 0;
        if(EnumProcessModulesEx(ph.h, mods, sizeof(mods), &need, LIST_MODULES_ALL)){
            const DWORD count = need / sizeof(HMODULE);
            if(count > 1024) std::fprintf(stderr, "warning: %lu modules, only the first 1024 are recorded\n", count);
            for(DWORD i = 0; i < count && i < 1024; i++){
                Module m{}; MODULEINFO mi{};
                if(!GetModuleInformation(ph.h, mods[i], &mi, sizeof(mi))) continue;
                m.base = (uint64_t)mi.lpBaseOfDll; m.size = mi.SizeOfImage;
                GetModuleBaseNameA(ph.h, mods[i], m.name, sizeof(m.name) - 1);
                s.modules.push_back(m);
            }
        }
    } // threads resume here

    s.hdr.start_rip = start;
    // The protected module: an explicit base, else the module holding the
    // vm-enter, else the main executable.
    if(image_base) s.hdr.image_base = image_base;
    else if(const Module* m = start ? s.module_at(start) : nullptr) s.hdr.image_base = m->base;
    else if(!s.modules.empty()) s.hdr.image_base = s.modules.front().base;
    if(start && !s.module_at(start))
        std::fprintf(stderr, "warning: start 0x%llx is not inside any loaded module\n", (unsigned long long)start);
    if(skipped_large)
        std::fprintf(stderr, "warning: skipped %zu region(s) larger than %llu MiB (raise --max-region-mb)\n",
                     skipped_large, (unsigned long long)max_region_mb);
    try { s.save(outpath); }
    catch(const std::exception& e){ std::fprintf(stderr, "%s\n", e.what()); return 1; }
    std::fprintf(stderr, "snapshot: %zu regions (%zu MiB), %zu modules, start=0x%llx, image_base=0x%llx -> %s\n",
                 s.regions.size(), total >> 20, s.modules.size(), (unsigned long long)s.hdr.start_rip,
                 (unsigned long long)s.hdr.image_base, outpath);
    return 0;
}

} // namespace vmp
#elif !defined(__linux__)
namespace vmp {
int do_snapshot(unsigned long, unsigned long, uint64_t, uint64_t, uint64_t, const char*){
    std::fprintf(stderr, "snapshot capture is supported on Windows and Linux only.\n");
    return 2;
}
} // namespace vmp
#endif
