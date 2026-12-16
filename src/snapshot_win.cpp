// snapshot_win.cpp — Windows process snapshot capturer.
// Compiles only on Windows. Attaches to a target PID, suspends it, dumps all
// committed readable regions + the chosen thread context + module list into a
// portable snapshot file for the OS-independent devirt engine.
//
// Workflow on your sandbox:
//   1. Run Anomaly.exe under a debugger (x64dbg); break at the vm-enter you
//      want to devirtualize (e.g. the ECDSA config-auth routine).
//   2. vmp_devirt snapshot --pid <PID> --tid <TID> --start <vm_enter_va> out.snap
//   3. vmp_devirt devirt out.snap --func <vm_enter_va> -o func.ll
#include "snapshot.hpp"
#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>

namespace vmp {

static bool enable_debug_priv(){
    HANDLE tok; TOKEN_PRIVILEGES tp{};
    if(!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY, &tok))
        return false;
    LookupPrivilegeValue(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid);
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    CloseHandle(tok);
    return ok;
}

static void suspend_all(DWORD pid){
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te{ sizeof(te) };
    if(Thread32First(snap,&te)) do {
        if(te.th32OwnerProcessID==pid){
            HANDLE t=OpenThread(THREAD_SUSPEND_RESUME,FALSE,te.th32ThreadID);
            if(t){ SuspendThread(t); CloseHandle(t); }
        }
    } while(Thread32Next(snap,&te));
    CloseHandle(snap);
}

// (#6) read the TARGET thread's TEB base cross-process (correct gs_base),
// instead of the stub's own TEB. Uses NtQueryInformationThread.
typedef LONG NTSTATUS;
struct CLIENT_ID_ { PVOID u1, u2; };
struct THREAD_BASIC_INFORMATION_ {
    NTSTATUS ExitStatus; PVOID TebBaseAddress; CLIENT_ID_ ClientId;
    ULONG_PTR AffinityMask; LONG Priority; LONG BasePriority;
};
static uint64_t query_teb_base(HANDLE thread){
    typedef NTSTATUS (NTAPI *PFN)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static PFN p = (PFN)GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                       "NtQueryInformationThread");
    if(!p) return 0;
    THREAD_BASIC_INFORMATION_ tbi{};
    if(p(thread, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), nullptr) == 0)
        return (uint64_t)tbi.TebBaseAddress;
    return 0;
}

static bool get_thread_ctx(DWORD tid, Context& out){
    HANDLE t=OpenThread(THREAD_GET_CONTEXT|THREAD_QUERY_INFORMATION,FALSE,tid);
    if(!t) return false;
    CONTEXT c{}; c.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
    bool ok = GetThreadContext(t, &c);
    uint64_t teb = query_teb_base(t);
    CloseHandle(t);
    if(!ok) return false;
    out.rax=c.Rax; out.rbx=c.Rbx; out.rcx=c.Rcx; out.rdx=c.Rdx;
    out.rsi=c.Rsi; out.rdi=c.Rdi; out.rbp=c.Rbp; out.rsp=c.Rsp;
    out.r8=c.R8; out.r9=c.R9; out.r10=c.R10; out.r11=c.R11;
    out.r12=c.R12; out.r13=c.R13; out.r14=c.R14; out.r15=c.R15;
    out.rip=c.Rip; out.rflags=c.EFlags;
    // gs_base = the TARGET thread's TEB base (queried cross-process above).
    out.gs_base = teb;
    out.fs_base = 0;
    return true;
}

int do_snapshot(DWORD pid, DWORD tid, uint64_t start_override,
                uint64_t image_base, const char* outpath){
    enable_debug_priv();
    HANDLE ph = OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|
                            PROCESS_SUSPEND_RESUME, FALSE, pid);
    if(!ph){ fprintf(stderr,"OpenProcess failed %lu\n", GetLastError()); return 1; }
    suspend_all(pid);

    Snapshot s;
    std::memcpy(s.hdr.magic, "VMPSNAP1", 8);
    s.hdr.version = 1;
    s.hdr.image_base = image_base;

    // thread context (the gs_base from __readgsqword is OUR teb, not the target's;
    // for cross-process capture read it from the target: see note. We instead
    // take gs_base from the target's TEB via NtQueryInformationThread in a full
    // build; here we capture registers and let the engine recover gs if needed.)
    if(!get_thread_ctx(tid, s.ctx))
        fprintf(stderr,"warning: GetThreadContext(tid=%lu) failed\n", tid);
    if(start_override) s.hdr.start_rip = start_override;

    // enumerate committed readable regions
    MEMORY_BASIC_INFORMATION mbi{};
    uint8_t* addr = nullptr;
    size_t total = 0;
    while(VirtualQueryEx(ph, addr, &mbi, sizeof(mbi)) == sizeof(mbi)){
        uint64_t base = (uint64_t)mbi.BaseAddress;
        size_t   rsz  = mbi.RegionSize;
        bool readable = (mbi.State==MEM_COMMIT) &&
                        (mbi.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_EXECUTE_READ|
                                        PAGE_EXECUTE_READWRITE|PAGE_WRITECOPY|
                                        PAGE_EXECUTE_WRITECOPY)) &&
                        !(mbi.Protect & PAGE_GUARD);
        if(readable && rsz>0 && rsz < (512ull<<20)){
            Region r; r.hdr.base=base; r.hdr.size=rsz; r.hdr.prot=mbi.Protect;
            r.data.resize(rsz);
            SIZE_T got=0;
            if(ReadProcessMemory(ph, mbi.BaseAddress, r.data.data(), rsz, &got) && got>0){
                r.data.resize(got); r.hdr.size=got;
                s.regions.push_back(std::move(r));
                total += got;
            }
        }
        addr = (uint8_t*)base + rsz;
        if(base + rsz < base) break;
    }

    // module list
    HMODULE mods[1024]; DWORD need=0;
    if(EnumProcessModulesEx(ph, mods, sizeof(mods), &need, LIST_MODULES_ALL)){
        DWORD count = need/sizeof(HMODULE);
        for(DWORD i=0;i<count && i<1024;i++){
            Module m{}; MODULEINFO mi{};
            GetModuleInformation(ph, mods[i], &mi, sizeof(mi));
            m.base=(uint64_t)mi.lpBaseOfDll; m.size=mi.SizeOfImage;
            GetModuleBaseNameA(ph, mods[i], m.name, sizeof(m.name)-1);
            s.modules.push_back(m);
            if(image_base==0 && i==0) s.hdr.image_base=m.base;
        }
    }
    s.hdr.region_count=(uint32_t)s.regions.size();
    s.hdr.module_count=(uint32_t)s.modules.size();

    // resume
    HANDLE th=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);
    THREADENTRY32 te{sizeof(te)};
    if(Thread32First(th,&te)) do{
        if(te.th32OwnerProcessID==pid){
            HANDLE t=OpenThread(THREAD_SUSPEND_RESUME,FALSE,te.th32ThreadID);
            if(t){ ResumeThread(t); CloseHandle(t);} }
    }while(Thread32Next(th,&te));
    CloseHandle(th); CloseHandle(ph);

    s.save(outpath);
    fprintf(stderr,"snapshot: %zu regions (%zu MiB), %zu modules, start_rip=%llx -> %s\n",
            s.regions.size(), total>>20, s.modules.size(),
            (unsigned long long)s.hdr.start_rip, outpath);
    return 0;
}

} // namespace vmp
#else
namespace vmp {
int do_snapshot(unsigned long, unsigned long, uint64_t, uint64_t, const char*){
    fprintf(stderr,"snapshot capture is Windows-only; build on your sandbox.\n");
    return 2;
}
} // namespace vmp
#endif
