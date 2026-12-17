// engine.cpp — Unicorn implementation of the VM trace engine.
#ifndef NOMINMAX
#define NOMINMAX   // unicorn.h includes windows.h; keep std::min/std::max usable
#endif
#include "engine.hpp"
#include <unicorn/unicorn.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace vmp {

static inline uint64_t align_down(uint64_t x, uint64_t a){ return x & ~(a-1); }
static inline uint64_t align_up  (uint64_t x, uint64_t a){ return (x+a-1) & ~(a-1); }

const char* stop_reason_name(StopReason r){
    switch(r){
    case StopReason::None: return "none";
    case StopReason::VmExit: return "vm-exit";
    case StopReason::InstructionBudget: return "instruction-budget";
    case StopReason::VopBudget: return "virtual-op-budget";
    case StopReason::NullDivergence: return "null-divergence";
    case StopReason::MappingBudget: return "mapping-budget";
    case StopReason::Fault: return "fault";
    }
    return "?";
}

// Legacy prefixes that may precede an instruction.
static bool is_legacy_prefix(uint8_t b){
    return b==0x66 || b==0x67 || b==0xF2 || b==0xF3 || b==0x2E || b==0x3E ||
           b==0x26 || b==0x36 || b==0x64 || b==0x65 || b==0xF0;
}

size_t indirect_jmp_length(const uint8_t* c, size_t avail){
    size_t i = 0;
    while(i < avail && i < 4 && is_legacy_prefix(c[i])) i++;
    if(i < avail && c[i] >= 0x40 && c[i] <= 0x4F) i++;       // REX
    if(i + 1 >= avail || c[i] != 0xFF) return 0;
    const uint8_t modrm = c[i+1];
    if(((modrm >> 3) & 7) != 4) return 0;                   // FF /4 = jmp r/m64
    size_t len = i + 2;
    const uint8_t mod = modrm >> 6, rm = modrm & 7;
    if(mod == 3) return len;                                // jmp reg
    if(rm == 4){                                            // SIB follows
        if(len >= avail) return 0;
        const uint8_t sib = c[len++];
        if(mod == 0 && (sib & 7) == 5) len += 4;            // no base: disp32
    } else if(mod == 0 && rm == 5){
        len += 4;                                           // rip-relative disp32
    }
    if(mod == 1) len += 1; else if(mod == 2) len += 4;
    return len <= avail ? len : 0;
}

bool is_push_ret(const uint8_t* c, size_t avail, size_t* length){
    size_t i = 0;
    if(avail >= 1 && c[0] == 0x41) i = 1;                   // push r8..r15
    if(i + 1 >= avail) return false;
    if(c[i] < 0x50 || c[i] > 0x57 || c[i+1] != 0xC3) return false;
    if(length) *length = i + 2;
    return true;
}

struct Engine::Impl {
    uc_engine*  uc = nullptr;
    const Snapshot& snap;
    EngineConfig cfg;
    TraceResult res;
    uint64_t mod_lo = 0, mod_hi = 0;     // span of the protected module
    uint64_t native_caller = 0;          // return address on entry (vm-exit target)

    Impl(const Snapshot& s, EngineConfig c) : snap(s), cfg(c) {
        if(uc_open(UC_ARCH_X86, UC_MODE_64, &uc) != UC_ERR_OK)
            throw std::runtime_error("uc_open failed");
        map_snapshot();
        set_context();
    }
    ~Impl(){ if(uc) uc_close(uc); }

    // The protected module, not the whole process. Every address in a snapshot
    // lies inside "all regions", so using that span (as before) meant the
    // native caller could never be recognised as leaving the VM.
    void find_module(uint64_t start){
        if(cfg.module_lo < cfg.module_hi){ mod_lo = cfg.module_lo; mod_hi = cfg.module_hi; return; }
        for(const auto& m : snap.modules)
            if(m.base == snap.hdr.image_base && m.size){ mod_lo = m.base; mod_hi = m.base + m.size; return; }
        for(const auto& m : snap.modules)
            if(start >= m.base && start < m.base + m.size){ mod_lo = m.base; mod_hi = m.base + m.size; return; }
        for(const auto& r : snap.regions)                       // no module list: region of start
            if(start >= r.hdr.base && start < r.hdr.base + r.data.size()){
                mod_lo = r.hdr.base; mod_hi = r.hdr.base + r.data.size(); return; }
    }

    // Map the union of all regions as few large blocks as possible. Mapping
    // page-by-page overflows QEMU's phys_section table, so merge
    // overlapping/adjacent page-aligned ranges and map each once.
    void map_snapshot(){
        std::vector<std::pair<uint64_t,uint64_t>> ranges;
        for(const auto& r : snap.regions){
            if(r.data.empty()) continue;
            ranges.push_back({ align_down(r.hdr.base,0x1000), align_up(r.hdr.base + r.data.size(),0x1000) });
        }
        std::sort(ranges.begin(), ranges.end());
        std::vector<std::pair<uint64_t,uint64_t>> merged;
        for(auto& rg : ranges){
            if(!merged.empty() && rg.first <= merged.back().second)
                merged.back().second = std::max(merged.back().second, rg.second);
            else merged.push_back(rg);
        }
        for(auto& m : merged){
            uc_err e = uc_mem_map(uc, m.first, m.second - m.first, UC_PROT_ALL);
            if(e != UC_ERR_OK)
                throw std::runtime_error(std::string("uc_mem_map failed for snapshot region: ") + uc_strerror(e));
        }
        for(const auto& r : snap.regions)
            if(!r.data.empty() && uc_mem_write(uc, r.hdr.base, r.data.data(), r.data.size()) != UC_ERR_OK)
                throw std::runtime_error("uc_mem_write failed for snapshot region");
    }

    void set_context(){
        Context c = snap.ctx;
        const struct { int reg; uint64_t* v; } regs[] = {
            {UC_X86_REG_RAX,&c.rax},{UC_X86_REG_RBX,&c.rbx},{UC_X86_REG_RCX,&c.rcx},{UC_X86_REG_RDX,&c.rdx},
            {UC_X86_REG_RSI,&c.rsi},{UC_X86_REG_RDI,&c.rdi},{UC_X86_REG_RBP,&c.rbp},{UC_X86_REG_RSP,&c.rsp},
            {UC_X86_REG_R8,&c.r8},{UC_X86_REG_R9,&c.r9},{UC_X86_REG_R10,&c.r10},{UC_X86_REG_R11,&c.r11},
            {UC_X86_REG_R12,&c.r12},{UC_X86_REG_R13,&c.r13},{UC_X86_REG_R14,&c.r14},{UC_X86_REG_R15,&c.r15},
            {UC_X86_REG_RFLAGS,&c.rflags},{UC_X86_REG_GS_BASE,&c.gs_base},{UC_X86_REG_FS_BASE,&c.fs_base}};
        for(const auto& r : regs) uc_reg_write(uc, r.reg, r.v);
        uint64_t ret = 0;
        if(uc_mem_read(uc, c.rsp, &ret, 8) == UC_ERR_OK) native_caller = ret;
    }

    void stop(StopReason r){ if(res.stop == StopReason::None) res.stop = r; uc_emu_stop(uc); }

    void set_rip(uint64_t v){ uc_reg_write(uc, UC_X86_REG_RIP, &v); }
    void set_reg(int reg, uint64_t v){ uc_reg_write(uc, reg, &v); }

    static void hook_code(uc_engine*, uint64_t addr, uint32_t, void* ud){
        auto* I = static_cast<Impl*>(ud);
        auto& R = I->res;
        R.instructions++;
        if(R.instructions > I->cfg.max_instructions){ I->stop(StopReason::InstructionBudget); return; }
        if(R.handlers.size() > I->cfg.max_vops){ I->stop(StopReason::VopBudget); return; }
        if(R.trace.size() < I->cfg.max_trace) R.trace.push_back(addr); else R.trace_truncated = true;
        // A virtualized function returns to its caller; it never runs in the
        // first 64 KiB. Reaching it means the snapshot state is incomplete.
        if(addr < 0x10000){ I->stop(StopReason::NullDivergence); return; }
        // The caller may live in the same module as the VM (an internal
        // function), so the return address alone marks the exit.
        if(I->native_caller && addr == I->native_caller){
            R.reached_exit = true; R.exit_rip = R.native_return = addr;
            I->stop(StopReason::VmExit); return;
        }
        uint8_t code[16]{};
        if(uc_mem_read(I->uc, addr, code, sizeof(code)) != UC_ERR_OK) return;
        // Host-dependent instructions get fixed results, identical to the
        // Python driver. Unicorn has no rdtsc hook, so all three are handled
        // here: set the result and skip the instruction.
        if(code[0] == 0x0F && (code[1] == 0x05 || code[1] == 0xA2 || code[1] == 0x31)){
            if(code[1] == 0x05){ I->set_reg(UC_X86_REG_RAX, STUB_SYSCALL_RAX); R.stubbed_syscalls++; }
            if(code[1] == 0xA2){ for(int r : {UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX}) I->set_reg(r,0); R.stubbed_cpuid++; }
            if(code[1] == 0x31){ I->set_reg(UC_X86_REG_RAX, STUB_RDTSC_LO); I->set_reg(UC_X86_REG_RDX, 0); R.stubbed_rdtsc++; }
            I->set_rip(addr + 2);
            return;
        }
        // Dispatch detection by bytes, without a disassembler on the hot path.
        size_t len = indirect_jmp_length(code, sizeof(code));
        if(!len && !is_push_ret(code, sizeof(code), &len)) return;
        if(addr < I->mod_lo || addr >= I->mod_hi) return;      // only the VM's own dispatch
        R.dispatch.push_back(addr);
        if(!R.handlers.empty()) R.handlers.back().second = addr;
        R.handlers.push_back({addr + len, 0});
    }

    static bool hook_mem_invalid(uc_engine* uc, uc_mem_type, uint64_t addr, int, int64_t, void* ud){
        auto* I = static_cast<Impl*>(ud);
        if(I->res.demand_mappings >= I->cfg.max_demand_maps){ I->stop(StopReason::MappingBudget); return false; }
        // Prefer a 1 MiB block (keeps the mapping count low); if it overlaps
        // memory that is already mapped, fall back to the single page. If even
        // that fails, report the fault instead of retrying it forever.
        if(uc_mem_map(uc, align_down(addr,0x100000), 0x100000, UC_PROT_ALL) != UC_ERR_OK &&
           uc_mem_map(uc, align_down(addr,0x1000), 0x1000, UC_PROT_ALL) != UC_ERR_OK)
            return false;
        I->res.demand_mappings++;
        return true;
    }

    TraceResult run(uint64_t start){
        res = TraceResult{};
        uint64_t rip = start ? start : (snap.hdr.start_rip ? snap.hdr.start_rip : snap.ctx.rip);
        find_module(rip);
        res.module_lo = mod_lo; res.module_hi = mod_hi;
        set_context();
        uc_hook h1, h2;
        uc_hook_add(uc, &h1, UC_HOOK_CODE, (void*)hook_code, this, 1, 0);
        uc_hook_add(uc, &h2, UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED|UC_HOOK_MEM_FETCH_UNMAPPED,
                    (void*)hook_mem_invalid, this, 1, 0);
        uc_err e = uc_emu_start(uc, rip, ~0ull, 0, 0);
        uc_hook_del(uc, h1); uc_hook_del(uc, h2);
        uc_reg_read(uc, UC_X86_REG_RAX, &res.rax);
        if(e != UC_ERR_OK && res.stop == StopReason::None){
            res.stop = StopReason::Fault;
            uint64_t at = 0; uc_reg_read(uc, UC_X86_REG_RIP, &at);
            char buf[160];
            std::snprintf(buf, sizeof(buf), "%s at rip=0x%llx", uc_strerror(e), (unsigned long long)at);
            res.fault = buf;
        }
        return res;
    }
};

Engine::Engine(const Snapshot& s, EngineConfig c){ p_ = new Impl(s,c); }
Engine::~Engine(){ delete p_; }
TraceResult Engine::run(uint64_t start){ return p_->run(start); }
bool Engine::read(uint64_t va, void* out, size_t n) const {
    return uc_mem_read(p_->uc, va, out, n) == UC_ERR_OK;
}

} // namespace vmp
