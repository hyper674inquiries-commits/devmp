// engine.cpp — Unicorn + Capstone implementation of the VM trace engine.
#include "engine.hpp"
#include <unicorn/unicorn.h>
#include <capstone/capstone.h>
#include <cstring>
#include <vector>
#include <algorithm>

namespace vmp {

static inline uint64_t align_down(uint64_t x, uint64_t a){ return x & ~(a-1); }
static inline uint64_t align_up  (uint64_t x, uint64_t a){ return (x+a-1) & ~(a-1); }

struct Engine::Impl {
    uc_engine*  uc   = nullptr;
    csh         cs   = 0;
    const Snapshot& snap;
    EngineConfig cfg;
    TraceResult res;
    uint64_t vm_lo = ~0ull, vm_hi = 0;      // span of the target module (VM lives here)
    uint64_t native_caller = 0;             // return address on entry (vm-exit target)

    explicit Impl(const Snapshot& s, EngineConfig c) : snap(s), cfg(c) {
        if (uc_open(UC_ARCH_X86, UC_MODE_64, &uc) != UC_ERR_OK)
            throw std::runtime_error("uc_open failed");
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK)
            throw std::runtime_error("cs_open failed");
        cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
        map_snapshot();
        set_context();
    }
    ~Impl(){ if(uc) uc_close(uc); if(cs) cs_close(&cs); }

    // Map the union of all regions as few large blocks as possible. Mapping
    // page-by-page overflows QEMU's phys_section table (TARGET_PAGE_SIZE limit),
    // so merge overlapping/adjacent page-aligned ranges and map each once.
    void map_snapshot(){
        std::vector<std::pair<uint64_t,uint64_t>> ranges; // [lo,hi) page-aligned
        for(const auto& r : snap.regions){
            ranges.push_back({ align_down(r.hdr.base,0x1000),
                               align_up(r.hdr.base + r.data.size(),0x1000) });
            vm_lo = std::min(vm_lo, r.hdr.base);
            vm_hi = std::max(vm_hi, r.hdr.base + r.hdr.size);
        }
        std::sort(ranges.begin(), ranges.end());
        std::vector<std::pair<uint64_t,uint64_t>> merged;
        for(auto& rg : ranges){
            if(!merged.empty() && rg.first <= merged.back().second)
                merged.back().second = std::max(merged.back().second, rg.second);
            else
                merged.push_back(rg);
        }
        for(auto& m : merged)
            uc_mem_map(uc, m.first, m.second - m.first, UC_PROT_ALL);
        // now write the actual bytes
        for(const auto& r : snap.regions)
            if(!r.data.empty())
                uc_mem_write(uc, r.hdr.base, r.data.data(), r.data.size());
    }

    void set_context(){
        const Context& c = snap.ctx;
        uc_reg_write(uc, UC_X86_REG_RAX,&const_cast<Context&>(c).rax);
        uc_reg_write(uc, UC_X86_REG_RBX,&const_cast<Context&>(c).rbx);
        uc_reg_write(uc, UC_X86_REG_RCX,&const_cast<Context&>(c).rcx);
        uc_reg_write(uc, UC_X86_REG_RDX,&const_cast<Context&>(c).rdx);
        uc_reg_write(uc, UC_X86_REG_RSI,&const_cast<Context&>(c).rsi);
        uc_reg_write(uc, UC_X86_REG_RDI,&const_cast<Context&>(c).rdi);
        uc_reg_write(uc, UC_X86_REG_RBP,&const_cast<Context&>(c).rbp);
        uc_reg_write(uc, UC_X86_REG_RSP,&const_cast<Context&>(c).rsp);
        uc_reg_write(uc, UC_X86_REG_R8 ,&const_cast<Context&>(c).r8 );
        uc_reg_write(uc, UC_X86_REG_R9 ,&const_cast<Context&>(c).r9 );
        uc_reg_write(uc, UC_X86_REG_R10,&const_cast<Context&>(c).r10);
        uc_reg_write(uc, UC_X86_REG_R11,&const_cast<Context&>(c).r11);
        uc_reg_write(uc, UC_X86_REG_R12,&const_cast<Context&>(c).r12);
        uc_reg_write(uc, UC_X86_REG_R13,&const_cast<Context&>(c).r13);
        uc_reg_write(uc, UC_X86_REG_R14,&const_cast<Context&>(c).r14);
        uc_reg_write(uc, UC_X86_REG_R15,&const_cast<Context&>(c).r15);
        uc_reg_write(uc, UC_X86_REG_RFLAGS,&const_cast<Context&>(c).rflags);
        uc_reg_write(uc, UC_X86_REG_GS_BASE,&const_cast<Context&>(c).gs_base);
        uc_reg_write(uc, UC_X86_REG_FS_BASE,&const_cast<Context&>(c).fs_base);
        // capture the return address the vm-exit will jump to
        uint8_t buf[8]{};
        if(uc_mem_read(uc, c.rsp, buf, 8)==UC_ERR_OK)
            native_caller = *reinterpret_cast<uint64_t*>(buf);
    }

    static bool is_indirect_jmp(const cs_insn* in){
        if(in->id != X86_INS_JMP) return false;
        const cs_x86& x = in->detail->x86;
        return x.operands[0].type == X86_OP_REG || x.operands[0].type == X86_OP_MEM;
    }

    // ---- hooks ----
    static void hook_code(uc_engine* uc, uint64_t addr, uint32_t size, void* ud){
        auto* I = static_cast<Impl*>(ud);
        I->res.instructions++;
        if(I->res.instructions > I->cfg.max_instructions ||
           I->res.handlers.size() > I->cfg.max_vops){ uc_emu_stop(uc); return; }
        if(I->res.trace.size() < 4'000'000) I->res.trace.push_back(addr);
        // null-divergence guard: a real virtualized function returns to its
        // caller, never transfers control into the first 64 KiB. Hitting it
        // means the snapshot state is incomplete (common only for synthetic
        // test snapshots); stop rather than spin through zero-filled memory.
        if(addr < 0x10000){ uc_emu_stop(uc); return; }
        // exit detection: left the module span into the recorded native caller
        if((addr < I->vm_lo || addr >= I->vm_hi) && I->native_caller &&
           addr == I->native_caller){
            I->res.reached_exit = true; I->res.exit_rip = addr;
            I->res.native_return = addr; uc_emu_stop(uc); return;
        }
        // (#7) fast dispatch detection: recognize `jmp r/m64` by bytes instead
        // of disassembling every instruction with Capstone (10-50x cheaper on
        // the hot path). jmp r/m64 is FF /4 (modrm.reg==4), optionally REX-
        // prefixed. We only pay for Capstone to size the stub when we match.
        uint8_t code[16]{};
        if(uc_mem_read(uc, addr, code, sizeof(code))!=UC_ERR_OK) return;
        int o = 0;
        if(code[0]>=0x40 && code[0]<=0x4F) o = 1;         // skip REX prefix
        bool indjmp = (code[o]==0xFF) && (((code[o+1]>>3)&7)==4);
        if(indjmp){
            // size the instruction (cheap: one Capstone call only at dispatch)
            cs_insn* insn=nullptr;
            size_t n = cs_disasm(I->cs, code, sizeof(code), addr, 1, &insn);
            size_t isz = n ? insn->size : (size_t)(o+2);
            if(n) cs_free(insn, n);
            I->res.dispatch.push_back(addr);
            if(!I->res.handlers.empty())
                I->res.handlers.back().second = addr;
            I->res.handlers.push_back({addr+isz, 0});
        }
    }
    static void hook_invalid_insn(uc_engine* uc, void* ud){
        uint64_t rip=0; uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        uint8_t c[2]{}; uc_mem_read(uc, rip, c, 2);
        if(c[0]==0x0f && (c[1]==0x05||c[1]==0xa2||c[1]==0x31)){ // syscall/cpuid/rdtsc
            uint64_t z=0;
            if(c[1]==0xa2){ uc_reg_write(uc,UC_X86_REG_RAX,&z);uc_reg_write(uc,UC_X86_REG_RBX,&z);
                            uc_reg_write(uc,UC_X86_REG_RCX,&z);uc_reg_write(uc,UC_X86_REG_RDX,&z);}
            if(c[1]==0x31){ uint64_t t=0x10000; uc_reg_write(uc,UC_X86_REG_RAX,&t);uc_reg_write(uc,UC_X86_REG_RDX,&z);}
            rip+=2; uc_reg_write(uc,UC_X86_REG_RIP,&rip);
        }
    }
    static bool hook_mem_invalid(uc_engine* uc, uc_mem_type, uint64_t addr,
                                 int, int64_t, void*){
        // map a 1 MiB block per fault to keep the total mapping count well under
        // QEMU's phys_section limit even on long traces.
        uc_mem_map(uc, align_down(addr,0x100000), 0x100000, UC_PROT_ALL);
        return true; // retry
    }

    TraceResult run(uint64_t start){
        uc_hook h1,h2,h3;
        uc_hook_add(uc, &h1, UC_HOOK_CODE, (void*)hook_code, this, 1, 0);
        uc_hook_add(uc, &h2, UC_HOOK_INSN_INVALID, (void*)hook_invalid_insn, this, 1, 0);
        uc_hook_add(uc, &h3,
            UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED|UC_HOOK_MEM_FETCH_UNMAPPED,
            (void*)hook_mem_invalid, this, 1, 0);
        uint64_t rip = start ? start : (snap.hdr.start_rip ? snap.hdr.start_rip : snap.ctx.rip);
        // until = ~0 so we only stop via our hooks (budget / vm-exit) or a fault,
        // never by accidentally matching a 0 `until` on a diverged rip.
        uc_err e = uc_emu_start(uc, rip, ~0ull, 0, 0);
        uint64_t stoprip=0; uc_reg_read(uc, UC_X86_REG_RIP, &stoprip);
        if(e != UC_ERR_OK)
            fprintf(stderr, "[engine] emu stopped: %s at rip=0x%llx after %llu insns\n",
                    uc_strerror(e), (unsigned long long)stoprip,
                    (unsigned long long)res.instructions);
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
