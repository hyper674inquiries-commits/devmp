// lifter_triton.cpp — Triton symbolic lifting of a virtualized function.
//
// Written against the libTriton 1.0 C++ API (vcpkg: triton). It follows the
// same stepping rules as the Python reference driver (python/unvmp/emu.py):
//   * syscall/cpuid/rdtsc get the fixed results from engine.hpp;
//   * a call that leaves the protected module is stepped over, and the
//     caller-saved registers become fresh symbolic values ext<N>_<reg>
//     (the callee's effect is unknown, so it is never assumed to be zero);
//   * the run ends at the native return address (the vm-exit).
#include "lifter.hpp"
#include "engine.hpp"
#include <triton/context.hpp>
#include <triton/x86Specifications.hpp>
#include <sstream>
#include <vector>

using namespace triton;
using namespace triton::arch;

namespace vmp {

LiftResult lift_function(const Snapshot& snap, uint64_t start, LiftConfig cfg){
    LiftResult out;
    triton::Context ctx(ARCH_X86_64);
    ctx.setMode(modes::ALIGNED_MEMORY, true);
    ctx.setMode(modes::AST_OPTIMIZATIONS, true);
    ctx.setMode(modes::CONSTANT_FOLDING, true);

    for(const auto& r : snap.regions)
        if(!r.data.empty()) ctx.setConcreteMemoryAreaValue(r.hdr.base, r.data.data(), r.data.size());

    const Context& c = snap.ctx;
    auto& R = ctx.registers;
    const struct { const Register* reg; uint64_t v; } regs[] = {
        {&R.x86_rax,c.rax},{&R.x86_rbx,c.rbx},{&R.x86_rcx,c.rcx},{&R.x86_rdx,c.rdx},
        {&R.x86_rsi,c.rsi},{&R.x86_rdi,c.rdi},{&R.x86_rbp,c.rbp},{&R.x86_rsp,c.rsp},
        {&R.x86_r8,c.r8},{&R.x86_r9,c.r9},{&R.x86_r10,c.r10},{&R.x86_r11,c.r11},
        {&R.x86_r12,c.r12},{&R.x86_r13,c.r13},{&R.x86_r14,c.r14},{&R.x86_r15,c.r15},
        {&R.x86_eflags,c.rflags},{&R.x86_gs,c.gs_base},{&R.x86_fs,c.fs_base}};
    for(const auto& r : regs) ctx.setConcreteRegisterValue(*r.reg, r.v);

    // Function inputs: the argument registers of the chosen ABI.
    std::vector<const Register*> inputs = cfg.win64_abi
        ? std::vector<const Register*>{&R.x86_rcx,&R.x86_rdx,&R.x86_r8,&R.x86_r9}
        : std::vector<const Register*>{&R.x86_rdi,&R.x86_rsi,&R.x86_rdx,&R.x86_rcx,&R.x86_r8,&R.x86_r9};
    for(const Register* r : inputs) ctx.symbolizeRegister(*r, "in_" + r->getName());

    uint64_t lo = cfg.module_lo, hi = cfg.module_hi;
    if(!(lo < hi))
        for(const auto& m : snap.modules)
            if(m.base == snap.hdr.image_base){ lo = m.base; hi = m.base + m.size; }
    uint64_t caller = cfg.native_return;
    if(!caller){
        auto ret = ctx.getConcreteMemoryAreaValue(c.rsp, 8);
        for(int i = 7; i >= 0; i--) caller = (caller << 8) | ret[i];
    }
    const Register* volatile_regs[] = {&R.x86_rax,&R.x86_rcx,&R.x86_rdx,&R.x86_r8,&R.x86_r9,&R.x86_r10,&R.x86_r11};

    uint64_t rip = start ? start : c.rip;
    ctx.setConcreteRegisterValue(R.x86_rip, rip);
    out.note = "instruction-budget";
    for(uint64_t n = 0; n < cfg.max_instructions; ){
        auto area = ctx.getConcreteMemoryAreaValue(rip, 16);
        if(area[0] == 0x0F && (area[1] == 0x05 || area[1] == 0xA2 || area[1] == 0x31)){
            if(area[1] == 0x05) ctx.setConcreteRegisterValue(R.x86_rax, STUB_SYSCALL_RAX);
            if(area[1] == 0xA2) for(const Register* r : {&R.x86_rax,&R.x86_rbx,&R.x86_rcx,&R.x86_rdx}) ctx.setConcreteRegisterValue(*r, 0);
            if(area[1] == 0x31){ ctx.setConcreteRegisterValue(R.x86_rax, STUB_RDTSC_LO); ctx.setConcreteRegisterValue(R.x86_rdx, 0); }
            rip += 2; ctx.setConcreteRegisterValue(R.x86_rip, rip); n++; continue;
        }
        Instruction insn(rip, area.data(), (triton::uint32)area.size());
        if(ctx.processing(insn) != exceptions::NO_FAULT){ out.note = "processing-fault"; break; }
        n++; out.instructions = n;
        uint64_t nrip = static_cast<uint64_t>(ctx.getConcreteRegisterValue(R.x86_rip));
        if(nrip == rip) nrip = rip + insn.getSize();
        rip = nrip;
        if(caller && rip == caller){ out.note = "vm-exit"; out.ok = true; break; }
        if(rip < 0x10000){ out.note = "null-divergence"; break; }
        if(lo < hi && (rip < lo || rip >= hi)){
            // Left the module. If the return address on the stack points back
            // into it, this is a call to an external function: step over it.
            const uint64_t sp = static_cast<uint64_t>(ctx.getConcreteRegisterValue(R.x86_rsp));
            auto rb = ctx.getConcreteMemoryAreaValue(sp, 8);
            uint64_t ret = 0; for(int i = 7; i >= 0; i--) ret = (ret << 8) | rb[i];
            if(ret < lo || ret >= hi){ out.note = "left-module"; break; }
            out.external_calls++;
            const std::string tag = "ext" + std::to_string(out.external_calls) + "_";
            for(const Register* r : volatile_regs) ctx.symbolizeRegister(*r, tag + r->getName());
            ctx.setConcreteRegisterValue(R.x86_rsp, sp + 8);
            rip = ret; ctx.setConcreteRegisterValue(R.x86_rip, rip);
        }
    }

    const Register* outs[] = {&R.x86_rax,&R.x86_rbx,&R.x86_rcx,&R.x86_rdx,&R.x86_rsi,&R.x86_rdi};
    std::ostringstream llvm_all;
    for(const Register* reg : outs){
        auto se = ctx.getSymbolicRegister(*reg);
        if(!se) continue;
        auto node = ctx.simplify(se->getAst(), /*usingSolver=*/false);
        if(cfg.synthesize){
            auto syn = ctx.synthesize(node, /*constant=*/true, /*subexpr=*/true, /*opaque=*/false);
            if(syn.successful()) node = syn.getOutput();
        }
        std::ostringstream text; text << node;
        out.exprs.push_back({reg->getName(), text.str()});
        if(cfg.emit_llvm){
            auto expr = ctx.newSymbolicExpression(node, "devirt " + reg->getName());
            ctx.liftToLLVM(llvm_all, expr, ("devirt_" + reg->getName()).c_str(), /*optimize=*/true);
            llvm_all << "\n";
        }
    }
    out.llvm_ir = llvm_all.str();
    return out;
}

} // namespace vmp
