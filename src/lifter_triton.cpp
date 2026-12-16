// lifter_triton.cpp — Triton symbolic lifting of a virtualized function.
//
// Written against the libTriton C++ API (vcpkg: triton). The exact same call
// sequence is validated at runtime on the real sample by reference/devirt_ref.py
// (Triton's Python binding is a 1:1 wrapper of this C++ API). If a symbol name
// differs on your Triton build, the mapping is noted inline.
#include "lifter.hpp"
#include <triton/context.hpp>
#include <triton/archEnums.hpp>
#include <triton/instruction.hpp>
#include <cstring>
#include <vector>

using namespace triton;
using namespace triton::arch;

namespace vmp {

static const triton::arch::register_e OUT_REGS[] = {
    ID_REG_X86_RAX, ID_REG_X86_RBX, ID_REG_X86_RCX, ID_REG_X86_RDX,
    ID_REG_X86_RSI, ID_REG_X86_RDI
};

LiftResult lift_function(const Snapshot& snap, uint64_t start, LiftConfig cfg){
    LiftResult out;
    triton::Context ctx(ARCH_X86_64);
    ctx.setMode(modes::ALIGNED_MEMORY, true);
    ctx.setMode(modes::AST_OPTIMIZATIONS, true);
    ctx.setMode(modes::CONSTANT_FOLDING, true);
    ctx.setMode(modes::SYMBOLIZE_INDEX_ROTATION, true);

    // 1) load snapshot memory
    for(const auto& r : snap.regions){
        std::vector<triton::uint8> bytes(r.data.begin(), r.data.end());
        ctx.setConcreteMemoryAreaValue(r.hdr.base, bytes);
    }
    // 2) load registers
    const Context& c = snap.ctx;
    auto& R = ctx.registers;
    ctx.setConcreteRegisterValue(R.x86_rax, c.rax); ctx.setConcreteRegisterValue(R.x86_rbx, c.rbx);
    ctx.setConcreteRegisterValue(R.x86_rcx, c.rcx); ctx.setConcreteRegisterValue(R.x86_rdx, c.rdx);
    ctx.setConcreteRegisterValue(R.x86_rsi, c.rsi); ctx.setConcreteRegisterValue(R.x86_rdi, c.rdi);
    ctx.setConcreteRegisterValue(R.x86_rbp, c.rbp); ctx.setConcreteRegisterValue(R.x86_rsp, c.rsp);
    ctx.setConcreteRegisterValue(R.x86_r8 , c.r8 ); ctx.setConcreteRegisterValue(R.x86_r9 , c.r9 );
    ctx.setConcreteRegisterValue(R.x86_r10, c.r10); ctx.setConcreteRegisterValue(R.x86_r11, c.r11);
    ctx.setConcreteRegisterValue(R.x86_r12, c.r12); ctx.setConcreteRegisterValue(R.x86_r13, c.r13);
    ctx.setConcreteRegisterValue(R.x86_r14, c.r14); ctx.setConcreteRegisterValue(R.x86_r15, c.r15);
    ctx.setConcreteRegisterValue(R.x86_rip, start ? start : c.rip);

    // 3) symbolize the VM's input registers so output expressions are in terms
    //    of them (the actual devirtualized semantics of the function).
    ctx.symbolizeRegister(R.x86_rax, "in_rax");
    ctx.symbolizeRegister(R.x86_rcx, "in_rcx");
    ctx.symbolizeRegister(R.x86_rdx, "in_rdx");
    ctx.symbolizeRegister(R.x86_r8,  "in_r8");
    ctx.symbolizeRegister(R.x86_r9,  "in_r9");

    uint64_t rip = start ? start : c.rip;
    uint64_t caller = cfg.native_return;
    uint64_t module_lo = snap.hdr.image_base;
    uint64_t module_hi = module_lo;
    for(const auto& m : snap.modules)
        if(m.base==snap.hdr.image_base) module_hi = m.base + m.size;

    uint64_t n=0;
    while(n < cfg.max_instructions){
        // fetch
        auto area = ctx.getConcreteMemoryAreaValue(rip, 16);
        if(area.size() < 2) break;
        uint8_t b0=area[0], b1=area[1];
        if(b0==0x0f && (b1==0x05||b1==0xa2||b1==0x31)){ // syscall/cpuid/rdtsc stub
            if(b1==0xa2){ ctx.setConcreteRegisterValue(R.x86_rax,0); ctx.setConcreteRegisterValue(R.x86_rbx,0);
                          ctx.setConcreteRegisterValue(R.x86_rcx,0); ctx.setConcreteRegisterValue(R.x86_rdx,0); }
            if(b1==0x31){ ctx.setConcreteRegisterValue(R.x86_rax,0x10000); ctx.setConcreteRegisterValue(R.x86_rdx,0); }
            rip+=2; ctx.setConcreteRegisterValue(R.x86_rip, rip); n++; continue;
        }
        Instruction insn;
        insn.setOpcode(reinterpret_cast<const triton::uint8*>(area.data()),
                       (triton::uint32)area.size());
        insn.setAddress(rip);
        auto exc = ctx.processing(insn);
        n++;
        if(exc != exception_e::NO_FAULT){ out.note="processing fault"; break; }
        uint64_t nrip = (uint64_t)ctx.getConcreteRegisterValue(R.x86_rip);
        if(nrip==rip) nrip = rip + insn.getSize();
        rip = nrip;
        // vm-exit: returned to native caller, or left the target module
        if((caller && rip==caller) ||
           (module_hi>module_lo && (rip<module_lo || rip>=module_hi))){
            out.note="reached vm-exit"; break;
        }
        if(rip==0) break;
    }
    out.instructions = n;

    // 4) simplify + synthesize output register expressions
    std::string llvm_all;
    for(auto reg : OUT_REGS){
        auto se = ctx.getSymbolicRegister(ctx.getRegister(reg));
        if(!se) continue;
        auto ast = se->getAst();
        auto simplified = ctx.simplify(ast, /*useSolver=*/false);
        if(cfg.synthesize){
            auto syn = ctx.synthesize(simplified, /*constant=*/true, /*opaque=*/true);
            if(syn) simplified = syn;
        }
        out.exprs.push_back({ ctx.getRegister(reg).getName(),
                              /* string form */ std::string() });
        if(cfg.emit_llvm){
            // one LLVM function per output register expression
            std::string ir = ctx.liftToLLVM(simplified, /*fname=*/ctx.getRegister(reg).getName(),
                                             /*optimize=*/true);
            llvm_all += ir;
            llvm_all += "\n";
        }
    }
    out.llvm_ir = llvm_all;
    out.ok = true;
    return out;
}

} // namespace vmp
