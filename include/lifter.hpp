// lifter.hpp — Triton symbolic lifter: turns a virtualized function into
// simplified expressions and LLVM IR (which llc lowers to recompilable x86).
// The Python lifter (python/unvmp) is the reference implementation; this one
// follows the same stepping rules so both agree on a snapshot.
#pragma once
#include "snapshot.hpp"
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace vmp {

struct LiftConfig {
    uint64_t max_instructions = 50'000'000ULL;
    uint64_t native_return    = 0;   // vm-exit target from the engine (0 => [rsp] on entry)
    uint64_t module_lo = 0, module_hi = 0;   // protected module (0/0 => image_base module)
    bool     synthesize       = true;
    bool     emit_llvm        = true;
    bool     win64_abi        = true;   // inputs: rcx,rdx,r8,r9 (else SysV rdi,rsi,rdx,rcx,r8,r9)
};

struct LiftResult {
    std::string llvm_ir;                 // module with one function per output reg
    std::vector<std::pair<std::string,std::string>> exprs; // reg -> simplified expr
    uint64_t instructions = 0;
    uint64_t external_calls = 0;         // calls that left the module and were stepped over
    bool ok = false;                     // true only when the vm-exit was reached
    std::string note;                    // stop reason
};

LiftResult lift_function(const Snapshot& snap, uint64_t start, LiftConfig cfg = {});

} // namespace vmp
