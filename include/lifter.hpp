// lifter.hpp — Triton symbolic lifter: turns a virtualized function into
// simplified expressions and LLVM IR (which llc lowers to recompilable x86).
#pragma once
#include "snapshot.hpp"
#include <string>
#include <vector>
#include <cstdint>

namespace vmp {

struct LiftConfig {
    uint64_t max_instructions = 50'000'000ULL;
    uint64_t native_return    = 0;   // vm-exit target from the engine (0 => auto)
    bool     synthesize       = true;
    bool     emit_llvm        = true;
};

struct LiftResult {
    std::string llvm_ir;                 // module with one function per output reg
    std::vector<std::pair<std::string,std::string>> exprs; // reg -> simplified expr
    uint64_t instructions = 0;
    bool ok = false;
    std::string note;
};

// Replays the virtualized function from `start` under Triton with symbolized
// inputs, then simplifies/synthesizes the output register expressions and lifts
// them to LLVM IR. Requires libTriton (vcpkg: triton).
LiftResult lift_function(const Snapshot& snap, uint64_t start, LiftConfig cfg = {});

} // namespace vmp
