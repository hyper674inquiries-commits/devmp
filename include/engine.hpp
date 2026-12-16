// engine.hpp — OS-independent VM execution/trace engine (Unicorn + Capstone).
// Loads a snapshot, emulates the VMProtect VM from a vm-enter, detects the
// dispatcher and the function's vm-exit, and yields the executed trace and the
// handler segmentation that the Triton lifter consumes.
#pragma once
#include "snapshot.hpp"
#include <cstdint>
#include <vector>
#include <unordered_map>

namespace vmp {

struct TraceResult {
    std::vector<uint64_t> trace;        // executed instruction addresses (bounded)
    std::vector<uint64_t> vm_enters;    // detected push-imm; jmp vm-enter stub VAs
    std::vector<uint64_t> dispatch;     // indirect-jmp dispatch sites
    std::vector<std::pair<uint64_t,uint64_t>> handlers; // (entry, exit) per virtual op
    uint64_t exit_rip = 0;              // where control left the virtualized function
    uint64_t native_return = 0;         // the vm-exit return target (native OEP-side)
    uint64_t instructions = 0;
    bool reached_exit = false;
};

struct EngineConfig {
    uint64_t max_instructions = 80'000'000ULL;
    uint64_t max_vops         = 200'000ULL;
    // function is considered exited when RIP leaves [vm_lo, vm_hi] into a mapped
    // native region (a classic VMProtect vm-exit `ret`), or budget is hit.
};

class Engine {
public:
    explicit Engine(const Snapshot& snap, EngineConfig cfg = {});
    ~Engine();
    // Run the VM from `start` (0 => snapshot.start_rip => ctx.rip) and trace it.
    TraceResult run(uint64_t start = 0);
    // Expose the loaded image bytes to the lifter (same mapping Unicorn used).
    bool read(uint64_t va, void* out, size_t n) const;
private:
    struct Impl; Impl* p_;
};

} // namespace vmp
