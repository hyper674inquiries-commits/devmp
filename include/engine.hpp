// engine.hpp — OS-independent VM execution/trace engine (Unicorn).
// Loads a snapshot, emulates the VMProtect VM from a vm-enter, finds the
// dispatch sites and the vm-exit, and reports how the run ended.
#pragma once
#include "snapshot.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace vmp {

// Deterministic values for instructions whose real result depends on the host.
// The Python driver (python/unvmp/emu.py) uses the same constants so that the
// engine and the lifter see identical executions.
constexpr uint64_t STUB_RDTSC_LO = 0x10000;   // rdtsc -> edx:eax = 0:0x10000
constexpr uint64_t STUB_SYSCALL_RAX = 0;      // syscall -> rax = 0 (STATUS_SUCCESS)

enum class StopReason { None, VmExit, InstructionBudget, VopBudget, NullDivergence,
                        MappingBudget, Fault };
const char* stop_reason_name(StopReason r);

struct TraceResult {
    std::vector<uint64_t> trace;        // executed instruction addresses (bounded)
    std::vector<uint64_t> dispatch;     // indirect-jmp / push-ret dispatch sites
    std::vector<std::pair<uint64_t,uint64_t>> handlers; // (entry, exit) per virtual op
    uint64_t exit_rip = 0;              // where control left the virtualized function
    uint64_t native_return = 0;         // the vm-exit return target
    uint64_t instructions = 0;
    uint64_t stubbed_syscalls = 0, stubbed_cpuid = 0, stubbed_rdtsc = 0;
    uint64_t demand_mappings = 0;       // pages mapped on a fault (memory not in the snapshot)
    uint64_t module_lo = 0, module_hi = 0;
    uint64_t rax = 0;                   // rax when the run stopped (the return value at a vm-exit)
    bool reached_exit = false;
    bool trace_truncated = false;
    StopReason stop = StopReason::None;
    std::string fault;                  // Unicorn error text when stop == Fault
};

struct EngineConfig {
    uint64_t max_instructions = 80'000'000ULL;
    uint64_t max_vops         = 200'000ULL;
    uint64_t max_trace        = 4'000'000ULL;
    uint64_t max_demand_maps  = 4096;   // stop instead of mapping zero pages forever
    // Module span override; 0/0 means "the snapshot module at image_base, else
    // the module that contains the start address".
    uint64_t module_lo = 0, module_hi = 0;
};

// Length of `jmp r/m64` (FF /4) at `code` (bytes available: `avail`), including
// prefixes; 0 if the bytes are not an indirect jmp. Exposed for testing.
size_t indirect_jmp_length(const uint8_t* code, size_t avail);
// True if `code` is `push r64; ret` (a return-based dispatch). Exposed for testing.
bool is_push_ret(const uint8_t* code, size_t avail, size_t* length);

class Engine {
public:
    explicit Engine(const Snapshot& snap, EngineConfig cfg = {});
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    // Run the VM from `start` (0 => snapshot.start_rip => ctx.rip) and trace it.
    TraceResult run(uint64_t start = 0);
    bool read(uint64_t va, void* out, size_t n) const;
private:
    struct Impl; Impl* p_;
};

} // namespace vmp
