// engine_tests.cpp — native engine tests.
//   engine_tests [FIXTURE_DIR]
// FIXTURE_DIR holds the snapshots written by `python tests/fixtures.py DIR`;
// without it only the self-contained tests run.
#include "engine.hpp"
#include "snapshot.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#if defined(__linux__)
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace vmp { int do_snapshot(unsigned long pid, unsigned long tid, uint64_t start,
                                uint64_t image_base, uint64_t max_region_mb, const char* out); }

static int failures = 0, checks = 0;
#define CHECK(c) do{ checks++; if(!(c)){ failures++; std::fprintf(stderr,"FAIL %s:%d: %s\n",__FILE__,__LINE__,#c);} }while(0)

static void test_jmp_length(){
    using vmp::indirect_jmp_length;
    const struct { std::vector<uint8_t> b; size_t len; } cases[] = {
        {{0xFF,0xE0}, 2},                              // jmp rax
        {{0x41,0xFF,0xE0}, 3},                         // jmp r8
        {{0x48,0xFF,0xE0}, 3},
        {{0xFF,0x24,0xC3}, 3},                         // jmp [rbx+rax*8]
        {{0xFF,0x24,0xC5,1,2,3,4}, 7},                 // jmp [rax*8+disp32]
        {{0xFF,0x25,1,2,3,4}, 6},                      // jmp [rip+disp32]
        {{0xFF,0x60,0x08}, 3},                         // jmp [rax+8]
        {{0xFF,0xA0,1,2,3,4}, 6},                      // jmp [rax+disp32]
        {{0xFF,0x64,0x24,0x08}, 4},                    // jmp [rsp+8]
        {{0x3E,0xFF,0xE0}, 3},                         // prefixed
        {{0xFF,0xD0}, 0},                              // call rax (FF /2)
        {{0xE9,0,0,0,0}, 0},                           // direct jmp
        {{0xFF,0x25,1,2}, 0},                          // truncated
    };
    for(const auto& c : cases){
        std::vector<uint8_t> b = c.b; b.resize(16, 0x90);
        size_t avail = c.b.size();
        CHECK(indirect_jmp_length(b.data(), avail) == c.len);
    }
    size_t n = 0;
    const uint8_t pr[] = {0x50,0xC3}, pr2[] = {0x41,0x57,0xC3}, no[] = {0x50,0x90};
    CHECK(vmp::is_push_ret(pr, 2, &n) && n == 2);
    CHECK(vmp::is_push_ret(pr2, 3, &n) && n == 3);
    CHECK(!vmp::is_push_ret(no, 2, &n));
}

static vmp::Snapshot tiny(const std::vector<uint8_t>& code){
    vmp::Snapshot s;
    vmp::Region text; text.hdr.base = 0x200000; text.data.assign(0x1000, 0xCC);
    std::memcpy(text.data.data(), code.data(), code.size());
    vmp::Region stack; stack.hdr.base = 0x300000; stack.data.assign(0x1000, 0);
    const uint64_t ret = 0x200F00;
    std::memcpy(stack.data.data() + 0x800, &ret, 8);
    text.hdr.size = text.data.size(); stack.hdr.size = stack.data.size();
    s.regions = {text, stack};
    vmp::Module m{}; m.base = 0x200000; m.size = 0x1000; std::snprintf(m.name, sizeof(m.name), "tiny");
    s.modules = {m};
    s.hdr.image_base = 0x200000; s.hdr.start_rip = 0x200000;
    s.ctx.rsp = 0x300800; s.ctx.rip = 0x200000; s.ctx.rflags = 0x202;
    return s;
}

static void test_demand_mapping_next_to_mapped_memory(){
    // movabs rax, [0x201800]: the 1 MiB block around it overlaps the mapped
    // text page, so the engine must fall back to one page (the old code
    // retried the failing 1 MiB map forever). Then rdtsc gets its fixed value.
    std::vector<uint8_t> code = {0x48,0xA1, 0x00,0x18,0x20,0,0,0,0,0, 0x0F,0x31, 0xC3};
    auto s = tiny(code);
    vmp::Engine e(s);
    auto r = e.run();
    CHECK(r.reached_exit);
    CHECK(r.stop == vmp::StopReason::VmExit);
    CHECK(r.demand_mappings == 1);
    CHECK(r.stubbed_rdtsc == 1);
    CHECK(r.rax == vmp::STUB_RDTSC_LO);
}

static void test_mapping_budget(){
    // A loop touching a new 1 MiB block each time must stop at the budget.
    // mov rax, 0x10000000 ; L: add rax, 0x100000 ; mov rbx, [rax] ; jmp L
    std::vector<uint8_t> code = {0x48,0xB8,0,0,0,0x10,0,0,0,0, 0x48,0x05,0,0,0x10,0, 0x48,0x8B,0x18, 0xEB,0xF5};
    auto s = tiny(code);
    vmp::EngineConfig cfg; cfg.max_demand_maps = 8;
    vmp::Engine e(s, cfg);
    auto r = e.run();
    CHECK(!r.reached_exit);
    CHECK(r.stop == vmp::StopReason::MappingBudget);
    CHECK(r.demand_mappings == 8);
}

static void test_snapshot_validation(){
    auto s = tiny({0xC3});
    const std::string path = "engine_tests_tmp.snap";
    s.save(path);
    auto back = vmp::Snapshot::load(path);
    CHECK(back.regions.size() == 2 && back.modules.size() == 1 && back.ctx.rsp == 0x300800);
    std::string raw; { std::ifstream f(path, std::ios::binary); raw.assign(std::istreambuf_iterator<char>(f), {}); }
    auto expect_throw = [&](const std::string& bytes, const char* what){
        { std::ofstream f(path, std::ios::binary); f.write(bytes.data(), (std::streamsize)bytes.size()); }
        bool threw = false;
        try { vmp::Snapshot::load(path); } catch(const std::exception& ex){ threw = std::strstr(ex.what(), what) != nullptr; }
        CHECK(threw);
    };
    expect_throw(raw.substr(0, raw.size() - 1), "truncated");
    expect_throw(raw + "x", "trailing");
    std::string huge = raw; uint64_t big = 1ull << 60; std::memcpy(&huge[36 + 8], &big, 8);
    expect_throw(huge, "larger than the file");
    std::remove(path.c_str());
}

static void test_fixtures(const std::string& dir){
    const uint64_t CALLER = 0x140000800;
    const uint64_t helper8 = (8ull * 2654435761ull + 0x9E3779B97F4A7C15ull);
    const struct { const char* name; uint64_t rax; } cases[] = {
        {"linear", 8 ^ 0x5A}, {"branch", 8}, {"branch3", 8}, {"call", helper8},
        {"store", 8}, {"stackarg", 3 + 7}, {"selj", 8}, {"tsc", 8 ^ 0x10000}};
    for(const auto& c : cases){
        auto s = vmp::Snapshot::load(dir + "/" + c.name + ".snap");
        vmp::Engine e(s);
        auto r = e.run();
        if(!r.reached_exit) std::fprintf(stderr, "%s: stop=%s %s\n", c.name, vmp::stop_reason_name(r.stop), r.fault.c_str());
        CHECK(r.reached_exit);
        CHECK(r.native_return == CALLER);           // internal caller: same module
        CHECK(r.rax == c.rax);
        CHECK(!r.dispatch.empty());
        CHECK(r.module_lo == 0x140000000 && r.module_hi == 0x140005000);
    }
}


#if defined(__linux__)
// Capture a real child process with the Linux capturer: the marker must be in
// the memory, the registers must be the thread's, and the child must keep
// running afterwards (every thread detached).
static volatile char g_marker[] = "UNVMP-LINUX-CAPTURE-MARKER-7f3a";
static void test_linux_capture(){
    pid_t child = fork();
    if(child == 0){ for(;;) { g_marker[0] = 'U'; pause(); } }
    usleep(200000);
    const std::string path = "linux_capture_tmp.snap";
    const int rc = vmp::do_snapshot((unsigned long)child, (unsigned long)child, 0, 0, 512, path.c_str());
    CHECK(rc == 0);
    if(rc == 0){
        auto s = vmp::Snapshot::load(path);
        const std::string marker(const_cast<const char*>(g_marker));
        bool found = false, exec_seen = false;
        for(const auto& r : s.regions){
            if(std::search(r.data.begin(), r.data.end(), marker.begin(), marker.end()) != r.data.end()) found = true;
            if(r.hdr.prot == 0x20 || r.hdr.prot == 0x40) exec_seen = true;
        }
        CHECK(found);
        CHECK(exec_seen);
        CHECK(s.ctx.rsp != 0 && s.ctx.rip != 0 && s.ctx.fs_base != 0);
        CHECK(s.module_at(s.ctx.rip) != nullptr || !s.modules.empty());
        bool self_module = false;
        for(const auto& m : s.modules) if(std::strstr(m.name, "engine_tests")) self_module = true;
        CHECK(self_module);
        std::remove(path.c_str());
    }
    CHECK(kill(child, 0) == 0);                 // still alive: threads were released
    kill(child, SIGKILL);
    int status = 0; waitpid(child, &status, 0);
    CHECK(vmp::do_snapshot(999999, 999999, 0, 0, 512, "never.snap") != 0);   // no such process
}
#endif

int main(int argc, char** argv){
    test_jmp_length();
    test_demand_mapping_next_to_mapped_memory();
    test_mapping_budget();
    test_snapshot_validation();
#if defined(__linux__)
    test_linux_capture();
#endif
    if(argc > 1) test_fixtures(argv[1]);
    else std::fprintf(stderr, "no fixture directory given: snapshot fixture tests skipped\n");
    std::printf("%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
