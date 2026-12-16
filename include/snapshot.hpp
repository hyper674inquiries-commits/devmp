// snapshot.hpp — portable snapshot file format shared by the Windows capturer
// and the OS-independent devirtualization engine.
//
// A snapshot is a flat file:
//   [FileHeader]
//   [RegionHeader][bytes] * region_count
//   [Module]              * module_count
//   [Context]  (one, the captured thread's register file)
//
// Everything is little-endian, packed. No pointers are serialized.
#pragma once
#include <cstdint>
#include <vector>
#include <string>
#include <fstream>
#include <stdexcept>

namespace vmp {

#pragma pack(push, 1)
struct FileHeader {
    char     magic[8];        // "VMPSNAP1"
    uint32_t version;         // = 1
    uint32_t region_count;
    uint32_t module_count;
    uint64_t start_rip;       // chosen vm-enter to devirtualize (0 = use context rip)
    uint64_t image_base;      // target module base
};

struct RegionHeader {
    uint64_t base;            // virtual address
    uint64_t size;            // byte length that follows
    uint32_t prot;            // PAGE_* flags (informational)
    uint32_t _pad;
};

struct Module {
    uint64_t base;
    uint64_t size;
    char     name[256];
};

// x86-64 GP + rip + rflags + segment bases needed to replay the VM correctly.
struct Context {
    uint64_t rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp;
    uint64_t r8,r9,r10,r11,r12,r13,r14,r15;
    uint64_t rip,rflags;
    uint64_t gs_base,fs_base;   // VMProtect reads gs:[0x60] (PEB) etc.
};
#pragma pack(pop)

struct Region { RegionHeader hdr; std::vector<uint8_t> data; };

struct Snapshot {
    FileHeader           hdr{};
    std::vector<Region>  regions;
    std::vector<Module>  modules;
    Context              ctx{};

    void save(const std::string& path) const {
        std::ofstream f(path, std::ios::binary);
        if(!f) throw std::runtime_error("cannot open snapshot for write");
        f.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
        for(const auto& r : regions){
            f.write(reinterpret_cast<const char*>(&r.hdr), sizeof(r.hdr));
            f.write(reinterpret_cast<const char*>(r.data.data()), r.data.size());
        }
        for(const auto& m : modules)
            f.write(reinterpret_cast<const char*>(&m), sizeof(m));
        f.write(reinterpret_cast<const char*>(&ctx), sizeof(ctx));
    }

    static Snapshot load(const std::string& path){
        std::ifstream f(path, std::ios::binary);
        if(!f) throw std::runtime_error("cannot open snapshot for read");
        Snapshot s;
        f.read(reinterpret_cast<char*>(&s.hdr), sizeof(s.hdr));
        if(std::string(s.hdr.magic,8) != "VMPSNAP1")
            throw std::runtime_error("bad snapshot magic");
        s.regions.resize(s.hdr.region_count);
        for(auto& r : s.regions){
            f.read(reinterpret_cast<char*>(&r.hdr), sizeof(r.hdr));
            r.data.resize(r.hdr.size);
            f.read(reinterpret_cast<char*>(r.data.data()), r.hdr.size);
        }
        s.modules.resize(s.hdr.module_count);
        for(auto& m : s.modules)
            f.read(reinterpret_cast<char*>(&m), sizeof(m));
        f.read(reinterpret_cast<char*>(&s.ctx), sizeof(s.ctx));
        return s;
    }
};

} // namespace vmp
