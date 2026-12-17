// snapshot.hpp — portable snapshot file format shared by the Windows and Linux
// capturers and the OS-independent devirtualization engine. Region `prot` uses
// Windows PAGE_* values on both (the Linux capturer converts rwx).
//
// A snapshot is a flat file:
//   [FileHeader]
//   [RegionHeader][bytes] * region_count
//   [Module]              * module_count
//   [Context]  (one, the captured thread's register file)
//
// Everything is little-endian, packed. No pointers are serialized. The Python
// reader (python/unvmp/snapshot.py) applies the same validation as load().
#pragma once
#include <cstdint>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace vmp {

constexpr uint32_t SNAPSHOT_VERSION = 1;
constexpr uint32_t SNAPSHOT_MAX_REGIONS = 1u << 20;
constexpr uint32_t SNAPSHOT_MAX_MODULES = 1u << 16;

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
    char     name[256];       // NUL-terminated
};

// x86-64 GP + rip + rflags + segment bases needed to replay the VM correctly.
struct Context {
    uint64_t rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp;
    uint64_t r8,r9,r10,r11,r12,r13,r14,r15;
    uint64_t rip,rflags;
    uint64_t gs_base,fs_base;   // VMProtect reads gs:[0x60] (PEB) etc.
};
#pragma pack(pop)
static_assert(sizeof(FileHeader) == 36, "snapshot header layout");
static_assert(sizeof(RegionHeader) == 24, "snapshot region layout");
static_assert(sizeof(Module) == 272, "snapshot module layout");
static_assert(sizeof(Context) == 160, "snapshot context layout");

struct Region { RegionHeader hdr; std::vector<uint8_t> data; };

struct Snapshot {
    FileHeader           hdr{};
    std::vector<Region>  regions;
    std::vector<Module>  modules;
    Context              ctx{};

    void save(const std::string& path) const {
        std::ofstream f(path, std::ios::binary);
        if(!f) throw std::runtime_error("cannot open snapshot for write: " + path);
        FileHeader h = hdr;
        std::memcpy(h.magic, "VMPSNAP1", 8);
        h.version = SNAPSHOT_VERSION;
        h.region_count = (uint32_t)regions.size();
        h.module_count = (uint32_t)modules.size();
        f.write(reinterpret_cast<const char*>(&h), sizeof(h));
        for(const auto& r : regions){
            RegionHeader rh = r.hdr; rh.size = r.data.size();
            f.write(reinterpret_cast<const char*>(&rh), sizeof(rh));
            f.write(reinterpret_cast<const char*>(r.data.data()), (std::streamsize)r.data.size());
        }
        for(const auto& m : modules)
            f.write(reinterpret_cast<const char*>(&m), sizeof(m));
        f.write(reinterpret_cast<const char*>(&ctx), sizeof(ctx));
        f.flush();
        if(!f) throw std::runtime_error("failed writing snapshot: " + path);
    }

    // Validates every count and length against the bytes actually present, so
    // a truncated or corrupt file fails with a message instead of a huge
    // allocation or a silently zero-filled snapshot.
    static Snapshot load(const std::string& path){
        std::ifstream f(path, std::ios::binary | std::ios::ate);
        if(!f) throw std::runtime_error("cannot open snapshot for read: " + path);
        const uint64_t file_size = (uint64_t)f.tellg();
        f.seekg(0);
        uint64_t left = file_size;
        auto take = [&](void* dst, uint64_t n, const char* what){
            if(n > left) throw std::runtime_error(std::string("snapshot truncated in ") + what);
            f.read(reinterpret_cast<char*>(dst), (std::streamsize)n);
            if(!f) throw std::runtime_error(std::string("snapshot read failed in ") + what);
            left -= n;
        };
        Snapshot s;
        take(&s.hdr, sizeof(s.hdr), "header");
        if(std::memcmp(s.hdr.magic, "VMPSNAP1", 8) != 0) throw std::runtime_error("bad snapshot magic");
        if(s.hdr.version != SNAPSHOT_VERSION) throw std::runtime_error("unsupported snapshot version");
        if(s.hdr.region_count > SNAPSHOT_MAX_REGIONS) throw std::runtime_error("snapshot region count out of range");
        if(s.hdr.module_count > SNAPSHOT_MAX_MODULES) throw std::runtime_error("snapshot module count out of range");
        s.regions.resize(s.hdr.region_count);
        for(auto& r : s.regions){
            take(&r.hdr, sizeof(r.hdr), "region header");
            if(r.hdr.size > left) throw std::runtime_error("snapshot region larger than the file");
            if(r.hdr.base + r.hdr.size < r.hdr.base) throw std::runtime_error("snapshot region wraps the address space");
            r.data.resize((size_t)r.hdr.size);
            if(r.hdr.size) take(r.data.data(), r.hdr.size, "region data");
        }
        s.modules.resize(s.hdr.module_count);
        for(auto& m : s.modules){
            take(&m, sizeof(m), "module table");
            m.name[sizeof(m.name)-1] = 0;
        }
        take(&s.ctx, sizeof(s.ctx), "context");
        if(left != 0) throw std::runtime_error("snapshot has trailing bytes");
        return s;
    }

    const Module* module_at(uint64_t va) const {
        for(const auto& m : modules) if(va >= m.base && va - m.base < m.size) return &m;
        return nullptr;
    }
};

} // namespace vmp
