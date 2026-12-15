#pragma once

#include "virtual_fs_backend.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace hive::transfer {

inline constexpr size_t kMaxVirtualFiles = 256U;
inline constexpr uint32_t kMinChunkBytes = 4096U;
inline constexpr uint32_t kDefaultChunkBytes = 262144U;
inline constexpr uint32_t kMaxChunkBytes = 4194304U;
inline constexpr uint64_t kMaxVirtualFileBytes = 64ULL * 1024ULL * 1024ULL * 1024ULL;
inline constexpr size_t kMaxTrackedRanges = 1024U;

bool is_valid_stub_id(std::string_view value);
bool is_valid_safe_filename(std::string_view value);
bool is_valid_optional_sha256_hex(std::string_view value);

struct ByteRange {
    uint64_t offset = 0;
    uint64_t length = 0;

    bool operator==(const ByteRange&) const = default;
};

enum class StubState {
    kStubReady,
    kHydrating,
    kHydrated,
    kEvicted,
    kError
};

const char* stub_state_name(StubState state);

struct VirtualFileStubSpec {
    std::string stub_id;
    std::string owner_node_id;
    std::string display_name;
    uint64_t file_size_bytes = 0;
    uint32_t chunk_size_bytes = kDefaultChunkBytes;
    std::string sha256_hex;
    std::string mime_type;
    bool dry_run = true;
};

struct VirtualFileStubInfo {
    std::string stub_id;
    std::string owner_node_id;
    std::string display_name;
    uint64_t file_size_bytes = 0;
    uint32_t chunk_size_bytes = kDefaultChunkBytes;
    std::string sha256_hex;
    std::string mime_type;
    StubState state = StubState::kStubReady;
    uint64_t bytes_hydrated = 0;
    uint32_t hydrated_range_count = 0;
    std::string virtual_path;
    std::string backend;
    bool dry_run = true;
};

class VirtualFileRegistry {
public:
    VirtualFileRegistry();
    explicit VirtualFileRegistry(std::unique_ptr<detail::VirtualFsBackend> backend);
    ~VirtualFileRegistry();

    VirtualFileRegistry(const VirtualFileRegistry&) = delete;
    VirtualFileRegistry& operator=(const VirtualFileRegistry&) = delete;

    bool register_stub(
        const VirtualFileStubSpec& spec,
        VirtualFileStubInfo& out_info,
        std::string& out_err
    );

    bool record_range_hydrated(
        const std::string& stub_id,
        uint64_t offset,
        uint64_t length,
        VirtualFileStubInfo& out_info,
        std::string& out_err
    );

    bool compute_missing_ranges(
        const std::string& stub_id,
        uint64_t offset,
        uint64_t length,
        std::vector<ByteRange>& out_missing,
        std::string& out_err
    ) const;

    bool remove_stub(const std::string& stub_id, bool dry_run);
    void clear();
    std::vector<VirtualFileStubInfo> list() const;
    bool find(const std::string& stub_id, VirtualFileStubInfo& out_info) const;
    VirtualFsCapabilities probe_capabilities() const;

private:
    struct Entry {
        VirtualFileStubInfo info;
        std::vector<ByteRange> hydrated_ranges;
    };

    mutable std::mutex mutex_;
    std::unique_ptr<detail::VirtualFsBackend> backend_;
    std::unordered_map<std::string, Entry> entries_;
};

}  // namespace hive::transfer
