#include "virtual_file_stub.hpp"

#include <algorithm>
#include <cctype>

namespace hive::transfer {

namespace {

bool is_ascii_hex(char ch) {
    return (ch >= '0' && ch <= '9')
        || (ch >= 'a' && ch <= 'f')
        || (ch >= 'A' && ch <= 'F');
}

bool is_windows_reserved_stem(std::string_view filename) {
    const size_t dot_pos = filename.find('.');
    const std::string_view stem = (dot_pos == std::string_view::npos)
        ? filename
        : filename.substr(0U, dot_pos);
    if (stem.empty() || stem.size() > 4U) {
        return false;
    }

    std::string upper;
    upper.reserve(stem.size());
    for (char ch : stem) {
        upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
    }

    if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL") {
        return true;
    }
    if (upper.size() == 4U && (upper.rfind("COM", 0U) == 0U || upper.rfind("LPT", 0U) == 0U)) {
        const char digit = upper[3U];
        return digit >= '0' && digit <= '9';
    }
    return false;
}

void coalesce_ranges(std::vector<ByteRange>& ranges) {
    if (ranges.size() <= 1U) {
        return;
    }
    std::sort(ranges.begin(), ranges.end(), [](const ByteRange& a, const ByteRange& b) {
        if (a.offset != b.offset) {
            return a.offset < b.offset;
        }
        return a.length < b.length;
    });

    std::vector<ByteRange> merged;
    merged.reserve(ranges.size());
    merged.push_back(ranges.front());

    for (size_t i = 1U; i < ranges.size(); ++i) {
        ByteRange& back = merged.back();
        const ByteRange& cur = ranges[i];
        const uint64_t back_end = back.offset + back.length;
        if (cur.offset <= back_end) {
            const uint64_t cur_end = cur.offset + cur.length;
            if (cur_end > back_end) {
                back.length = cur_end - back.offset;
            }
        } else {
            merged.push_back(cur);
        }
    }
    ranges.swap(merged);
}

}  // namespace

bool is_valid_stub_id(std::string_view value) {
    if (value.empty() || value.size() > 96U) {
        return false;
    }
    for (char ch : value) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        const bool ok = (uch >= 'A' && uch <= 'Z')
            || (uch >= 'a' && uch <= 'z')
            || (uch >= '0' && uch <= '9')
            || ch == '.' || ch == '_' || ch == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool is_valid_safe_filename(std::string_view value) {
    if (value.empty() || value.size() > 180U) {
        return false;
    }
    if (value.front() == '.' || value.front() == ' '
        || value.back() == '.' || value.back() == ' ') {
        return false;
    }
    if (value.find("..") != std::string_view::npos) {
        return false;
    }
    for (char ch : value) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        if (uch < 0x20U || uch == 0x7FU || ch == '/' || ch == '\\'
            || ch == ':' || ch == '*' || ch == '?' || ch == '"'
            || ch == '<' || ch == '>' || ch == '|') {
            return false;
        }
    }
    if (is_windows_reserved_stem(value)) {
        return false;
    }
    return true;
}

bool is_valid_optional_sha256_hex(std::string_view value) {
    if (value.empty()) {
        return true;
    }
    if (value.size() != 64U) {
        return false;
    }
    for (char ch : value) {
        if (!is_ascii_hex(ch)) {
            return false;
        }
    }
    return true;
}

VirtualFileRegistry::VirtualFileRegistry()
    : backend_(detail::create_virtual_fs_backend()) {}

VirtualFileRegistry::VirtualFileRegistry(std::unique_ptr<detail::VirtualFsBackend> backend)
    : backend_(std::move(backend)) {}

VirtualFileRegistry::~VirtualFileRegistry() = default;

bool VirtualFileRegistry::register_stub(
    const VirtualFileStubSpec& spec,
    VirtualFileStubInfo& out_info,
    std::string& out_err
) {
    if (!is_valid_stub_id(spec.stub_id)) {
        out_err = "Invalid stub_id";
        return false;
    }
    if (!is_valid_stub_id(spec.owner_node_id)) {
        out_err = "Invalid owner_node_id";
        return false;
    }
    if (!is_valid_safe_filename(spec.display_name)) {
        out_err = "Invalid display_name";
        return false;
    }
    if (spec.file_size_bytes > kMaxVirtualFileBytes) {
        out_err = "file_size_bytes exceeds 64 GiB limit";
        return false;
    }
    if (spec.chunk_size_bytes < kMinChunkBytes || spec.chunk_size_bytes > kMaxChunkBytes) {
        out_err = "chunk_size_bytes out of bounds (4 KiB..4 MiB)";
        return false;
    }
    if (!is_valid_optional_sha256_hex(spec.sha256_hex)) {
        out_err = "Invalid sha256_hex";
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (!backend_) {
        out_err = "No virtual FS backend available";
        return false;
    }
    if (entries_.find(spec.stub_id) == entries_.end() && entries_.size() >= kMaxVirtualFiles) {
        out_err = "Maximum virtual file stub limit reached";
        return false;
    }

    std::string virtual_path;
    if (!backend_->materialize_stub(spec, virtual_path, out_err)) {
        return false;
    }

    const VirtualFsCapabilities caps = backend_->probe_capabilities();
    Entry entry;
    entry.info.stub_id = spec.stub_id;
    entry.info.owner_node_id = spec.owner_node_id;
    entry.info.display_name = spec.display_name;
    entry.info.file_size_bytes = spec.file_size_bytes;
    entry.info.chunk_size_bytes = spec.chunk_size_bytes;
    entry.info.sha256_hex = spec.sha256_hex;
    entry.info.mime_type = spec.mime_type;
    entry.info.state = (spec.file_size_bytes == 0ULL) ? StubState::kHydrated : StubState::kStubReady;
    entry.info.bytes_hydrated = 0ULL;
    entry.info.hydrated_range_count = 0U;
    entry.info.virtual_path = std::move(virtual_path);
    entry.info.backend = caps.backend;
    entry.info.dry_run = spec.dry_run;

    out_info = entry.info;
    entries_[spec.stub_id] = std::move(entry);
    return true;
}

bool VirtualFileRegistry::record_range_hydrated(
    const std::string& stub_id,
    uint64_t offset,
    uint64_t length,
    VirtualFileStubInfo& out_info,
    std::string& out_err
) {
    if (!is_valid_stub_id(stub_id)) {
        out_err = "Invalid stub_id";
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = entries_.find(stub_id);
    if (it == entries_.end()) {
        out_err = "Unknown virtual file stub_id";
        return false;
    }

    Entry& entry = it->second;
    if (offset > entry.info.file_size_bytes || length > entry.info.file_size_bytes - offset) {
        out_err = "Hydrated byte range out of file bounds";
        return false;
    }

    if (length > 0ULL) {
        std::vector<ByteRange> next_ranges = entry.hydrated_ranges;
        next_ranges.push_back(ByteRange{offset, length});
        coalesce_ranges(next_ranges);
        if (next_ranges.size() > kMaxTrackedRanges) {
            out_err = "Tracked hydrated range limit exceeded";
            return false;
        }
        entry.hydrated_ranges = std::move(next_ranges);

        uint64_t total = 0ULL;
        for (const auto& r : entry.hydrated_ranges) {
            total += r.length;
        }
        entry.info.bytes_hydrated = total;
        entry.info.hydrated_range_count = static_cast<uint32_t>(entry.hydrated_ranges.size());
        if (total == entry.info.file_size_bytes) {
            entry.info.state = StubState::kHydrated;
        } else if (total > 0ULL) {
            entry.info.state = StubState::kHydrating;
        } else {
            entry.info.state = StubState::kStubReady;
        }
    }

    out_info = entry.info;
    return true;
}

bool VirtualFileRegistry::compute_missing_ranges(
    const std::string& stub_id,
    uint64_t offset,
    uint64_t length,
    std::vector<ByteRange>& out_missing,
    std::string& out_err
) const {
    out_missing.clear();
    if (!is_valid_stub_id(stub_id)) {
        out_err = "Invalid stub_id";
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = entries_.find(stub_id);
    if (it == entries_.end()) {
        out_err = "Unknown virtual file stub_id";
        return false;
    }

    const Entry& entry = it->second;
    if (offset > entry.info.file_size_bytes || length > entry.info.file_size_bytes - offset) {
        out_err = "Requested byte range out of file bounds";
        return false;
    }
    if (length == 0ULL) {
        return true;
    }

    uint64_t cursor = offset;
    const uint64_t end = offset + length;

    for (const auto& r : entry.hydrated_ranges) {
        const uint64_t r_end = r.offset + r.length;
        if (r_end <= cursor) {
            continue;
        }
        if (r.offset >= end) {
            break;
        }
        if (r.offset > cursor) {
            out_missing.push_back(ByteRange{cursor, r.offset - cursor});
        }
        const uint64_t clamped_end = std::min(r_end, end);
        if (clamped_end > cursor) {
            cursor = clamped_end;
        }
        if (cursor >= end) {
            break;
        }
    }

    if (cursor < end) {
        out_missing.push_back(ByteRange{cursor, end - cursor});
    }
    return true;
}

bool VirtualFileRegistry::remove_stub(const std::string& stub_id, bool dry_run) {
    if (!is_valid_stub_id(stub_id)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = entries_.find(stub_id);
    if (it == entries_.end()) {
        return false;
    }
    if (backend_) {
        backend_->remove_stub(stub_id, it->second.info.virtual_path, dry_run);
    }
    entries_.erase(it);
    return true;
}

void VirtualFileRegistry::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (backend_) {
        for (const auto& kv : entries_) {
            backend_->remove_stub(kv.first, kv.second.info.virtual_path, kv.second.info.dry_run);
        }
    }
    entries_.clear();
}

std::vector<VirtualFileStubInfo> VirtualFileRegistry::list() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<VirtualFileStubInfo> out;
    out.reserve(entries_.size());
    for (const auto& kv : entries_) {
        out.push_back(kv.second.info);
    }
    std::sort(out.begin(), out.end(), [](const VirtualFileStubInfo& a, const VirtualFileStubInfo& b) {
        return a.stub_id < b.stub_id;
    });
    return out;
}

bool VirtualFileRegistry::find(const std::string& stub_id, VirtualFileStubInfo& out_info) const {
    if (!is_valid_stub_id(stub_id)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = entries_.find(stub_id);
    if (it == entries_.end()) {
        return false;
    }
    out_info = it->second.info;
    return true;
}

VirtualFsCapabilities VirtualFileRegistry::probe_capabilities() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!backend_) {
        VirtualFsCapabilities caps{};
        caps.platform = "unknown";
        caps.backend = "none";
        return caps;
    }
    return backend_->probe_capabilities();
}

}  // namespace hive::transfer
