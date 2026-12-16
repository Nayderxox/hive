#include "virtual_file_stub.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        std::exit(1);
    }
}

void test_validation_and_sparse_10gib_stub() {
    require(hive::transfer::is_valid_stub_id("stub-01_abc-9"), "valid stub id");
    require(!hive::transfer::is_valid_stub_id("stub-01:bad"), "reject colon in stub id");
    require(!hive::transfer::is_valid_stub_id("../bad"), "reject traversal in stub id");
    require(!hive::transfer::is_valid_safe_filename("../secret"), "reject traversal filename");
    require(!hive::transfer::is_valid_safe_filename("dir/file.txt"), "reject slash filename");
    require(!hive::transfer::is_valid_safe_filename("dir\\file.txt"), "reject backslash filename");
    require(!hive::transfer::is_valid_safe_filename("file:ads.txt"), "reject NTFS colon filename");
    require(!hive::transfer::is_valid_safe_filename(std::string_view("a\0b", 3)), "reject NUL byte filename");
    require(!hive::transfer::is_valid_safe_filename("CON"), "reject Windows CON");
    require(!hive::transfer::is_valid_safe_filename("nul.txt"), "reject Windows nul.txt");
    require(!hive::transfer::is_valid_safe_filename("COM1"), "reject Windows COM1");
    require(!hive::transfer::is_valid_safe_filename("lpt9.log"), "reject Windows lpt9.log");
    require(hive::transfer::is_valid_safe_filename("archive_2026.tar.gz"), "accept normal filename");

    hive::transfer::VirtualFileRegistry reg;
    const auto caps = reg.probe_capabilities();
    require(caps.sip_safe, "sip_safe must be true");
    require(caps.kernel_intact, "kernel_intact must be true");
    require(!caps.platform.empty(), "platform non-empty");
    require(!caps.backend.empty(), "backend non-empty");

    hive::transfer::VirtualFileStubSpec bad_size{};
    bad_size.stub_id = "stub-too-big";
    bad_size.owner_node_id = "0123456789abcdef";
    bad_size.display_name = "huge.bin";
    bad_size.file_size_bytes = hive::transfer::kMaxVirtualFileBytes + 1ULL;
    bad_size.dry_run = true;

    hive::transfer::VirtualFileStubInfo info{};
    std::string err;
    require(!reg.register_stub(bad_size, info, err), "reject >64 GiB stub");

    hive::transfer::VirtualFileStubSpec spec{};
    spec.stub_id = "stub-10gib";
    spec.owner_node_id = "0123456789abcdef";
    spec.display_name = "dataset_10g.parquet";
    spec.file_size_bytes = 10ULL * 1024ULL * 1024ULL * 1024ULL;
    spec.chunk_size_bytes = hive::transfer::kDefaultChunkBytes;
    spec.mime_type = "application/octet-stream";
    spec.dry_run = true;

    require(reg.register_stub(spec, info, err), "register 10 GiB sparse stub");
    require(info.bytes_hydrated == 0ULL, "0 bytes hydrated initially");
    require(info.state == hive::transfer::StubState::kStubReady, "initial state kStubReady");
    require(info.hydrated_range_count == 0U, "0 hydrated ranges initially");
    require(!info.virtual_path.empty(), "virtual_path populated");

    const auto listed = reg.list();
    require(listed.size() == 1U, "list contains 1 stub");
    require(reg.remove_stub("stub-10gib", true), "remove_stub succeeds");
    require(reg.list().empty(), "list empty after removal");
}

void test_out_of_order_hydration_and_overflow_guards() {
    hive::transfer::VirtualFileRegistry reg;
    hive::transfer::VirtualFileStubSpec spec{};
    spec.stub_id = "stub-sparse";
    spec.owner_node_id = "fedcba9876543210";
    spec.display_name = "video.mkv";
    spec.file_size_bytes = 16384ULL;
    spec.chunk_size_bytes = 4096U;
    spec.dry_run = true;

    hive::transfer::VirtualFileStubInfo info{};
    std::string err;
    require(reg.register_stub(spec, info, err), "register 16 KiB stub");

    require(reg.record_range_hydrated("stub-sparse", 0ULL, 4096ULL, info, err), "hydrate [0..4096)");
    require(info.state == hive::transfer::StubState::kHydrating, "state transitions to kHydrating");
    require(info.bytes_hydrated == 4096ULL, "bytes_hydrated == 4096");
    require(info.hydrated_range_count == 1U, "1 range");

    require(reg.record_range_hydrated("stub-sparse", 8192ULL, 4096ULL, info, err), "hydrate [8192..12288)");
    require(info.bytes_hydrated == 8192ULL, "bytes_hydrated == 8192");
    require(info.hydrated_range_count == 2U, "2 disjoint ranges");

    std::vector<hive::transfer::ByteRange> missing;
    require(reg.compute_missing_ranges("stub-sparse", 0ULL, 12288ULL, missing, err), "compute missing [0..12288)");
    require(missing.size() == 1U, "exact 1 missing gap");
    require(missing[0].offset == 4096ULL && missing[0].length == 4096ULL, "gap is [4096..8192)");

    // Overlapping + adjacent merge across [4096..8192)
    require(reg.record_range_hydrated("stub-sparse", 2048ULL, 7000ULL, info, err), "overlapping merge");
    require(info.hydrated_range_count == 1U, "coalesced into 1 range [0..12288)");
    require(info.bytes_hydrated == 12288ULL, "bytes_hydrated == 12288");
    require(info.state == hive::transfer::StubState::kHydrating, "still kHydrating");

    // Overflow guard on uint64_t offset + length
    const uint64_t max_u64 = std::numeric_limits<uint64_t>::max();
    require(!reg.record_range_hydrated("stub-sparse", max_u64 - 10ULL, 100ULL, info, err), "reject uint64 overflow on record");
    require(!reg.compute_missing_ranges("stub-sparse", max_u64 - 10ULL, 100ULL, missing, err), "reject uint64 overflow on missing");

    // Hydrate tail [12288..16384) -> kHydrated
    require(reg.record_range_hydrated("stub-sparse", 12288ULL, 4096ULL, info, err), "hydrate tail");
    require(info.bytes_hydrated == 16384ULL, "full 16384 bytes hydrated");
    require(info.state == hive::transfer::StubState::kHydrated, "state transitions to kHydrated");

    require(reg.compute_missing_ranges("stub-sparse", 0ULL, 16384ULL, missing, err), "missing on hydrated");
    require(missing.empty(), "no missing ranges left");

    reg.clear();
    require(!reg.find("stub-sparse", info), "clear removes all stubs");
}

}  // namespace

int main() {
    test_validation_and_sparse_10gib_stub();
    test_out_of_order_hydration_and_overflow_guards();
    std::cout << "hive_transfer_tests: ALL PASSED\n";
    return 0;
}
