#pragma once

#include <cstdint>
#include <memory>
#include <string>

namespace hive::transfer {

struct VirtualFileStubSpec;

struct VirtualFsCapabilities {
    std::string platform;
    std::string backend;
    bool provider_available = false;
    bool sip_safe = true;
    bool kernel_intact = true;
    bool supports_on_demand_hydration = true;
    std::string notes;
};

namespace detail {

class VirtualFsBackend {
public:
    virtual ~VirtualFsBackend() = default;

    virtual VirtualFsCapabilities probe_capabilities() const = 0;

    virtual bool materialize_stub(
        const VirtualFileStubSpec& spec,
        std::string& out_virtual_path,
        std::string& out_err
    ) = 0;

    virtual bool remove_stub(
        const std::string& stub_id,
        const std::string& virtual_path,
        bool dry_run
    ) = 0;
};

std::unique_ptr<VirtualFsBackend> create_virtual_fs_backend();

}  // namespace detail
}  // namespace hive::transfer
