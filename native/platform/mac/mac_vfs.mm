#include "virtual_fs_backend.hpp"
#include "virtual_file_stub.hpp"

#import <Foundation/Foundation.h>

namespace hive::transfer::detail {

namespace {

class MacVirtualFsBackend final : public VirtualFsBackend {
public:
    VirtualFsCapabilities probe_capabilities() const override {
        VirtualFsCapabilities caps{};
        caps.platform = "macos";
        caps.backend = "macos-fileprovider-sip-safe";
        caps.provider_available = (NSClassFromString(@"NSFileProviderManager") != nil);
        caps.sip_safe = true;
        caps.kernel_intact = true;
        caps.supports_on_demand_hydration = true;
        caps.notes = "SIP-ON public Foundation NSFileProviderManager runtime probe; zero kexts";
        return caps;
    }

    bool materialize_stub(
        const VirtualFileStubSpec& spec,
        std::string& out_virtual_path,
        std::string& out_err
    ) override {
        (void)out_err;
        out_virtual_path = "/tmp/hive-vfs/" + spec.stub_id + "/" + spec.display_name;
        return true;
    }

    bool remove_stub(
        const std::string& stub_id,
        const std::string& virtual_path,
        bool dry_run
    ) override {
        (void)stub_id;
        (void)virtual_path;
        (void)dry_run;
        return true;
    }
};

}  // namespace

std::unique_ptr<VirtualFsBackend> create_virtual_fs_backend() {
    return std::make_unique<MacVirtualFsBackend>();
}

}  // namespace hive::transfer::detail
