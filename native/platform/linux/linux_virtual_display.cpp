#include "virtual_display.hpp"

#include <cstdlib>
#include <memory>
#include <string>
#include <string_view>

namespace hive::proxy::detail {

namespace {

constexpr uint32_t kDryRunBaseDisplayId = 0x48560001U;

class LinuxVirtualDisplayBackend final : public VirtualDisplayBackend {
public:
    VirtualDisplayCapabilities probe_capabilities() const override {
        VirtualDisplayCapabilities caps;
        caps.platform = "Linux";
        caps.sip_safe = true;
        caps.max_virtual_displays = kMaxVirtualDisplays;

        const char* hypr = std::getenv("HYPRLAND_INSTANCE_SIGNATURE");
        if (hypr != nullptr && hypr[0] != '\0') {
            caps.backend = "hyprland-headless";
            caps.supported = true;
            caps.notes = "HYPRLAND_INSTANCE_SIGNATURE detected for headless output creation";
        } else {
            caps.backend = "wayland-stub";
            caps.supported = false;
            caps.notes = "Headless Wayland/Hyprland compositor signature not present";
        }
        return caps;
    }

    bool create_display(
        const VirtualDisplaySpec& spec,
        const ComputedDisplayMode& mode,
        uint32_t& out_os_display_id,
        std::string& out_backend,
        std::string& out_err
    ) override {
        (void)mode;
        if (spec.dry_run) {
            out_os_display_id = kDryRunBaseDisplayId + dry_run_seq_++;
            out_backend = "linux-vdisplay-dryrun";
            return true;
        }

        const char* hypr = std::getenv("HYPRLAND_INSTANCE_SIGNATURE");
        if (hypr == nullptr || hypr[0] == '\0') {
            out_err = "Live Linux virtual display requires active Hyprland headless compositor";
            return false;
        }
        out_err = "Live Hyprland headless output creation not yet implemented in M3.1";
        return false;
    }

    void destroy_display(std::string_view display_key, uint32_t os_display_id) override {
        (void)display_key;
        (void)os_display_id;
    }

private:
    uint32_t dry_run_seq_ = 0;
};

}  // namespace

std::unique_ptr<VirtualDisplayBackend> create_platform_virtual_display_backend() {
    return std::make_unique<LinuxVirtualDisplayBackend>();
}

}  // namespace hive::proxy::detail
