#include "platform_tiler.hpp"

#include <cstdlib>

namespace hive::layout::detail {

namespace {

class LinuxPlatformTiler final : public PlatformTilerBackend {
public:
    TilerCapabilities probe_capabilities() const override {
        const bool hyprland_detected = std::getenv("HYPRLAND_INSTANCE_SIGNATURE") != nullptr;
        TilerCapabilities caps{};
        caps.platform = "linux";
        caps.backend = "linux-stub-phase5";
        caps.sip_safe = true;
        caps.snap_native_windows = false;
        caps.instant_virtual_workspaces = true;
        caps.supports_active_border_overlay = true;
        caps.accessibility_trusted = hyprland_detected;
        caps.notes = hyprland_detected
            ? "HYPRLAND_INSTANCE_SIGNATURE detected; hyprctl IPC integration lands in M5.1"
            : "Linux stub tiler; hyprctl/Wayland integration lands in M5.1";
        return caps;
    }

    bool apply_plan(
        const LayoutApplyPlan& plan,
        bool dry_run,
        size_t& out_applied_count,
        std::string& out_err
    ) override {
        (void)dry_run;
        (void)out_err;
        out_applied_count = plan.placements.size();
        return true;
    }
};

}  // namespace

std::unique_ptr<PlatformTilerBackend> create_platform_tiler_backend() {
    return std::make_unique<LinuxPlatformTiler>();
}

}  // namespace hive::layout::detail
