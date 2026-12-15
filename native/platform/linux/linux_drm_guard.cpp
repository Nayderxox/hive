#include "drm_guard.hpp"

#include <cstdlib>

namespace hive::proxy::detail {

namespace {

bool has_non_empty_env(const char* name) {
    const char* val = std::getenv(name);
    return val != nullptr && val[0] != '\0';
}

}  // namespace

DrmPlatformProbe probe_platform_drm_and_popup(uint32_t app_pid, bool dry_run) {
    (void)app_pid;
    DrmPlatformProbe probe{};
    probe.platform = "Linux";
    const bool wayland_active =
        has_non_empty_env("WAYLAND_DISPLAY") || has_non_empty_env("HYPRLAND_INSTANCE_SIGNATURE");
    probe.popup_hook_backend = wayland_active ? "wayland-xdg-popup" : "wayland-stub";
    probe.popup_hook_ready = dry_run || wayland_active;
    probe.display_affinity_protected = false;
    return probe;
}

}  // namespace hive::proxy::detail
