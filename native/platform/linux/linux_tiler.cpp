#include "platform_tiler.hpp"
#include "hyprland_ipc.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace hive::layout::detail {

namespace {

std::string sanitize_window_selector(std::string_view raw) {
    std::string out;
    out.reserve(std::min<size_t>(raw.size(), 64U));
    for (char ch : raw) {
        if (out.size() >= 64U) {
            break;
        }
        const unsigned char uch = static_cast<unsigned char>(ch);
        const bool ok = (uch >= 'A' && uch <= 'Z')
            || (uch >= 'a' && uch <= 'z')
            || (uch >= '0' && uch <= '9')
            || ch == '.' || ch == '_' || ch == '-' || ch == ':';
        if (ok) {
            out.push_back(ch);
        }
    }
    return out;
}

class LinuxPlatformTiler final : public PlatformTilerBackend {
public:
    TilerCapabilities probe_capabilities() const override {
        const auto session = hive::linux_native::HyprlandIpcClient::detect_session();
        const auto hw = hive::linux_native::probe_linux_hardware_capabilities();

        TilerCapabilities caps{};
        caps.platform = "linux";
        caps.sip_safe = true;
        caps.snap_native_windows = false;  // Never run a duplicate WM when Hyprland is active.
        caps.instant_virtual_workspaces = true;
        caps.supports_active_border_overlay = true;

        if (session.socket_available) {
            caps.backend = "hyprland-ipc";
            caps.accessibility_trusted = true;
            caps.notes = "Hyprland AF_UNIX IPC active; delegating native window tiling to Hyprland";
        } else if (hw.wayland_session) {
            caps.backend = "linux-wayland-fallback";
            caps.accessibility_trusted = false;
            caps.notes = "Wayland session detected without live Hyprland socket";
        } else {
            caps.backend = "linux-headless";
            caps.accessibility_trusted = false;
            caps.notes = "Headless Linux fallback (no active Hyprland socket)";
        }
        return caps;
    }

    bool apply_plan(
        const LayoutApplyPlan& plan,
        bool dry_run,
        size_t& out_applied_count,
        std::string& out_err
    ) override {
        out_err.clear();
        if (dry_run) {
            out_applied_count = plan.placements.size();
            return true;
        }

        const auto session = hive::linux_native::HyprlandIpcClient::detect_session();
        if (!session.socket_available) {
            out_applied_count = plan.placements.size();
            return true;
        }

        std::vector<std::string> cmds;
        int32_t active_ws = 0;
        for (const auto& p : plan.placements) {
            if (p.focused && p.workspace_id >= 1 && p.workspace_id <= 64) {
                active_ws = p.workspace_id;
                break;
            }
            if (active_ws == 0 && p.workspace_id >= 1 && p.workspace_id <= 64) {
                active_ws = p.workspace_id;
            }
        }
        if (active_ws > 0) {
            const std::string ws_cmd = hive::linux_native::build_workspace_dispatch_command(
                static_cast<uint32_t>(active_ws)
            );
            if (!ws_cmd.empty()) {
                cmds.push_back(ws_cmd);
            }
        }

        // Only position foreign proxy windows; native Linux windows are tiled by Hyprland itself.
        for (const auto& p : plan.placements) {
            if (!p.is_proxy) {
                continue;
            }
            const std::string selector = sanitize_window_selector(p.window_id);
            const uint32_t w = p.target_rect.width > 0U
                ? static_cast<uint32_t>(p.target_rect.width)
                : 0U;
            const uint32_t h = p.target_rect.height > 0U
                ? static_cast<uint32_t>(p.target_rect.height)
                : 0U;
            if (selector.empty() || w == 0U || h == 0U) {
                continue;
            }
            const int32_t x = static_cast<int32_t>(p.target_rect.x);
            const int32_t y = static_cast<int32_t>(p.target_rect.y);
            cmds.push_back(
                "dispatch movewindowpixel exact " + std::to_string(x) + " " + std::to_string(y)
                + ",title:^" + selector + "$"
            );
            cmds.push_back(
                "dispatch resizewindowpixel exact " + std::to_string(w) + " " + std::to_string(h)
                + ",title:^" + selector + "$"
            );
        }

        if (!cmds.empty()) {
            std::string batch;
            if (!hive::linux_native::build_batch_command(cmds, batch, out_err)) {
                out_applied_count = 0U;
                return false;
            }
            std::string resp;
            if (!hive::linux_native::HyprlandIpcClient::send_command(
                    session.command_socket_path,
                    batch,
                    resp,
                    out_err
                )) {
                out_applied_count = 0U;
                return false;
            }
        }

        out_applied_count = plan.placements.size();
        return true;
    }
};

}  // namespace

std::unique_ptr<PlatformTilerBackend> create_platform_tiler_backend() {
    return std::make_unique<LinuxPlatformTiler>();
}

}  // namespace hive::layout::detail
