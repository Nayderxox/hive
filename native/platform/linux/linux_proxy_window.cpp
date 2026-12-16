#include "proxy_window.hpp"
#include "hyprland_ipc.hpp"

#include <cstdlib>
#include <memory>
#include <string>
#include <string_view>

namespace hive::proxy::detail {

namespace {

constexpr uint64_t kLinuxDryRunBaseHandle = 0x4C500001ULL;

bool is_env_set(const char* name) {
    const char* val = std::getenv(name);
    return val != nullptr && val[0] != '\0';
}

class LinuxProxyWindowBackend final : public ProxyWindowBackend {
public:
    ProxyWindowCapabilities probe_capabilities() const override {
        ProxyWindowCapabilities caps;
        caps.platform = "Linux";
        caps.chroma444_shader_ready = true;
        caps.sip_safe = true;
        caps.max_proxy_windows = kMaxProxyWindows;

        const auto session = hive::linux_native::HyprlandIpcClient::detect_session();
        const bool has_wayland = is_env_set("WAYLAND_DISPLAY");
        const bool has_hypr = session.socket_available || is_env_set("HYPRLAND_INSTANCE_SIGNATURE");
        if (session.socket_available) {
            caps.backend = "hyprland-wayland-proxy";
            caps.gpu_compositor_available = true;
            caps.notes = "Live Hyprland Wayland compositor socket detected";
        } else if (has_wayland || has_hypr) {
            caps.backend = "wayland-proxy";
            caps.gpu_compositor_available = true;
            caps.notes = "Wayland/Hyprland compositor session detected";
        } else {
            caps.backend = "wayland-stub";
            caps.gpu_compositor_available = false;
            caps.notes = "WAYLAND_DISPLAY/HYPRLAND_INSTANCE_SIGNATURE not set";
        }
        return caps;
    }

    bool create_window(
        const ProxyWindowSpec& spec,
        uint64_t& out_handle_id,
        std::string& out_backend,
        std::string& out_err
    ) override {
        if (spec.dry_run) {
            out_handle_id = kLinuxDryRunBaseHandle + dry_run_seq_++;
            out_backend = "wayland-proxy-dryrun";
            return true;
        }

        if (!is_env_set("WAYLAND_DISPLAY") && !is_env_set("HYPRLAND_INSTANCE_SIGNATURE")) {
            out_err = "No active Wayland/Hyprland compositor session";
            return false;
        }
        out_err = "Live Wayland borderless proxy surface not yet implemented";
        return false;
    }

    bool update_window(
        const ProxyWindowUpdate& upd,
        uint64_t native_handle_id,
        std::string& out_err
    ) override {
        (void)upd;
        (void)native_handle_id;
        (void)out_err;
        return true;
    }

    void destroy_window(std::string_view window_id, uint64_t native_handle_id) override {
        (void)window_id;
        (void)native_handle_id;
    }

private:
    uint64_t dry_run_seq_ = 0;
};

}  // namespace

std::unique_ptr<ProxyWindowBackend> create_platform_proxy_window_backend() {
    return std::make_unique<LinuxProxyWindowBackend>();
}

}  // namespace hive::proxy::detail
