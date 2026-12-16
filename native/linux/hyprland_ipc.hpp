#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace hive::linux_native {

inline constexpr size_t kMaxHyprSignatureLen = 128U;
inline constexpr size_t kMaxHyprOutputNameLen = 64U;
inline constexpr size_t kMaxHyprCommandBytes = 16384U;
inline constexpr size_t kMaxHyprResponseBytes = 1024U * 1024U;
inline constexpr int kDefaultHyprTimeoutMs = 1000;

struct HyprlandEvent {
    std::string name;
    std::string data;
};

struct HyprlandSessionInfo {
    bool detected = false;
    bool socket_available = false;
    bool event_socket_available = false;
    std::string signature;
    std::string command_socket_path;
    std::string event_socket_path;
    std::string wayland_display;
    std::string xdg_runtime_dir;
};

struct LinuxHardwareCapabilities {
    std::string platform;
    bool wayland_session = false;
    bool hyprland_active = false;
    bool aquamarine_headless_ready = false;
    std::string capture_backend;
    std::string encoder_backend;
    std::string decoder_backend;
    std::string audio_backend;
    std::string input_backend;
    bool dri_render_node = false;
    bool nvidia_device = false;
    bool pipewire_socket = false;
    bool uinput_writable = false;
    bool libei_ready = false;
    bool fuse_device = false;
    std::string notes;
};

bool is_valid_hyprland_signature(std::string_view sig);
bool is_valid_hyprland_output_name(std::string_view name);
bool is_safe_single_hypr_command(std::string_view cmd);

bool build_batch_command(
    const std::vector<std::string>& commands,
    std::string& out_batch,
    std::string& out_err
);

std::string build_headless_create_command(std::string_view output_name);
std::string build_headless_remove_command(std::string_view output_name);
std::string build_monitor_rule_command(
    std::string_view output_name,
    uint32_t width,
    uint32_t height,
    uint32_t refresh_hz,
    uint32_t dpi_scale_milli
);
std::string build_workspace_dispatch_command(uint32_t workspace_id);
bool build_proxy_window_geometry_batch(
    std::string_view window_selector,
    int32_t x,
    int32_t y,
    uint32_t width,
    uint32_t height,
    std::string& out_batch,
    std::string& out_err
);

bool parse_hyprland_event_line(std::string_view line, HyprlandEvent& out);

class HyprlandIpcClient {
public:
    static HyprlandSessionInfo detect_session();
    static HyprlandSessionInfo probe_custom_sockets(
        std::string_view signature,
        std::string_view command_sock,
        std::string_view event_sock
    );
    static bool send_command(
        const std::string& socket_path,
        std::string_view command,
        std::string& out_response,
        std::string& out_err,
        int timeout_ms = kDefaultHyprTimeoutMs
    );
    static bool read_events(
        const std::string& event_socket_path,
        std::vector<HyprlandEvent>& out_events,
        size_t max_events,
        int timeout_ms,
        std::string& out_err
    );
};

LinuxHardwareCapabilities probe_linux_hardware_capabilities();

}  // namespace hive::linux_native
