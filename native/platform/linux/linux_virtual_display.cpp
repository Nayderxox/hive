#include "virtual_display.hpp"
#include "hyprland_ipc.hpp"

#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace hive::proxy::detail {

namespace {

constexpr uint32_t kDryRunBaseDisplayId = 0x48560001U;

std::string build_sanitized_output_name(std::string_view display_key) {
    std::string out = "HIVE-VD-";
    for (char ch : display_key) {
        if (out.size() >= hive::linux_native::kMaxHyprOutputNameLen) {
            break;
        }
        const unsigned char uch = static_cast<unsigned char>(ch);
        const bool ok = (uch >= 'A' && uch <= 'Z')
            || (uch >= 'a' && uch <= 'z')
            || (uch >= '0' && uch <= '9')
            || ch == '.' || ch == '_' || ch == '-';
        out.push_back(ok ? ch : '-');
    }
    if (out.size() == 8U) {
        out.append("0");
    }
    return out;
}

class LinuxVirtualDisplayBackend final : public VirtualDisplayBackend {
public:
    VirtualDisplayCapabilities probe_capabilities() const override {
        const auto session = hive::linux_native::HyprlandIpcClient::detect_session();

        VirtualDisplayCapabilities caps;
        caps.platform = "Linux";
        caps.sip_safe = true;
        caps.max_virtual_displays = kMaxVirtualDisplays;
        caps.backend = "hyprland-aquamarine-headless";
        caps.supported = session.socket_available;
        caps.notes = session.socket_available
            ? "Hyprland Aquamarine headless virtual display IPC ready"
            : "Hyprland .socket.sock not active; Aquamarine headless creation unavailable";
        return caps;
    }

    bool create_display(
        const VirtualDisplaySpec& spec,
        const ComputedDisplayMode& mode,
        uint32_t& out_os_display_id,
        std::string& out_backend,
        std::string& out_err
    ) override {
        if (spec.dry_run) {
            out_os_display_id = kDryRunBaseDisplayId + dry_run_seq_++;
            out_backend = "linux-vdisplay-dryrun";
            return true;
        }

        const auto session = hive::linux_native::HyprlandIpcClient::detect_session();
        if (!session.socket_available) {
            out_err = "Live Linux virtual display requires active Hyprland .socket.sock";
            return false;
        }

        const std::string output_name = build_sanitized_output_name(spec.display_key);
        const std::string create_cmd = hive::linux_native::build_headless_create_command(output_name);
        const std::string rule_cmd = hive::linux_native::build_monitor_rule_command(
            output_name,
            mode.pixel_width,
            mode.pixel_height,
            mode.refresh_hz,
            mode.dpi_scale_milli
        );
        if (create_cmd.empty() || rule_cmd.empty()) {
            out_err = "Invalid Hyprland headless display parameters";
            return false;
        }

        std::string batch;
        if (!hive::linux_native::build_batch_command({create_cmd, rule_cmd}, batch, out_err)) {
            return false;
        }

        std::string resp;
        if (!hive::linux_native::HyprlandIpcClient::send_command(
                session.command_socket_path,
                batch,
                resp,
                out_err
            )) {
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(mu_);
            out_os_display_id = kDryRunBaseDisplayId + live_seq_++;
            live_outputs_[spec.display_key] = output_name;
        }
        out_backend = "hyprland-aquamarine-headless";
        return true;
    }

    void destroy_display(std::string_view display_key, uint32_t os_display_id) override {
        (void)os_display_id;
        std::string output_name;
        {
            std::lock_guard<std::mutex> lock(mu_);
            const auto it = live_outputs_.find(std::string(display_key));
            if (it == live_outputs_.end()) {
                return;
            }
            output_name = it->second;
            live_outputs_.erase(it);
        }

        const auto session = hive::linux_native::HyprlandIpcClient::detect_session();
        if (!session.socket_available) {
            return;
        }
        const std::string remove_cmd = hive::linux_native::build_headless_remove_command(output_name);
        if (remove_cmd.empty()) {
            return;
        }
        std::string resp;
        std::string err;
        (void)hive::linux_native::HyprlandIpcClient::send_command(
            session.command_socket_path,
            remove_cmd,
            resp,
            err
        );
    }

private:
    std::mutex mu_;
    uint32_t dry_run_seq_ = 0;
    uint32_t live_seq_ = 1000;
    std::unordered_map<std::string, std::string> live_outputs_;
};

}  // namespace

std::unique_ptr<VirtualDisplayBackend> create_platform_virtual_display_backend() {
    return std::make_unique<LinuxVirtualDisplayBackend>();
}

}  // namespace hive::proxy::detail
