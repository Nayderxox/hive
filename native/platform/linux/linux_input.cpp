#include "input_capture.hpp"
#include "hyprland_ipc.hpp"

#include <string>

namespace hive::input {

namespace {

std::string extract_json_string_field(const std::string& json, const char* key) {
    const std::string needle = std::string("\"") + key + "\"";
    const size_t key_pos = json.find(needle);
    if (key_pos == std::string::npos) {
        return "";
    }
    const size_t colon_pos = json.find(':', key_pos + needle.size());
    if (colon_pos == std::string::npos) {
        return "";
    }
    const size_t open_quote = json.find('"', colon_pos + 1U);
    if (open_quote == std::string::npos) {
        return "";
    }
    std::string out;
    for (size_t i = open_quote + 1U; i < json.size(); ++i) {
        const char ch = json[i];
        if (ch == '\\' && i + 1U < json.size()) {
            out.push_back(json[++i]);
        } else if (ch == '"') {
            return out;
        } else {
            out.push_back(ch);
        }
    }
    return "";
}

}  // namespace

GameGuardStatus probe_platform_game_guard() {
    const auto hw = hive::linux_native::probe_linux_hardware_capabilities();
    const auto session = hive::linux_native::HyprlandIpcClient::detect_session();

    GameGuardStatus st;
    st.platform = hw.platform.empty() ? "linux" : hw.platform;
    st.accessibility_granted = true;
    st.game_guard_suspended = false;
    st.reason = "none";

    if (session.socket_available) {
        std::string resp;
        std::string err;
        if (hive::linux_native::HyprlandIpcClient::send_command(
                session.command_socket_path,
                "j/activewindow",
                resp,
                err,
                150
            )) {
            const std::string win_class = extract_json_string_field(resp, "class");
            if (!win_class.empty() && is_protected_game_process(win_class)) {
                st.game_guard_suspended = true;
                st.foreground_process = win_class;
                st.reason = "protected_game_foreground";
            }
        }
    }
    return st;
}

struct PlatformInputCapture::Impl {};

PlatformInputCapture::PlatformInputCapture() : impl_(std::make_unique<Impl>()) {}

PlatformInputCapture::~PlatformInputCapture() = default;

bool PlatformInputCapture::start(bool /*swap_cmd_ctrl*/, EventCallback /*cb*/) {
    return false;
}

void PlatformInputCapture::stop() {}

bool PlatformInputCapture::is_running() const {
    return false;
}

void PlatformInputCapture::set_swap_cmd_ctrl(bool /*enabled*/) {}

void PlatformInputCapture::set_suppress_local(bool /*suppress*/) {}

void PlatformInputCapture::set_edge_dwell_ms(uint32_t /*dwell_ms*/) {}

void PlatformInputCapture::set_edge_callback(EdgeCallback /*cb*/) {}

void PlatformInputCapture::set_escape_callback(EscapeCallback /*cb*/) {}

}  // namespace hive::input
