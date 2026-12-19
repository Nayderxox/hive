#include "android_viewport.hpp"
#include "apple_usbmux.hpp"
#include "audio_pipeline.hpp"
#include "bezier_curve.hpp"
#include "dirty_tile_snap.hpp"
#include "drm_guard.hpp"
#include "hive_conf.hpp"
#include "hmac_sha256.hpp"
#include "hyprland_ipc.hpp"
#include "input_capture.hpp"
#include "input_event.hpp"
#include "input_sink.hpp"
#include "ipc_frame.hpp"
#include "layout_engine.hpp"
#include "nal_format.hpp"
#include "platform_tiler.hpp"
#include "popup_tree.hpp"
#include "proxy_window.hpp"
#include "qoi_codec.hpp"
#include "teleport_state.hpp"
#include "udp_input_channel.hpp"
#include "udp_media_channel.hpp"
#include "unix_ipc_client.hpp"
#include "video_pipeline.hpp"
#include "virtual_display.hpp"
#include "virtual_file_stub.hpp"

#include <array>
#include <atomic>
#include <cctype>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <locale>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#else
#include <cerrno>
#include <poll.h>
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#endif
#endif

namespace {

constexpr std::string_view kAuthDomain = "HIVE-IPC-AUTH-V1";

struct SessionKeyStore {
    bool has_key = false;
    std::string session_id;
    std::array<uint8_t, 32> media_key{};
    std::array<uint8_t, 32> input_key{};

    ~SessionKeyStore() {
        clear();
    }

    void set(std::string new_session_id, const uint8_t new_media_key[32], const uint8_t new_input_key[32]) {
        clear();
        session_id = std::move(new_session_id);
        std::memcpy(media_key.data(), new_media_key, 32U);
        std::memcpy(input_key.data(), new_input_key, 32U);
        has_key = true;
    }

    void clear() {
        hive::ipc::secure_zero(media_key.data(), media_key.size());
        hive::ipc::secure_zero(input_key.data(), input_key.size());
        if (!session_id.empty()) {
            hive::ipc::secure_zero(session_id.data(), session_id.size());
            session_id.clear();
        }
        has_key = false;
    }
};

std::string escape_json_string(std::string_view input) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(input.size() + 8U);
    for (unsigned char ch : input) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20U) {
                    out += "\\u00";
                    out += kHex[(ch >> 4U) & 0x0FU];
                    out += kHex[ch & 0x0FU];
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return out;
}

size_t find_json_key_colon(std::string_view json, std::string_view key) {
    const std::string pattern = "\"" + std::string(key) + "\"";
    size_t search_from = 0;
    while (search_from < json.size()) {
        const size_t pos = json.find(pattern, search_from);
        if (pos == std::string_view::npos) {
            return std::string_view::npos;
        }
        if (pos > 0 && json[pos - 1] == '\\') {
            search_from = pos + 1;
            continue;
        }
        size_t after = pos + pattern.size();
        while (after < json.size() && (json[after] == ' ' || json[after] == '\t' || json[after] == '\r' || json[after] == '\n')) {
            ++after;
        }
        if (after < json.size() && json[after] == ':') {
            return after;
        }
        search_from = pos + pattern.size();
    }
    return std::string_view::npos;
}

std::string extract_json_string(std::string_view json, std::string_view key) {
    size_t colon = find_json_key_colon(json, key);
    if (colon == std::string_view::npos) {
        return {};
    }
    size_t pos = colon + 1;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) {
        ++pos;
    }
    if (pos >= json.size() || json[pos] != '"') {
        return {};
    }
    ++pos;
    std::string out;
    while (pos < json.size()) {
        const char ch = json[pos++];
        if (ch == '"') {
            return out;
        }
        if (ch == '\\') {
            if (pos >= json.size()) {
                return {};
            }
            const char esc = json[pos++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: out.push_back(esc); break;
            }
        } else {
            out.push_back(ch);
        }
    }
    return {};
}

bool extract_json_bool(std::string_view json, std::string_view key, bool fallback) {
    size_t colon = find_json_key_colon(json, key);
    if (colon == std::string_view::npos) {
        return fallback;
    }
    size_t pos = colon + 1;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) {
        ++pos;
    }
    if (json.substr(pos, 4) == "true") {
        return true;
    }
    if (json.substr(pos, 5) == "false") {
        return false;
    }
    return fallback;
}

uint64_t extract_json_uint64(std::string_view json, std::string_view key, uint64_t fallback) {
    size_t colon = find_json_key_colon(json, key);
    if (colon == std::string_view::npos) {
        return fallback;
    }
    size_t pos = colon + 1;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) {
        ++pos;
    }
    if (pos >= json.size() || !std::isdigit(static_cast<unsigned char>(json[pos]))) {
        return fallback;
    }
    uint64_t val = 0;
    while (pos < json.size() && std::isdigit(static_cast<unsigned char>(json[pos]))) {
        const uint64_t digit = static_cast<uint64_t>(json[pos] - '0');
        if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
            return fallback;
        }
        val = val * 10ULL + digit;
        ++pos;
    }
    return val;
}

int64_t extract_json_int64(std::string_view json, std::string_view key, int64_t fallback) {
    size_t colon = find_json_key_colon(json, key);
    if (colon == std::string_view::npos) {
        return fallback;
    }
    size_t pos = colon + 1;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) {
        ++pos;
    }
    if (pos >= json.size()) {
        return fallback;
    }
    bool negative = false;
    if (json[pos] == '-') {
        negative = true;
        ++pos;
    }
    if (pos >= json.size() || !std::isdigit(static_cast<unsigned char>(json[pos]))) {
        return fallback;
    }
    uint64_t mag = 0;
    const uint64_t limit = negative
        ? static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL
        : static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    while (pos < json.size() && std::isdigit(static_cast<unsigned char>(json[pos]))) {
        const uint64_t digit = static_cast<uint64_t>(json[pos] - '0');
        if (mag > (limit - digit) / 10ULL) {
            return fallback;
        }
        mag = mag * 10ULL + digit;
        ++pos;
    }
    if (!negative) {
        return static_cast<int64_t>(mag);
    }
    if (mag == static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL) {
        return std::numeric_limits<int64_t>::min();
    }
    return -static_cast<int64_t>(mag);
}

double extract_json_double(std::string_view json, std::string_view key, double fallback) {
    size_t colon = find_json_key_colon(json, key);
    if (colon == std::string_view::npos) {
        return fallback;
    }
    size_t pos = colon + 1;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) {
        ++pos;
    }
    if (pos >= json.size()) {
        return fallback;
    }
    const size_t start = pos;
    size_t len = 0;
    while (pos < json.size() && len < 64U) {
        const char ch = json[pos];
        const bool num_char = std::isdigit(static_cast<unsigned char>(ch))
            || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E';
        if (!num_char) {
            break;
        }
        ++pos;
        ++len;
    }
    if (len == 0U || len >= 64U) {
        return fallback;
    }
    const std::string token(json.substr(start, len));
    char* end_ptr = nullptr;
    const double val = std::strtod(token.c_str(), &end_ptr);
    if (end_ptr != token.c_str() + token.size() || !std::isfinite(val)) {
        return fallback;
    }
    return val;
}

std::string format_double_json(double v) {
    std::ostringstream oss;
    oss << std::setprecision(12) << v;
    return oss.str();
}

std::string format_rect_json(const hive::layout::Rect& r) {
    return "{\"x\":" + std::to_string(r.x)
        + ",\"y\":" + std::to_string(r.y)
        + ",\"width\":" + std::to_string(r.width)
        + ",\"height\":" + std::to_string(r.height) + "}";
}

std::string format_active_border_json(const hive::layout::ActiveBorderSpec& b) {
    return "{\"visible\":" + std::string(b.visible ? "true" : "false")
        + ",\"window_id\":\"" + escape_json_string(b.window_id)
        + "\",\"rect\":" + format_rect_json(b.rect)
        + ",\"border_size\":" + std::to_string(b.border_size)
        + ",\"color_rgba\":" + std::to_string(b.color_rgba) + "}";
}

std::string format_placement_json(const hive::layout::WindowPlacement& p) {
    return "{\"window_id\":\"" + escape_json_string(p.window_id)
        + "\",\"owner_node_id\":\"" + escape_json_string(p.owner_node_id)
        + "\",\"monitor_id\":\"" + escape_json_string(p.monitor_id)
        + "\",\"workspace_id\":" + std::to_string(p.workspace_id)
        + ",\"native_handle\":" + std::to_string(p.native_handle)
        + ",\"target_rect\":" + format_rect_json(p.target_rect)
        + ",\"visible\":" + std::string(p.visible ? "true" : "false")
        + ",\"focused\":" + std::string(p.focused ? "true" : "false")
        + ",\"is_proxy\":" + std::string(p.is_proxy ? "true" : "false")
        + ",\"floating\":" + std::string(p.floating ? "true" : "false")
        + ",\"fullscreen\":" + std::string(p.fullscreen ? "true" : "false")
        + ",\"animate\":" + std::string(p.animate ? "true" : "false")
        + ",\"anim_duration_ms\":" + std::to_string(p.anim_duration_ms)
        + ",\"anim_curve\":\"" + escape_json_string(p.anim_curve)
        + "\",\"border_size\":" + std::to_string(p.border_size)
        + ",\"border_color_rgba\":" + std::to_string(p.border_color_rgba) + "}";
}

std::string format_placements_array_json(const std::vector<hive::layout::WindowPlacement>& placements) {
    std::string out = "[";
    for (size_t i = 0; i < placements.size(); ++i) {
        if (i > 0U) {
            out += ",";
        }
        out += format_placement_json(placements[i]);
    }
    out += "]";
    return out;
}

std::string format_vdisplay_json(const hive::proxy::VirtualDisplayInfo& info) {
    return "{\"display_key\":\"" + escape_json_string(info.display_key)
        + "\",\"target_node_id\":\"" + escape_json_string(info.target_node_id)
        + "\",\"os_display_id\":" + std::to_string(info.os_display_id)
        + ",\"pixel_width\":" + std::to_string(info.pixel_width)
        + ",\"pixel_height\":" + std::to_string(info.pixel_height)
        + ",\"logical_width\":" + std::to_string(info.logical_width)
        + ",\"logical_height\":" + std::to_string(info.logical_height)
        + ",\"dpi_scale_milli\":" + std::to_string(info.dpi_scale_milli)
        + ",\"refresh_hz\":" + std::to_string(info.refresh_hz)
        + ",\"hidpi\":" + std::string(info.hidpi ? "true" : "false")
        + ",\"dry_run\":" + std::string(info.dry_run ? "true" : "false")
        + ",\"active\":" + std::string(info.active ? "true" : "false")
        + ",\"backend\":\"" + escape_json_string(info.backend) + "\"}";
}

std::string format_teleport_window_json(const hive::proxy::TeleportWindowRecord& rec) {
    return "{\"window_id\":\"" + escape_json_string(rec.window_id)
        + "\",\"owner_node_id\":\"" + escape_json_string(rec.owner_node_id)
        + "\",\"host_node_id\":\"" + escape_json_string(rec.host_node_id)
        + "\",\"target_display_id\":\"" + escape_json_string(rec.target_display_id)
        + "\",\"vdisplay_key\":\"" + escape_json_string(rec.vdisplay_key)
        + "\",\"app_pid\":" + std::to_string(rec.app_pid)
        + ",\"x\":" + std::to_string(rec.x)
        + ",\"y\":" + std::to_string(rec.y)
        + ",\"width\":" + std::to_string(rec.width)
        + ",\"height\":" + std::to_string(rec.height)
        + ",\"dpi_scale_milli\":" + std::to_string(rec.dpi_scale_milli)
        + ",\"state\":\"" + escape_json_string(hive::proxy::teleport_state_name(rec.state))
        + "\",\"generation\":" + std::to_string(rec.generation)
        + ",\"zero_ms_native\":" + std::string(rec.zero_ms_native ? "true" : "false") + "}";
}

std::string format_proxy_window_json(const hive::proxy::ProxyWindowInfo& info) {
    return "{\"window_id\":\"" + escape_json_string(info.window_id)
        + "\",\"owner_node_id\":\"" + escape_json_string(info.owner_node_id)
        + "\",\"title\":\"" + escape_json_string(info.title)
        + "\",\"native_handle_id\":" + std::to_string(info.native_handle_id)
        + ",\"x\":" + std::to_string(info.x)
        + ",\"y\":" + std::to_string(info.y)
        + ",\"width\":" + std::to_string(info.width)
        + ",\"height\":" + std::to_string(info.height)
        + ",\"dpi_scale_milli\":" + std::to_string(info.dpi_scale_milli)
        + ",\"visible\":" + std::string(info.visible ? "true" : "false")
        + ",\"focused\":" + std::string(info.focused ? "true" : "false")
        + ",\"chroma444_enabled\":" + std::string(info.chroma444_enabled ? "true" : "false")
        + ",\"dry_run\":" + std::string(info.dry_run ? "true" : "false")
        + ",\"backend\":\"" + escape_json_string(info.backend)
        + "\",\"frames_presented\":" + std::to_string(info.frames_presented)
        + ",\"last_pts_us\":" + std::to_string(info.last_pts_us) + "}";
}

std::string format_popup_json(const hive::proxy::PopupWindowInfo& info) {
    return "{\"popup_id\":\"" + escape_json_string(info.popup_id)
        + "\",\"parent_window_id\":\"" + escape_json_string(info.parent_window_id)
        + "\",\"owner_node_id\":\"" + escape_json_string(info.owner_node_id)
        + "\",\"kind\":\"" + escape_json_string(hive::proxy::popup_kind_name(info.kind))
        + "\",\"offset_x\":" + std::to_string(info.offset_x)
        + ",\"offset_y\":" + std::to_string(info.offset_y)
        + ",\"screen_x\":" + std::to_string(info.screen_x)
        + ",\"screen_y\":" + std::to_string(info.screen_y)
        + ",\"width\":" + std::to_string(info.width)
        + ",\"height\":" + std::to_string(info.height)
        + ",\"z_order\":" + std::to_string(info.z_order)
        + ",\"focusable\":" + std::string(info.focusable ? "true" : "false")
        + ",\"visible\":" + std::string(info.visible ? "true" : "false")
        + ",\"generation\":" + std::to_string(info.generation) + "}";
}

std::string format_drm_guard_json(const hive::proxy::DrmGuardResult& res) {
    return "{\"window_id\":\"" + escape_json_string(res.window_id)
        + "\",\"protected_content\":" + std::string(res.protected_content ? "true" : "false")
        + ",\"reason\":\"" + escape_json_string(hive::proxy::drm_reason_name(res.reason))
        + "\",\"action\":\"" + escape_json_string(res.action)
        + "\",\"toast_message\":\"" + escape_json_string(res.toast_message)
        + "\",\"platform\":\"" + escape_json_string(res.platform)
        + "\",\"popup_hook_backend\":\"" + escape_json_string(res.popup_hook_backend)
        + "\",\"popup_hook_ready\":" + std::string(res.popup_hook_ready ? "true" : "false") + "}";
}

void wait_ipc_or_udp(
    uintptr_t ipc_handle,
    uintptr_t input_udp_handle,
    uintptr_t media_udp_handle,
    bool& ipc_ready,
    bool& input_udp_ready,
    bool& media_udp_ready
) {
    ipc_ready = false;
    input_udp_ready = false;
    media_udp_ready = false;
#ifdef _WIN32
    WSAPOLLFD fds[3]{};
    ULONG nfds = 0;
    fds[nfds].fd = static_cast<SOCKET>(ipc_handle);
    fds[nfds].events = POLLRDNORM;
    ++nfds;
    int input_idx = -1;
    int media_idx = -1;
    if (input_udp_handle != ~uintptr_t{0}) {
        input_idx = static_cast<int>(nfds);
        fds[nfds].fd = static_cast<SOCKET>(input_udp_handle);
        fds[nfds].events = POLLRDNORM;
        ++nfds;
    }
    if (media_udp_handle != ~uintptr_t{0}) {
        media_idx = static_cast<int>(nfds);
        fds[nfds].fd = static_cast<SOCKET>(media_udp_handle);
        fds[nfds].events = POLLRDNORM;
        ++nfds;
    }
    const int rc = ::WSAPoll(fds, nfds, -1);
    if (rc <= 0) {
        ipc_ready = true;
        return;
    }
    ipc_ready = (fds[0].revents & (POLLRDNORM | POLLHUP | POLLERR)) != 0;
    if (input_idx >= 0) {
        input_udp_ready = (fds[input_idx].revents & (POLLRDNORM | POLLERR)) != 0;
    }
    if (media_idx >= 0) {
        media_udp_ready = (fds[media_idx].revents & (POLLRDNORM | POLLERR)) != 0;
    }
#else
    struct pollfd fds[3]{};
    nfds_t nfds = 0;
    fds[nfds].fd = static_cast<int>(ipc_handle);
    fds[nfds].events = POLLIN;
    ++nfds;
    int input_idx = -1;
    int media_idx = -1;
    if (input_udp_handle != ~uintptr_t{0}) {
        input_idx = static_cast<int>(nfds);
        fds[nfds].fd = static_cast<int>(input_udp_handle);
        fds[nfds].events = POLLIN;
        ++nfds;
    }
    if (media_udp_handle != ~uintptr_t{0}) {
        media_idx = static_cast<int>(nfds);
        fds[nfds].fd = static_cast<int>(media_udp_handle);
        fds[nfds].events = POLLIN;
        ++nfds;
    }
    const int rc = ::poll(fds, nfds, -1);
    if (rc < 0) {
        if (errno == EINTR) {
            ipc_ready = false;
            input_udp_ready = false;
            media_udp_ready = false;
            return;
        }
        ipc_ready = true;
        return;
    }
    if (rc == 0) {
        return;
    }
    ipc_ready = (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
    if (input_idx >= 0) {
        input_udp_ready = (fds[input_idx].revents & (POLLIN | POLLERR)) != 0;
    }
    if (media_idx >= 0) {
        media_udp_ready = (fds[media_idx].revents & (POLLIN | POLLERR)) != 0;
    }
#endif
}

bool send_error(hive::ipc::UnixIpcClient& client, std::string_view msg) {
    hive::ipc::IpcFrame err;
    err.type = hive::ipc::kMsgError;
    err.flags = hive::ipc::kFlagError;
    err.payload.assign(msg.begin(), msg.end());
    return client.send_frame(err, 2000);
}

}  // namespace

int main(int argc, char** argv) {
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif

    std::string ipc_socket;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--version") {
            std::cout << "hive-engine 3.0.0\n";
            return 0;
        }
        if (arg == "--ipc-socket" && i + 1 < argc) {
            ipc_socket = argv[++i];
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            return 2;
        }
    }

    if (ipc_socket.empty()) {
        std::cerr << "Missing --ipc-socket <path>\n";
        return 2;
    }

    std::string hex_line;
    if (!std::getline(std::cin, hex_line)) {
        std::cerr << "Failed to read IPC secret from stdin\n";
        return 3;
    }
    while (!hex_line.empty() && (hex_line.back() == '\r' || hex_line.back() == '\n')) {
        hex_line.pop_back();
    }

    std::array<uint8_t, 32> ipc_secret{};
    bool decoded = hive::ipc::hex_decode_32(hex_line, ipc_secret.data());
    hive::ipc::secure_zero(hex_line.data(), hex_line.size());
    hex_line.clear();
    if (!decoded) {
        hive::ipc::secure_zero(ipc_secret.data(), ipc_secret.size());
        std::cerr << "Invalid 64-hex IPC secret\n";
        return 3;
    }

    hive::ipc::UnixIpcClient client;
    if (!client.connect_unix(ipc_socket)) {
        hive::ipc::secure_zero(ipc_secret.data(), ipc_secret.size());
        std::cerr << "Failed to connect to AF_UNIX socket\n";
        return 4;
    }

    hive::ipc::IpcFrame challenge;
    if (!client.recv_frame(challenge, 2000)
        || challenge.type != hive::ipc::kMsgAuthChallenge
        || challenge.payload.size() != 32) {
        hive::ipc::secure_zero(ipc_secret.data(), ipc_secret.size());
        return 5;
    }

    std::vector<uint8_t> auth_msg;
    auth_msg.reserve(kAuthDomain.size() + challenge.payload.size());
    auth_msg.insert(auth_msg.end(), kAuthDomain.begin(), kAuthDomain.end());
    auth_msg.insert(auth_msg.end(), challenge.payload.begin(), challenge.payload.end());

    std::array<uint8_t, 32> mac{};
    hive::ipc::hmac_sha256(
        ipc_secret.data(),
        ipc_secret.size(),
        auth_msg.data(),
        auth_msg.size(),
        mac.data()
    );
    hive::ipc::secure_zero(ipc_secret.data(), ipc_secret.size());

    hive::ipc::IpcFrame auth_resp;
    auth_resp.type = hive::ipc::kMsgAuthResponse;
    auth_resp.flags = 0;
    auth_resp.payload.assign(mac.begin(), mac.end());
    hive::ipc::secure_zero(mac.data(), mac.size());

    if (!client.send_frame(auth_resp, 2000)) {
        return 5;
    }

    hive::ipc::IpcFrame auth_ok;
    if (!client.recv_frame(auth_ok, 2000) || auth_ok.type != hive::ipc::kMsgAuthOk) {
        return 6;
    }

    const uint32_t pid = hive::ipc::current_pid();
    hive::input::InputSink input_sink;
    hive::input::PlatformInputCapture input_capture;
    hive::input::UdpInputChannel udp_channel;
    hive::stream::UdpMediaChannel media_channel;
    hive::stream::PlatformVideoPipeline video_pipeline;
    hive::stream::PlatformAudioPipeline audio_pipeline;
    hive::proxy::VirtualDisplayManager vdisplay_manager;
    hive::proxy::TeleportStateMachine teleport_sm;
    hive::proxy::ProxyWindowManager proxy_windows;
    hive::proxy::set_proxy_event_callback([&client](const hive::proxy::ProxyInputEvent& ev) {
        std::ostringstream oss;
        oss.imbue(std::locale::classic());
        oss << "{\"window_id\":\"" << escape_json_string(ev.window_id) << "\""
            << ",\"owner_node_id\":\"" << escape_json_string(ev.owner_node_id) << "\"";
        if (ev.kind == "close") {
            oss << "}";
            hive::ipc::IpcFrame frame;
            frame.type = hive::ipc::kMsgProxyWindowClosed;
            frame.flags = hive::ipc::kFlagEvent;
            const std::string body = oss.str();
            frame.payload.assign(body.begin(), body.end());
            (void)client.send_frame(frame, 500);
            return;
        }
        oss << ",\"kind\":\"" << escape_json_string(ev.kind) << "\""
            << ",\"x\":" << ev.x
            << ",\"y\":" << ev.y
            << ",\"dx\":" << ev.dx
            << ",\"dy\":" << ev.dy
            << ",\"button\":" << ev.button
            << ",\"pressed\":" << (ev.pressed ? "true" : "false")
            << ",\"key_code\":" << ev.key_code
            << ",\"scan_code\":" << ev.scan_code
            << ",\"wheel_delta\":" << ev.wheel_delta
            << "}";
        hive::ipc::IpcFrame frame;
        frame.type = hive::ipc::kMsgProxyInputEvent;
        frame.flags = hive::ipc::kFlagEvent;
        const std::string body = oss.str();
        frame.payload.assign(body.begin(), body.end());
        (void)client.send_frame(frame, 500);
    });
    hive::proxy::PopupTreeManager popup_tree;
    hive::layout::LayoutEngine layout_engine;
    hive::layout::PlatformTiler platform_tiler;
    hive::layout::set_tiler_window_event_callback([&client](const hive::layout::TilerWindowEvent& ev) {
        std::ostringstream oss;
        oss.imbue(std::locale::classic());
        oss << "{\"op\":\"" << escape_json_string(ev.op) << "\""
            << ",\"window_id\":\"" << escape_json_string(ev.window_id) << "\""
            << ",\"native_handle\":" << ev.native_handle
            << ",\"title\":\"" << escape_json_string(ev.title) << "\""
            << ",\"app_class\":\"" << escape_json_string(ev.app_class) << "\""
            << ",\"x\":" << ev.x
            << ",\"y\":" << ev.y
            << ",\"width\":" << ev.width
            << ",\"height\":" << ev.height
            << ",\"floating\":" << (ev.floating ? "true" : "false")
            << "}";
        const std::string body = oss.str();
        hive::ipc::IpcFrame frame;
        frame.type = hive::ipc::kMsgLayoutStateReq;  // 0x0074 + kFlagEvent == LAYOUT_WINDOW_EVENT
        frame.flags = hive::ipc::kFlagEvent;
        frame.payload.assign(body.begin(), body.end());
        (void)client.send_frame(frame, 500);
    });
    hive::layout::set_tiler_drag_edge_callback([&client](const hive::layout::TilerDragEdgeEvent& ev) {
        std::ostringstream oss;
        oss.imbue(std::locale::classic());
        oss << std::fixed << std::setprecision(4)
            << "{\"window_id\":\"" << escape_json_string(ev.window_id) << "\""
            << ",\"native_handle\":" << ev.native_handle
            << ",\"edge\":\"" << escape_json_string(ev.edge) << "\""
            << ",\"normalized_pos\":" << ev.normalized_pos
            << "}";
        const std::string body = oss.str();
        hive::ipc::IpcFrame frame;
        frame.type = hive::ipc::kMsgWindowDragEdgeEvent;  // 0x005B + kFlagEvent == WINDOW_DRAG_EDGE_EVENT
        frame.flags = hive::ipc::kFlagEvent;
        frame.payload.assign(body.begin(), body.end());
        (void)client.send_frame(frame, 500);
    });
    hive::layout::set_tiler_hotkey_callback([&client](const hive::layout::TilerHotkeyEvent& ev) {
        std::ostringstream oss;
        oss.imbue(std::locale::classic());
        oss << "{\"action\":\"" << escape_json_string(ev.action) << "\""
            << ",\"arg\":\"" << escape_json_string(ev.arg) << "\""
            << "}";
        const std::string body = oss.str();
        hive::ipc::IpcFrame frame;
        frame.type = hive::ipc::kMsgLayoutStateResp;  // 0x0075 + kFlagEvent == LAYOUT_HOTKEY_EVENT
        frame.flags = hive::ipc::kFlagEvent;
        frame.payload.assign(body.begin(), body.end());
        (void)client.send_frame(frame, 500);
    });
    hive::transfer::VirtualFileRegistry vfs_registry;
    hive::mobile::AndroidViewportRegistry android_viewports;
    hive::mobile::UniversalClientRegistry universal_clients;
    SessionKeyStore key_store;
    uint64_t qoi_tiles_decoded = 0;
    uint64_t qoi_tile_errors = 0;
    uint64_t chroma444_frames_recv = 0;
    uint64_t cursor_sprites_recv = 0;
    std::atomic<bool> capture_active{false};
    std::atomic<bool> left_button_held{false};

    input_capture.set_edge_callback([&client, &left_button_held](std::string_view edge, double normalized_pos) {
        std::ostringstream oss;
        oss.imbue(std::locale::classic());
        oss << std::fixed << std::setprecision(4)
            << "{\"edge\":\"" << escape_json_string(edge) << "\""
            << ",\"normalized_pos\":" << normalized_pos
            << ",\"dragging\":" << (left_button_held.load() ? "true" : "false")
            << ",\"escape\":false}";
        const std::string body = oss.str();
        hive::ipc::IpcFrame ev_frame;
        ev_frame.type = hive::ipc::kMsgInputEdgeHit;
        ev_frame.flags = hive::ipc::kFlagEvent;
        ev_frame.payload.assign(body.begin(), body.end());
        (void)client.send_frame(ev_frame, 500);
    });
    input_sink.set_edge_callback([&client, &left_button_held](std::string_view edge, double normalized_pos) {
        std::ostringstream oss;
        oss.imbue(std::locale::classic());
        oss << std::fixed << std::setprecision(4)
            << "{\"edge\":\"" << escape_json_string(edge) << "\""
            << ",\"normalized_pos\":" << normalized_pos
            << ",\"dragging\":" << (left_button_held.load() ? "true" : "false")
            << ",\"escape\":false,\"return_edge\":true}";
        const std::string body = oss.str();
        hive::ipc::IpcFrame ev_frame;
        ev_frame.type = hive::ipc::kMsgInputEdgeHit;
        ev_frame.flags = hive::ipc::kFlagEvent;
        ev_frame.payload.assign(body.begin(), body.end());
        (void)client.send_frame(ev_frame, 500);
    });
    input_capture.set_escape_callback([&client, &input_sink, &capture_active]() {
        capture_active.store(false);
        input_sink.set_target("", "display-1", hive::input::InputMode::kIdle, false);
        const std::string body = "{\"edge\":\"escape\",\"normalized_pos\":0.0,\"escape\":true}";
        hive::ipc::IpcFrame ev_frame;
        ev_frame.type = hive::ipc::kMsgInputEdgeHit;
        ev_frame.flags = hive::ipc::kFlagEvent;
        ev_frame.payload.assign(body.begin(), body.end());
        (void)client.send_frame(ev_frame, 500);
    });

    auto run_ipc_udp_loop = [&]() {
    while (true) {
        bool ipc_ready = false;
        bool input_udp_ready = false;
        bool media_udp_ready = false;
        if (udp_channel.is_bound() || media_channel.is_bound()) {
            wait_ipc_or_udp(
                client.native_handle(),
                udp_channel.is_bound() ? udp_channel.native_handle() : ~uintptr_t{0},
                media_channel.is_bound() ? media_channel.native_handle() : ~uintptr_t{0},
                ipc_ready,
                input_udp_ready,
                media_udp_ready
            );
        } else {
            ipc_ready = true;
        }

        if (input_udp_ready) {
            hive::input::InputEvent udp_ev;
            int drained = 0;
            while (drained < 64 && udp_channel.recv_event(udp_ev)) {
                input_sink.inject(udp_ev);
                ++drained;
            }
        }

        if (media_udp_ready) {
            bool frame_ready = false;
            hive::stream::AssembledFrame assembled;
            int drained = 0;
            while (drained < 64 && media_channel.recv_packet(frame_ready, assembled)) {
                if (frame_ready) {
                    if (assembled.kind == hive::stream::StreamKind::kVideoMain) {
                        video_pipeline.on_network_frame(assembled);
                    } else if (assembled.kind == hive::stream::StreamKind::kDirtyTileQoi) {
                        hive::stream::DecodedDirtyTile tile;
                        if (hive::stream::decode_dirty_tile_packet(
                                assembled.payload.data(),
                                assembled.payload.size(),
                                tile)) {
                            ++qoi_tiles_decoded;
                        } else {
                            ++qoi_tile_errors;
                        }
                    } else if (assembled.kind == hive::stream::StreamKind::kVideoChroma444) {
                        ++chroma444_frames_recv;
                    } else if (assembled.kind == hive::stream::StreamKind::kCursorSprite) {
                        hive::stream::QoiImageDesc cursor_desc;
                        std::vector<uint8_t> cursor_pixels;
                        if (hive::stream::qoi_decode(
                                assembled.payload.data(),
                                assembled.payload.size(),
                                cursor_desc,
                                cursor_pixels,
                                4U)) {
                            ++cursor_sprites_recv;
                        }
                    } else if (assembled.kind == hive::stream::StreamKind::kAudioOpus) {
                        (void)audio_pipeline.on_network_frame(assembled);
                    }
                }
                frame_ready = false;
                ++drained;
            }
        }

        if (!ipc_ready) {
            continue;
        }

        hive::ipc::IpcFrame req;
        if (!client.recv_frame(req, -1)) {
            break;
        }

        if (req.type == hive::ipc::kMsgShutdown) {
            break;
        }

        if (req.type == hive::ipc::kMsgPing) {
            if (req.payload.size() != 8) {
                if (!send_error(client, "PING requires 8-byte timestamp")) {
                    break;
                }
                continue;
            }
            hive::ipc::IpcFrame pong;
            pong.type = hive::ipc::kMsgPong;
            pong.flags = 0;
            pong.payload.resize(12);
            std::memcpy(pong.payload.data(), req.payload.data(), 8);
            pong.payload[8] = static_cast<uint8_t>((pid >> 24U) & 0xFFU);
            pong.payload[9] = static_cast<uint8_t>((pid >> 16U) & 0xFFU);
            pong.payload[10] = static_cast<uint8_t>((pid >> 8U) & 0xFFU);
            pong.payload[11] = static_cast<uint8_t>(pid & 0xFFU);
            if (!client.send_frame(pong, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgSessionKeysPush) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            std::string session_id = extract_json_string(json, "session_id");
            std::string media_key_hex = extract_json_string(json, "media_key_hex");
            std::string input_key_hex = extract_json_string(json, "input_key_hex");

            std::array<uint8_t, 32> media_key{};
            std::array<uint8_t, 32> input_key{};
            bool valid_media = hive::ipc::hex_decode_32(media_key_hex, media_key.data());
            bool valid_input = hive::ipc::hex_decode_32(input_key_hex, input_key.data());

            hive::ipc::secure_zero(media_key_hex.data(), media_key_hex.size());
            hive::ipc::secure_zero(input_key_hex.data(), input_key_hex.size());
            hive::ipc::secure_zero(req.payload.data(), req.payload.size());

            if (session_id.empty() || !valid_media || !valid_input) {
                hive::ipc::secure_zero(media_key.data(), media_key.size());
                hive::ipc::secure_zero(input_key.data(), input_key.size());
                const std::string msg = session_id.empty()
                    ? "Missing session_id"
                    : "Malformed media_key_hex or input_key_hex";
                if (!send_error(client, msg)) {
                    break;
                }
                continue;
            }

            key_store.set(session_id, media_key.data(), input_key.data());
            hive::ipc::secure_zero(media_key.data(), media_key.size());
            hive::ipc::secure_zero(input_key.data(), input_key.size());

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgSessionKeysAck;
            ack.flags = 0;
            ack.payload.assign(session_id.begin(), session_id.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgInputTargetSet) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            std::string target_node_id = extract_json_string(json, "target_node_id");
            std::string display_id = extract_json_string(json, "display_id");
            std::string mode_str = extract_json_string(json, "mode");
            bool dry_run = extract_json_bool(json, "dry_run", true);
            bool swap_cmd_ctrl = extract_json_bool(json, "swap_cmd_ctrl", false);

            hive::input::InputMode mode = hive::input::InputMode::kIdle;
            if (!hive::input::parse_input_mode(mode_str, mode)) {
                if (!send_error(client, "Invalid input mode")) {
                    break;
                }
                continue;
            }

            if (!dry_run && (mode == hive::input::InputMode::kCapture || mode == hive::input::InputMode::kIdle)) {
                capture_active.store(mode == hive::input::InputMode::kCapture);
                if (input_capture.is_running()) {
                    input_capture.set_swap_cmd_ctrl(swap_cmd_ctrl);
                } else {
                    input_capture.start(
                        swap_cmd_ctrl,
                        [&udp_channel, &capture_active, &left_button_held](const hive::input::InputEvent& ev) {
                            if (ev.type == hive::input::InputEventType::kMouseButtonDown && ev.code == 1U) {
                                left_button_held.store(true);
                            } else if (ev.type == hive::input::InputEventType::kMouseButtonUp && ev.code == 1U) {
                                left_button_held.store(false);
                            }
                            if (capture_active.load()) {
                                udp_channel.send_event(ev);
                            }
                        }
                    );
                }
                input_capture.set_suppress_local(mode == hive::input::InputMode::kCapture);
            } else {
                capture_active.store(false);
                input_capture.set_suppress_local(false);
                input_capture.stop();
            }

            input_sink.set_target(target_node_id, display_id, mode, dry_run);
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgInputTargetAck;
            ack.flags = 0;
            const std::string ack_body = "{\"mode\":\""
                + escape_json_string(hive::input::input_mode_name(mode)) + "\"}";
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgInputUdpConfigure) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            std::string session_id = extract_json_string(json, "session_id");
            bool allow_loopback = extract_json_bool(json, "allow_loopback", false);
            std::string bind_ip = extract_json_string(json, "bind_ip");
            if (bind_ip.empty()) {
                bind_ip = allow_loopback ? "127.0.0.1" : "0.0.0.0";
            }
            uint64_t listen_port_raw = extract_json_uint64(json, "listen_port", 0ULL);
            std::string peer_ip = extract_json_string(json, "peer_ip");
            uint64_t peer_port_raw = extract_json_uint64(json, "peer_port", 0ULL);
            uint64_t epoch_raw = extract_json_uint64(json, "session_epoch", 1ULL);

            if (!key_store.has_key || session_id.empty() || session_id != key_store.session_id) {
                if (!send_error(client, "No matching session key for UDP input channel")) {
                    break;
                }
                continue;
            }
            if (listen_port_raw > 65535ULL || peer_port_raw > 65535ULL || epoch_raw > 0xFFFFFFFFULL) {
                if (!send_error(client, "Invalid port or session_epoch")) {
                    break;
                }
                continue;
            }

            if (!udp_channel.can_configure_keys(key_store.input_key.data(), static_cast<uint32_t>(epoch_raw))) {
                if (!send_error(client, "Rejected UDP session_epoch rollback")) {
                    break;
                }
                continue;
            }
            if (!hive::input::UdpInputChannel::can_bind_and_peer(
                    bind_ip,
                    peer_ip,
                    static_cast<uint16_t>(peer_port_raw),
                    allow_loopback)) {
                if (!send_error(client, "Invalid or disallowed UDP bind or peer endpoint")) {
                    break;
                }
                continue;
            }

            uint16_t bound_port = 0;
            if (!udp_channel.bind_local(bind_ip, static_cast<uint16_t>(listen_port_raw), allow_loopback, &bound_port)) {
                if (!send_error(client, "Failed to bind UDP input socket")) {
                    break;
                }
                continue;
            }

            if (!peer_ip.empty() || peer_port_raw > 0ULL) {
                if (!udp_channel.set_peer(peer_ip, static_cast<uint16_t>(peer_port_raw), allow_loopback)) {
                    udp_channel.close_socket();
                    if (!send_error(client, "Invalid or disallowed UDP peer endpoint")) {
                        break;
                    }
                    continue;
                }
            }

            if (!udp_channel.configure_keys(key_store.input_key.data(), static_cast<uint32_t>(epoch_raw))) {
                udp_channel.close_socket();
                if (!send_error(client, "Rejected UDP session_epoch rollback")) {
                    break;
                }
                continue;
            }

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgInputTargetAck;
            ack.flags = 0;
            const std::string ack_body = "{\"listen_port\":" + std::to_string(bound_port)
                + ",\"session_id\":\"" + escape_json_string(session_id) + "\"}";
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgInputEvent) {
            hive::input::InputEvent ev;
            if (!hive::input::deserialize_input_event(req.payload.data(), req.payload.size(), ev)) {
                if (!send_error(client, "Malformed input event frame")) {
                    break;
                }
                continue;
            }
            bool ok = false;
            if (input_sink.stats().mode == hive::input::InputMode::kCapture && udp_channel.has_peer()) {
                ok = udp_channel.send_event(ev);
            } else {
                ok = input_sink.inject(ev);
            }
            if ((req.flags & hive::ipc::kFlagAckRequired) != 0U) {
                hive::ipc::IpcFrame ack;
                ack.type = hive::ipc::kMsgInputTargetAck;
                ack.flags = 0;
                const std::string body = ok ? "{\"injected\":true}" : "{\"injected\":false}";
                ack.payload.assign(body.begin(), body.end());
                if (!client.send_frame(ack, 2000)) {
                    break;
                }
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgInputStatsReq) {
            const hive::input::InputStats st = input_sink.stats();
            const std::string body = "{\"mode\":\""
                + escape_json_string(hive::input::input_mode_name(st.mode))
                + "\",\"dry_run\":" + std::string(st.dry_run ? "true" : "false")
                + ",\"active_target\":\"" + escape_json_string(st.active_target)
                + "\",\"display_id\":\"" + escape_json_string(st.display_id)
                + "\",\"events_injected\":" + std::to_string(st.events_injected)
                + ",\"events_dropped\":" + std::to_string(st.events_dropped)
                + ",\"game_guard_suspended\":" + std::string(st.game_guard_suspended ? "true" : "false")
                + ",\"game_guard_reason\":\"" + escape_json_string(st.game_guard_reason) + "\"}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgInputStatsResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgInputGameGuardStatus) {
            const hive::input::GameGuardStatus gg = hive::input::probe_platform_game_guard();
            input_sink.set_game_guard(gg.game_guard_suspended, gg.reason);
            const std::string body = "{\"platform\":\""
                + escape_json_string(gg.platform)
                + "\",\"accessibility_granted\":" + std::string(gg.accessibility_granted ? "true" : "false")
                + ",\"game_guard_suspended\":" + std::string(gg.game_guard_suspended ? "true" : "false")
                + ",\"reason\":\"" + escape_json_string(gg.reason)
                + "\",\"foreground_process\":\"" + escape_json_string(gg.foreground_process) + "\"}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgInputGameGuardStatus;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgStreamUdpConfigure) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            std::string session_id = extract_json_string(json, "session_id");
            bool allow_loopback = extract_json_bool(json, "allow_loopback", false);
            std::string bind_ip = extract_json_string(json, "bind_ip");
            if (bind_ip.empty()) {
                bind_ip = allow_loopback ? "127.0.0.1" : "0.0.0.0";
            }
            uint64_t listen_port_raw = extract_json_uint64(json, "listen_port", 0ULL);
            std::string peer_ip = extract_json_string(json, "peer_ip");
            uint64_t peer_port_raw = extract_json_uint64(json, "peer_port", 0ULL);
            uint64_t epoch_raw = extract_json_uint64(json, "session_epoch", 1ULL);
            uint64_t max_shard_raw = extract_json_uint64(
                json,
                "max_shard_bytes",
                hive::stream::UdpMediaChannel::kDefaultShardBytes
            );
            uint64_t fec_parity_raw = extract_json_uint64(
                json,
                "fec_parity_shards",
                hive::stream::UdpMediaChannel::kDefaultParityShards
            );

            if (!key_store.has_key || session_id.empty() || session_id != key_store.session_id) {
                if (!send_error(client, "No matching session key for UDP media channel")) {
                    break;
                }
                continue;
            }
            if (listen_port_raw > 65535ULL || peer_port_raw > 65535ULL || epoch_raw > 0xFFFFFFFFULL
                || max_shard_raw > 65535ULL || fec_parity_raw > 255ULL) {
                if (!send_error(client, "Invalid stream configuration parameters")) {
                    break;
                }
                continue;
            }

            if (!media_channel.can_configure_keys(key_store.media_key.data(), static_cast<uint32_t>(epoch_raw))) {
                if (!send_error(client, "Rejected stream session_epoch rollback")) {
                    break;
                }
                continue;
            }
            if (!hive::stream::UdpMediaChannel::can_bind_and_peer(
                    bind_ip,
                    peer_ip,
                    static_cast<uint16_t>(peer_port_raw),
                    allow_loopback)) {
                if (!send_error(client, "Invalid or disallowed UDP media bind or peer endpoint")) {
                    break;
                }
                continue;
            }

            uint16_t bound_port = 0;
            if (!media_channel.bind_local(bind_ip, static_cast<uint16_t>(listen_port_raw), allow_loopback, &bound_port)) {
                if (!send_error(client, "Failed to bind UDP media socket")) {
                    break;
                }
                continue;
            }

            if (!peer_ip.empty() || peer_port_raw > 0ULL) {
                if (!media_channel.set_peer(peer_ip, static_cast<uint16_t>(peer_port_raw), allow_loopback)) {
                    media_channel.close_socket();
                    if (!send_error(client, "Invalid or disallowed UDP media peer endpoint")) {
                        break;
                    }
                    continue;
                }
            }

            if (!media_channel.configure_keys(key_store.media_key.data(), static_cast<uint32_t>(epoch_raw))) {
                media_channel.close_socket();
                if (!send_error(client, "Rejected stream session_epoch rollback")) {
                    break;
                }
                continue;
            }

            media_channel.set_stream_params(
                static_cast<uint16_t>(max_shard_raw),
                static_cast<uint8_t>(fec_parity_raw)
            );

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgStreamAck;
            ack.flags = 0;
            const std::string ack_body = "{\"listen_port\":" + std::to_string(bound_port)
                + ",\"session_id\":\"" + escape_json_string(session_id) + "\"}";
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgStreamSendFrame) {
            if (req.payload.size() < 3U
                || req.payload.size() - 2U > hive::stream::kMaxFrameBytes
                || !hive::stream::is_valid_stream_kind(req.payload[0])
                || !media_channel.has_peer()) {
                if (!send_error(client, "Malformed STREAM_SEND_FRAME or peer not configured")) {
                    break;
                }
                continue;
            }
            const auto kind = static_cast<hive::stream::StreamKind>(req.payload[0]);
            const uint8_t flags = req.payload[1];
            uint32_t frame_id = 0;
            uint32_t shards_sent = 0;
            if (!media_channel.send_frame(
                    kind,
                    flags,
                    req.payload.data() + 2,
                    req.payload.size() - 2U,
                    &frame_id,
                    &shards_sent)) {
                if (!send_error(client, "Failed to send encrypted UDP media frame")) {
                    break;
                }
                continue;
            }

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgStreamAck;
            ack.flags = 0;
            const std::string ack_body = "{\"frame_id\":" + std::to_string(frame_id)
                + ",\"shards_sent\":" + std::to_string(shards_sent) + "}";
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgStreamStatsReq) {
            const hive::stream::MediaStats st = media_channel.stats();
            const hive::stream::PipelineStats pst = video_pipeline.stats();
            const hive::stream::AudioPipelineStats ast = audio_pipeline.stats();
            const std::string body = "{\"packets_sent\":" + std::to_string(st.packets_sent)
                + ",\"packets_recv\":" + std::to_string(st.packets_recv)
                + ",\"packets_dropped\":" + std::to_string(st.packets_dropped)
                + ",\"frames_sent\":" + std::to_string(st.frames_sent)
                + ",\"frames_completed\":" + std::to_string(st.frames_completed)
                + ",\"frames_fec_recovered\":" + std::to_string(st.frames_fec_recovered)
                + ",\"frames_dropped_incomplete\":" + std::to_string(st.frames_dropped_incomplete)
                + ",\"bytes_sent\":" + std::to_string(st.bytes_sent)
                + ",\"bytes_recv\":" + std::to_string(st.bytes_recv)
                + ",\"last_frame_id\":" + std::to_string(st.last_frame_id)
                + ",\"last_stream_kind\":" + std::to_string(static_cast<unsigned>(st.last_stream_kind))
                + ",\"last_frame_bytes\":" + std::to_string(st.last_frame_bytes)
                + ",\"frames_captured\":" + std::to_string(pst.frames_captured)
                + ",\"frames_encoded\":" + std::to_string(pst.frames_encoded)
                + ",\"frames_decoded\":" + std::to_string(pst.frames_decoded)
                + ",\"encode_errors\":" + std::to_string(pst.encode_errors)
                + ",\"decode_errors\":" + std::to_string(pst.decode_errors)
                + ",\"capturing\":" + std::string(pst.capturing ? "true" : "false")
                + ",\"decoding\":" + std::string(pst.decoding ? "true" : "false")
                + ",\"encoder_backend\":\"" + escape_json_string(pst.encoder_backend)
                + "\",\"decoder_backend\":\"" + escape_json_string(pst.decoder_backend)
                + "\",\"last_decoded_width\":" + std::to_string(pst.last_decoded_width)
                + ",\"last_decoded_height\":" + std::to_string(pst.last_decoded_height)
                + ",\"qoi_tiles_decoded\":" + std::to_string(qoi_tiles_decoded)
                + ",\"qoi_tile_errors\":" + std::to_string(qoi_tile_errors)
                + ",\"chroma444_frames_recv\":" + std::to_string(chroma444_frames_recv)
                + ",\"cursor_sprites_recv\":" + std::to_string(cursor_sprites_recv)
                + ",\"audio_capturing\":" + std::string(ast.capturing ? "true" : "false")
                + ",\"audio_playing\":" + std::string(ast.playing ? "true" : "false")
                + ",\"audio_frames_sent\":" + std::to_string(ast.frames_sent)
                + ",\"audio_frames_decoded\":" + std::to_string(ast.frames_decoded)
                + ",\"audio_decode_errors\":" + std::to_string(ast.decode_errors)
                + ",\"audio_jitter_drops\":" + std::to_string(ast.jitter_drops)
                + ",\"audio_route_mode\":\"" + escape_json_string(hive::stream::audio_route_mode_name(ast.route_mode))
                + "\",\"audio_active_node\":\"" + escape_json_string(ast.active_node_id)
                + "\",\"audio_muted\":" + std::string(ast.muted ? "true" : "false")
                + ",\"audio_backend\":\"" + escape_json_string(ast.backend) + "\"}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgStreamStatsResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgStreamCapabilitiesReq) {
            const hive::stream::StreamCapabilities caps = hive::stream::probe_platform_stream_capabilities();
            const std::string body = "{\"platform\":\"" + escape_json_string(caps.platform)
                + "\",\"capture_backend\":\"" + escape_json_string(caps.capture_backend)
                + "\",\"encoder_backend\":\"" + escape_json_string(caps.encoder_backend)
                + "\",\"decoder_backend\":\"" + escape_json_string(caps.decoder_backend)
                + "\",\"screen_capture_granted\":" + std::string(caps.screen_capture_granted ? "true" : "false")
                + ",\"hw_hevc_available\":" + std::string(caps.hw_hevc_available ? "true" : "false")
                + ",\"hw_h264_available\":" + std::string(caps.hw_h264_available ? "true" : "false") + "}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgStreamCapabilitiesResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgStreamPipelineStart) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string role_str = extract_json_string(json, "role");
            const std::string codec_str = extract_json_string(json, "codec");
            const uint64_t width_raw = extract_json_uint64(json, "width", 0ULL);
            const uint64_t height_raw = extract_json_uint64(json, "height", 0ULL);
            const uint64_t fps_raw = extract_json_uint64(json, "fps", 0ULL);
            const uint64_t bitrate_raw = extract_json_uint64(json, "bitrate_kbps", 0ULL);
            const uint64_t display_raw = extract_json_uint64(json, "display_index", 0ULL);
            const uint64_t target_win_raw = extract_json_uint64(json, "target_window_handle", 0ULL);
            const bool dry_run = extract_json_bool(json, "dry_run", true);

            hive::stream::StreamRole role = hive::stream::StreamRole::kIdle;
            hive::stream::VideoCodec codec = hive::stream::VideoCodec::kH264;
            if (!hive::stream::parse_stream_role(role_str, role)
                || role == hive::stream::StreamRole::kIdle
                || !hive::stream::parse_video_codec(codec_str, codec)
                || width_raw < 64ULL || width_raw > 7680ULL
                || height_raw < 64ULL || height_raw > 4320ULL
                || fps_raw < 1ULL || fps_raw > 240ULL
                || bitrate_raw < 100ULL || bitrate_raw > 200000ULL
                || display_raw > 64ULL) {
                if (!send_error(client, "Invalid STREAM_PIPELINE_START parameters")) {
                    break;
                }
                continue;
            }

            if (role == hive::stream::StreamRole::kSender && !media_channel.has_peer()) {
                if (!send_error(client, "Sender pipeline requires configured UDP media peer")) {
                    break;
                }
                continue;
            }

            hive::stream::VideoPipelineConfig cfg;
            cfg.role = role;
            cfg.codec = codec;
            cfg.width = static_cast<uint32_t>(width_raw);
            cfg.height = static_cast<uint32_t>(height_raw);
            cfg.fps = static_cast<uint32_t>(fps_raw);
            cfg.bitrate_kbps = static_cast<uint32_t>(bitrate_raw);
            cfg.display_index = static_cast<uint32_t>(display_raw);
            cfg.target_window_handle = target_win_raw;
            cfg.dry_run = dry_run;

            hive::stream::PlatformVideoPipeline::EncodedCallback on_encoded;
            if (role == hive::stream::StreamRole::kSender) {
                on_encoded = [&media_channel](const hive::stream::EncodedAccessUnit& au) {
                    if (au.width > 65535U || au.height > 65535U || au.annexb_bytes.empty()) {
                        return;
                    }
                    std::vector<hive::stream::VideoChunkFrame> chunks;
                    const uint8_t wire_codec = (au.codec == hive::stream::VideoCodec::kHevc)
                        ? hive::stream::kWireCodecHevc
                        : hive::stream::kWireCodecH264;
                    if (!hive::stream::VideoAccessUnitChunker::chunk_access_unit(
                            wire_codec,
                            static_cast<uint16_t>(au.width),
                            static_cast<uint16_t>(au.height),
                            au.pts_us,
                            au.is_keyframe,
                            au.annexb_bytes.data(),
                            au.annexb_bytes.size(),
                            media_channel.max_shard_bytes(),
                            chunks)) {
                        return;
                    }
                    for (const auto& chunk : chunks) {
                        (void)media_channel.send_frame(
                            hive::stream::StreamKind::kVideoMain,
                            chunk.frame_flags,
                            chunk.payload.data(),
                            chunk.payload.size()
                        );
                    }
                };
            }

            hive::stream::PlatformVideoPipeline::DecodedCallback on_decoded;
            if (role == hive::stream::StreamRole::kReceiver || role == hive::stream::StreamRole::kLoopback) {
                on_decoded = [&proxy_windows](const hive::stream::DecodedFrameInfo& info) {
                    if (info.zero_copy_surface && info.native_surface != 0) {
                        (void)proxy_windows.present_surface(
                            info.native_surface,
                            info.width,
                            info.height,
                            info.pts_us
                        );
                    }
                };
            }

            if (!video_pipeline.start(cfg, std::move(on_encoded), std::move(on_decoded))) {
                if (!send_error(client, "Failed to start video pipeline")) {
                    break;
                }
                continue;
            }

            const hive::stream::PipelineStats pst = video_pipeline.stats();
            const std::string ack_body = "{\"role\":\""
                + escape_json_string(hive::stream::stream_role_name(role))
                + "\",\"encoder_backend\":\"" + escape_json_string(pst.encoder_backend)
                + "\",\"decoder_backend\":\"" + escape_json_string(pst.decoder_backend) + "\"}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgStreamAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgStreamPipelineStop) {
            video_pipeline.stop();
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgStreamAck;
            ack.flags = 0;
            const std::string ack_body = "{\"stopped\":true}";
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgAudioPipelineStart) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string role_str = extract_json_string(json, "role");
            std::string codec_str = extract_json_string(json, "codec");
            if (codec_str.empty()) {
                codec_str = "ima_adpcm";
            }
            const uint64_t sample_rate_raw = extract_json_uint64(
                json,
                "sample_rate",
                hive::stream::kAudioDefaultSampleRate
            );
            const uint64_t channels_raw = extract_json_uint64(
                json,
                "channels",
                hive::stream::kAudioDefaultChannels
            );
            const uint64_t frame_ms_raw = extract_json_uint64(
                json,
                "frame_ms",
                hive::stream::kAudioDefaultFrameMs
            );
            const uint64_t target_pid_raw = extract_json_uint64(json, "target_pid", 0ULL);
            const bool dry_run = extract_json_bool(json, "dry_run", true);

            hive::stream::AudioRole role = hive::stream::AudioRole::kIdle;
            hive::stream::AudioCodecId codec = hive::stream::AudioCodecId::kImaAdpcm;
            if (!hive::stream::parse_audio_role(role_str, role)
                || role == hive::stream::AudioRole::kIdle
                || !hive::stream::parse_audio_codec(codec_str, codec)
                || sample_rate_raw < 8000ULL || sample_rate_raw > 48000ULL
                || (channels_raw != 1ULL && channels_raw != 2ULL)
                || (frame_ms_raw != 10ULL && frame_ms_raw != 20ULL)
                || target_pid_raw > 0xFFFFFFFFULL) {
                if (!send_error(client, "Invalid AUDIO_PIPELINE_START parameters")) {
                    break;
                }
                continue;
            }

            const bool need_capture =
                (role == hive::stream::AudioRole::kCapture || role == hive::stream::AudioRole::kDuplex);
            if (need_capture && !media_channel.has_peer()) {
                if (!send_error(client, "Audio capture requires configured UDP media peer")) {
                    break;
                }
                continue;
            }

            hive::stream::AudioPipelineConfig cfg;
            cfg.role = role;
            cfg.codec = codec;
            cfg.sample_rate = static_cast<uint32_t>(sample_rate_raw);
            cfg.channels = static_cast<uint8_t>(channels_raw);
            cfg.frame_ms = static_cast<uint16_t>(frame_ms_raw);
            cfg.target_pid = static_cast<uint32_t>(target_pid_raw);
            cfg.dry_run = dry_run;

            if (!audio_pipeline.start(cfg, need_capture ? &media_channel : nullptr)) {
                if (!send_error(client, "Failed to start audio pipeline")) {
                    break;
                }
                continue;
            }

            const hive::stream::AudioPipelineStats ast = audio_pipeline.stats();
            const std::string ack_body = "{\"role\":\""
                + escape_json_string(hive::stream::audio_role_name(role))
                + "\",\"codec\":\"" + escape_json_string(hive::stream::audio_codec_name(codec))
                + "\",\"audio_backend\":\"" + escape_json_string(ast.backend) + "\"}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgStreamAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgAudioPipelineStop) {
            audio_pipeline.stop();
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgStreamAck;
            ack.flags = 0;
            const std::string ack_body = "{\"stopped\":true}";
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgAudioRouteSet) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string route_mode_str = extract_json_string(json, "route_mode");
            const std::string active_node_id = extract_json_string(json, "active_node_id");
            const bool muted = extract_json_bool(json, "muted", false);

            hive::stream::AudioRouteMode route_mode = hive::stream::AudioRouteMode::kLocal;
            if (!hive::stream::parse_audio_route_mode(route_mode_str, route_mode)) {
                if (!send_error(client, "Invalid AUDIO_ROUTE_SET route_mode")) {
                    break;
                }
                continue;
            }

            audio_pipeline.set_route(route_mode, active_node_id, muted);

            const std::string ack_body = "{\"route_mode\":\""
                + escape_json_string(hive::stream::audio_route_mode_name(route_mode))
                + "\",\"active_node_id\":\"" + escape_json_string(active_node_id)
                + "\",\"muted\":" + std::string(muted ? "true" : "false") + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgStreamAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgVDisplayCreate) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string display_key = extract_json_string(json, "display_key");
            const std::string target_node_id = extract_json_string(json, "target_node_id");
            const uint64_t width_raw = extract_json_uint64(json, "width_px", 1920ULL);
            const uint64_t height_raw = extract_json_uint64(json, "height_px", 1080ULL);
            const uint64_t dpi_raw = extract_json_uint64(json, "dpi_scale_milli", 1000ULL);
            const uint64_t refresh_raw = extract_json_uint64(json, "refresh_hz", 60ULL);
            const bool hidpi = extract_json_bool(json, "hidpi", false);
            const bool dry_run = extract_json_bool(json, "dry_run", true);

            if (width_raw > 0xFFFFFFFFULL || height_raw > 0xFFFFFFFFULL
                || dpi_raw > 0xFFFFFFFFULL || refresh_raw > 0xFFFFFFFFULL) {
                if (!send_error(client, "VDISPLAY_CREATE integer parameter out of range")) {
                    break;
                }
                continue;
            }

            hive::proxy::VirtualDisplaySpec spec{};
            spec.display_key = display_key;
            spec.target_node_id = target_node_id;
            spec.width_px = static_cast<uint32_t>(width_raw);
            spec.height_px = static_cast<uint32_t>(height_raw);
            spec.dpi_scale_milli = static_cast<uint32_t>(dpi_raw);
            spec.refresh_hz = static_cast<uint32_t>(refresh_raw);
            spec.hidpi = hidpi;
            spec.dry_run = dry_run;

            hive::proxy::VirtualDisplayInfo info{};
            std::string err;
            if (!vdisplay_manager.create(spec, info, err)) {
                if (!send_error(client, err.empty() ? "Failed to create virtual display" : err)) {
                    break;
                }
                continue;
            }

            const std::string ack_body = format_vdisplay_json(info);
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgProxyAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgVDisplayDestroy) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string display_key = extract_json_string(json, "display_key");
            if (!hive::proxy::is_valid_proxy_label(display_key)) {
                if (!send_error(client, "Invalid VDISPLAY_DESTROY display_key")) {
                    break;
                }
                continue;
            }
            if (teleport_sm.vdisplay_refcount(display_key) > 0U) {
                if (!send_error(client, "Virtual display is still referenced by active teleported windows")) {
                    break;
                }
                continue;
            }
            const bool destroyed = vdisplay_manager.destroy(display_key);
            const std::string ack_body = "{\"display_key\":\""
                + escape_json_string(display_key)
                + "\",\"destroyed\":" + std::string(destroyed ? "true" : "false") + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgProxyAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgVDisplayListReq) {
            const hive::proxy::VirtualDisplayCapabilities caps = vdisplay_manager.probe_capabilities();
            const std::vector<hive::proxy::VirtualDisplayInfo> displays = vdisplay_manager.list();
            std::string body = "{\"capabilities\":{\"platform\":\""
                + escape_json_string(caps.platform)
                + "\",\"backend\":\"" + escape_json_string(caps.backend)
                + "\",\"supported\":" + std::string(caps.supported ? "true" : "false")
                + ",\"iddcx_available\":" + std::string(caps.iddcx_available ? "true" : "false")
                + ",\"direct_wgc_capture_supported\":" + std::string(caps.direct_wgc_capture_supported ? "true" : "false")
                + ",\"sip_safe\":" + std::string(caps.sip_safe ? "true" : "false")
                + ",\"max_virtual_displays\":" + std::to_string(caps.max_virtual_displays)
                + ",\"notes\":\"" + escape_json_string(caps.notes)
                + "\"},\"displays\":[";
            for (size_t i = 0; i < displays.size(); ++i) {
                if (i > 0U) {
                    body += ",";
                }
                body += format_vdisplay_json(displays[i]);
            }
            body += "]}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgVDisplayListResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgTeleportCommand) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string action_str = extract_json_string(json, "action");
            hive::proxy::TeleportAction action = hive::proxy::TeleportAction::kBeginDrag;
            if (!hive::proxy::parse_teleport_action(action_str, action)) {
                if (!send_error(client, "Invalid TELEPORT_COMMAND action")) {
                    break;
                }
                continue;
            }

            const uint64_t app_pid_raw = extract_json_uint64(json, "app_pid", 0ULL);
            const int64_t x_raw = extract_json_int64(json, "x", 0LL);
            const int64_t y_raw = extract_json_int64(json, "y", 0LL);
            const uint64_t width_raw = extract_json_uint64(json, "width", 0ULL);
            const uint64_t height_raw = extract_json_uint64(json, "height", 0ULL);
            const uint64_t dpi_raw = extract_json_uint64(json, "dpi_scale_milli", 1000ULL);

            if (app_pid_raw > 0xFFFFFFFFULL
                || x_raw < hive::proxy::kMinWindowCoord || x_raw > hive::proxy::kMaxWindowCoord
                || y_raw < hive::proxy::kMinWindowCoord || y_raw > hive::proxy::kMaxWindowCoord
                || width_raw > hive::proxy::kMaxWindowDim || height_raw > hive::proxy::kMaxWindowDim
                || dpi_raw > 0xFFFFFFFFULL) {
                if (!send_error(client, "TELEPORT_COMMAND geometry parameter out of range")) {
                    break;
                }
                continue;
            }

            hive::proxy::TeleportCommandRequest cmd{};
            cmd.action = action;
            cmd.window_id = extract_json_string(json, "window_id");
            cmd.owner_node_id = extract_json_string(json, "owner_node_id");
            cmd.host_node_id = extract_json_string(json, "host_node_id");
            cmd.target_display_id = extract_json_string(json, "target_display_id");
            cmd.vdisplay_key = extract_json_string(json, "vdisplay_key");
            cmd.app_pid = static_cast<uint32_t>(app_pid_raw);
            cmd.x = static_cast<int32_t>(x_raw);
            cmd.y = static_cast<int32_t>(y_raw);
            cmd.width = static_cast<uint32_t>(width_raw);
            cmd.height = static_cast<uint32_t>(height_raw);
            cmd.dpi_scale_milli = static_cast<uint32_t>(dpi_raw);

            if (cmd.action == hive::proxy::TeleportAction::kProvision) {
                hive::proxy::VirtualDisplayInfo vd_info{};
                if (cmd.vdisplay_key.empty() || !vdisplay_manager.find(cmd.vdisplay_key, vd_info)) {
                    if (!send_error(client, "Unknown vdisplay_key for provision")) {
                        break;
                    }
                    continue;
                }
            }

            if (cmd.action == hive::proxy::TeleportAction::kCommitRemote) {
                hive::proxy::TeleportWindowRecord existing{};
                const bool found_win = teleport_sm.find(cmd.window_id, existing);
                const std::string effective_host =
                    cmd.host_node_id.empty() && found_win ? existing.host_node_id : cmd.host_node_id;
                const std::string effective_vdisplay =
                    cmd.vdisplay_key.empty() && found_win ? existing.vdisplay_key : cmd.vdisplay_key;
                if (!effective_host.empty() && effective_host != cmd.owner_node_id) {
                    hive::proxy::VirtualDisplayInfo vd_info{};
                    if (effective_vdisplay.empty() || !vdisplay_manager.find(effective_vdisplay, vd_info)) {
                        if (!send_error(client, "Unknown vdisplay_key for commit_remote")) {
                            break;
                        }
                        continue;
                    }
                }
            }

            hive::proxy::TeleportWindowRecord rec{};
            std::string err;
            if (!teleport_sm.apply(cmd, rec, err)) {
                if (!send_error(client, err.empty() ? "TELEPORT_COMMAND rejected" : err)) {
                    break;
                }
                continue;
            }

            const std::string ack_body = format_teleport_window_json(rec);
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgProxyAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgTeleportStateReq) {
            const std::vector<hive::proxy::TeleportWindowRecord> windows = teleport_sm.list();
            std::string body = "{\"windows\":[";
            for (size_t i = 0; i < windows.size(); ++i) {
                if (i > 0U) {
                    body += ",";
                }
                body += format_teleport_window_json(windows[i]);
            }
            body += "]}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgTeleportStateResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgProxyWindowCreate) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const int64_t x_raw = extract_json_int64(json, "x", 0LL);
            const int64_t y_raw = extract_json_int64(json, "y", 0LL);
            const uint64_t width_raw = extract_json_uint64(json, "width", 640ULL);
            const uint64_t height_raw = extract_json_uint64(json, "height", 480ULL);
            const uint64_t dpi_raw = extract_json_uint64(json, "dpi_scale_milli", 1000ULL);
            if (x_raw < hive::proxy::kMinWindowCoord || x_raw > hive::proxy::kMaxWindowCoord
                || y_raw < hive::proxy::kMinWindowCoord || y_raw > hive::proxy::kMaxWindowCoord
                || width_raw > 0xFFFFFFFFULL || height_raw > 0xFFFFFFFFULL || dpi_raw > 0xFFFFFFFFULL) {
                if (!send_error(client, "PROXY_WINDOW_CREATE parameter out of range")) {
                    break;
                }
                continue;
            }

            hive::proxy::ProxyWindowSpec spec{};
            spec.window_id = extract_json_string(json, "window_id");
            spec.owner_node_id = extract_json_string(json, "owner_node_id");
            spec.title = extract_json_string(json, "title");
            spec.x = static_cast<int32_t>(x_raw);
            spec.y = static_cast<int32_t>(y_raw);
            spec.width = static_cast<uint32_t>(width_raw);
            spec.height = static_cast<uint32_t>(height_raw);
            spec.dpi_scale_milli = static_cast<uint32_t>(dpi_raw);
            spec.chroma444_enabled = extract_json_bool(json, "chroma444_enabled", false);
            spec.visible = extract_json_bool(json, "visible", true);
            spec.focused = extract_json_bool(json, "focused", true);
            spec.dry_run = extract_json_bool(json, "dry_run", true);

            hive::proxy::ProxyWindowInfo info{};
            std::string err;
            if (!proxy_windows.create(spec, info, err)) {
                if (!send_error(client, err.empty() ? "Failed to create proxy window" : err)) {
                    break;
                }
                continue;
            }

            const std::string ack_body = format_proxy_window_json(info);
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgProxyAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgProxyWindowUpdate) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const int64_t x_raw = extract_json_int64(json, "x", 0LL);
            const int64_t y_raw = extract_json_int64(json, "y", 0LL);
            const uint64_t width_raw = extract_json_uint64(json, "width", 640ULL);
            const uint64_t height_raw = extract_json_uint64(json, "height", 480ULL);
            if (x_raw < hive::proxy::kMinWindowCoord || x_raw > hive::proxy::kMaxWindowCoord
                || y_raw < hive::proxy::kMinWindowCoord || y_raw > hive::proxy::kMaxWindowCoord
                || width_raw > 0xFFFFFFFFULL || height_raw > 0xFFFFFFFFULL) {
                if (!send_error(client, "PROXY_WINDOW_UPDATE parameter out of range")) {
                    break;
                }
                continue;
            }

            hive::proxy::ProxyWindowUpdate upd{};
            upd.window_id = extract_json_string(json, "window_id");
            upd.x = static_cast<int32_t>(x_raw);
            upd.y = static_cast<int32_t>(y_raw);
            upd.width = static_cast<uint32_t>(width_raw);
            upd.height = static_cast<uint32_t>(height_raw);
            upd.visible = extract_json_bool(json, "visible", true);
            upd.focused = extract_json_bool(json, "focused", true);
            upd.present_frame = extract_json_bool(json, "present_frame", false);
            upd.frame_pts_us = extract_json_uint64(json, "frame_pts_us", 0ULL);

            hive::proxy::ProxyWindowInfo info{};
            std::string err;
            if (!proxy_windows.update(upd, info, err)) {
                if (!send_error(client, err.empty() ? "Failed to update proxy window" : err)) {
                    break;
                }
                continue;
            }
            popup_tree.reposition_for_parent(info.window_id, info.x, info.y);

            const std::string ack_body = format_proxy_window_json(info);
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgProxyAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgProxyWindowDestroy) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string window_id = extract_json_string(json, "window_id");
            if (!hive::proxy::is_valid_proxy_label(window_id)) {
                if (!send_error(client, "Invalid PROXY_WINDOW_DESTROY window_id")) {
                    break;
                }
                continue;
            }
            const bool destroyed = proxy_windows.destroy(window_id);
            if (destroyed) {
                popup_tree.dismiss_children(window_id);
            }
            const std::string ack_body = "{\"window_id\":\""
                + escape_json_string(window_id)
                + "\",\"destroyed\":" + std::string(destroyed ? "true" : "false") + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgProxyAck;
            ack.flags = 0;
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgProxyWindowListReq) {
            const hive::proxy::ProxyWindowCapabilities caps = proxy_windows.probe_capabilities();
            const std::vector<hive::proxy::ProxyWindowInfo> windows = proxy_windows.list();
            std::string body = "{\"capabilities\":{\"platform\":\""
                + escape_json_string(caps.platform)
                + "\",\"backend\":\"" + escape_json_string(caps.backend)
                + "\",\"gpu_compositor_available\":" + std::string(caps.gpu_compositor_available ? "true" : "false")
                + ",\"chroma444_shader_ready\":" + std::string(caps.chroma444_shader_ready ? "true" : "false")
                + ",\"sip_safe\":" + std::string(caps.sip_safe ? "true" : "false")
                + ",\"max_proxy_windows\":" + std::to_string(caps.max_proxy_windows)
                + ",\"notes\":\"" + escape_json_string(caps.notes)
                + "\"},\"windows\":[";
            for (size_t i = 0; i < windows.size(); ++i) {
                if (i > 0U) {
                    body += ",";
                }
                body += format_proxy_window_json(windows[i]);
            }
            body += "]}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgProxyWindowListResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgPopupSync) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string op = extract_json_string(json, "op");
            if (op == "upsert") {
                const int64_t ox_raw = extract_json_int64(json, "offset_x", 0LL);
                const int64_t oy_raw = extract_json_int64(json, "offset_y", 0LL);
                const uint64_t w_raw = extract_json_uint64(json, "width", 160ULL);
                const uint64_t h_raw = extract_json_uint64(json, "height", 120ULL);
                const uint64_t z_raw = extract_json_uint64(json, "z_order", 1ULL);
                if (ox_raw < hive::proxy::kMinWindowCoord || ox_raw > hive::proxy::kMaxWindowCoord
                    || oy_raw < hive::proxy::kMinWindowCoord || oy_raw > hive::proxy::kMaxWindowCoord
                    || w_raw > 0xFFFFFFFFULL || h_raw > 0xFFFFFFFFULL || z_raw > 0xFFFFULL) {
                    if (!send_error(client, "POPUP_SYNC parameter out of range")) {
                        break;
                    }
                    continue;
                }
                const std::string kind_str = extract_json_string(json, "kind");
                hive::proxy::PopupKind kind = hive::proxy::PopupKind::kContextMenu;
                if (!kind_str.empty() && !hive::proxy::parse_popup_kind(kind_str, kind)) {
                    if (!send_error(client, "Invalid POPUP_SYNC kind")) {
                        break;
                    }
                    continue;
                }

                hive::proxy::PopupWindowSpec spec{};
                spec.popup_id = extract_json_string(json, "popup_id");
                spec.parent_window_id = extract_json_string(json, "parent_window_id");
                spec.owner_node_id = extract_json_string(json, "owner_node_id");
                spec.kind = kind;
                spec.offset_x = static_cast<int32_t>(ox_raw);
                spec.offset_y = static_cast<int32_t>(oy_raw);
                spec.width = static_cast<uint32_t>(w_raw);
                spec.height = static_cast<uint32_t>(h_raw);
                spec.z_order = static_cast<uint16_t>(z_raw);
                spec.focusable = extract_json_bool(json, "focusable", true);
                spec.visible = extract_json_bool(json, "visible", true);
                spec.dry_run = extract_json_bool(json, "dry_run", true);

                hive::proxy::ProxyWindowInfo parent_info{};
                if (!proxy_windows.find(spec.parent_window_id, parent_info)) {
                    if (!send_error(client, "Parent proxy window not found")) {
                        break;
                    }
                    continue;
                }
                if (parent_info.owner_node_id != spec.owner_node_id) {
                    if (!send_error(client, "POPUP_SYNC owner_node_id does not match parent proxy window")) {
                        break;
                    }
                    continue;
                }

                hive::proxy::PopupWindowInfo popup_info{};
                std::string err;
                if (!popup_tree.upsert(spec, parent_info.x, parent_info.y, popup_info, err)) {
                    if (!send_error(client, err.empty() ? "Failed to upsert popup" : err)) {
                        break;
                    }
                    continue;
                }

                const std::string ack_body = format_popup_json(popup_info);
                hive::ipc::IpcFrame ack;
                ack.type = hive::ipc::kMsgProxyAck;
                ack.flags = 0;
                ack.payload.assign(ack_body.begin(), ack_body.end());
                if (!client.send_frame(ack, 2000)) {
                    break;
                }
                continue;
            }

            if (op == "dismiss") {
                const std::string popup_id = extract_json_string(json, "popup_id");
                if (!hive::proxy::is_valid_proxy_label(popup_id)) {
                    if (!send_error(client, "Invalid POPUP_SYNC popup_id")) {
                        break;
                    }
                    continue;
                }
                const bool dismissed = popup_tree.dismiss(popup_id);
                const std::string ack_body = "{\"popup_id\":\""
                    + escape_json_string(popup_id)
                    + "\",\"dismissed\":" + std::string(dismissed ? "true" : "false") + "}";
                hive::ipc::IpcFrame ack;
                ack.type = hive::ipc::kMsgProxyAck;
                ack.flags = 0;
                ack.payload.assign(ack_body.begin(), ack_body.end());
                if (!client.send_frame(ack, 2000)) {
                    break;
                }
                continue;
            }

            if (op == "list") {
                const std::string parent_window_id = extract_json_string(json, "parent_window_id");
                if (!parent_window_id.empty() && !hive::proxy::is_valid_proxy_label(parent_window_id)) {
                    if (!send_error(client, "Invalid POPUP_SYNC parent_window_id")) {
                        break;
                    }
                    continue;
                }
                const std::vector<hive::proxy::PopupWindowInfo> popups = popup_tree.list(parent_window_id);
                std::string body = "{\"popups\":[";
                for (size_t i = 0; i < popups.size(); ++i) {
                    if (i > 0U) {
                        body += ",";
                    }
                    body += format_popup_json(popups[i]);
                }
                body += "]}";
                hive::ipc::IpcFrame ack;
                ack.type = hive::ipc::kMsgProxyAck;
                ack.flags = 0;
                ack.payload.assign(body.begin(), body.end());
                if (!client.send_frame(ack, 2000)) {
                    break;
                }
                continue;
            }

            if (!send_error(client, "Unsupported POPUP_SYNC op")) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgDrmGuardCheckReq) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const uint64_t pid_raw = extract_json_uint64(json, "app_pid", 0ULL);
            const uint64_t black_raw = extract_json_uint64(json, "consecutive_black_frames", 0ULL);
            if (pid_raw > 0xFFFFFFFFULL || black_raw > 0xFFFFFFFFULL) {
                if (!send_error(client, "DRM_GUARD_CHECK_REQ parameter out of range")) {
                    break;
                }
                continue;
            }
            hive::proxy::DrmCheckInput input{};
            input.window_id = extract_json_string(json, "window_id");
            if (!hive::proxy::is_valid_proxy_label(input.window_id)) {
                if (!send_error(client, "Invalid DRM_GUARD_CHECK_REQ window_id")) {
                    break;
                }
                continue;
            }
            input.app_pid = static_cast<uint32_t>(pid_raw);
            input.process_name = extract_json_string(json, "process_name");
            input.title = extract_json_string(json, "title");
            input.display_affinity_protected = extract_json_bool(json, "display_affinity_protected", false);
            input.hdcp_active = extract_json_bool(json, "hdcp_active", false);
            input.consecutive_black_frames = static_cast<uint32_t>(black_raw);
            input.dry_run = extract_json_bool(json, "dry_run", true);

            const hive::proxy::DrmGuardResult res = hive::proxy::check_window_drm_guard(std::move(input));
            const std::string body = format_drm_guard_json(res);
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgDrmGuardCheckResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgLayoutConfigLoad) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string conf_text = extract_json_string(json, "conf_text");
            const bool dry_run = extract_json_bool(json, "dry_run", true);
            std::vector<std::string> warnings;
            std::string err;
            if (!layout_engine.load_config_text(conf_text, warnings, err)) {
                if (!send_error(client, err.empty() ? "Invalid hive.conf" : err)) {
                    break;
                }
                continue;
            }
            const hive::layout::LayoutApplyPlan plan = layout_engine.recalculate_plan();
            size_t applied_count = 0;
            if (!platform_tiler.apply_plan(plan, dry_run, applied_count, err)) {
                if (!send_error(client, err.empty() ? "Failed to apply layout plan" : err)) {
                    break;
                }
                continue;
            }
            platform_tiler.start_observer(layout_engine.config().binds, dry_run);
            std::string warnings_json = "[";
            for (size_t i = 0; i < warnings.size(); ++i) {
                if (i > 0U) {
                    warnings_json += ",";
                }
                warnings_json += "\"" + escape_json_string(warnings[i]) + "\"";
            }
            warnings_json += "]";
            const auto& cfg = layout_engine.config();
            const std::string body = "{\"ok\":true,\"layout\":\""
                + std::string(hive::layout::layout_mode_to_string(cfg.general.layout))
                + "\",\"gaps_in\":" + std::to_string(cfg.general.gaps_in)
                + ",\"gaps_out\":" + std::to_string(cfg.general.gaps_out)
                + ",\"border_size\":" + std::to_string(cfg.general.border_size)
                + ",\"applied_count\":" + std::to_string(applied_count)
                + ",\"warnings\":" + warnings_json
                + ",\"active_border\":" + format_active_border_json(plan.active_border)
                + ",\"placements\":" + format_placements_array_json(plan.placements) + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgLayoutAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgLayoutMonitorSet) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string op = extract_json_string(json, "op");
            const std::string monitor_id = extract_json_string(json, "monitor_id");
            if (op == "remove") {
                if (!hive::layout::is_valid_layout_label(monitor_id)) {
                    if (!send_error(client, "Invalid LAYOUT_MONITOR_SET monitor_id")) {
                        break;
                    }
                    continue;
                }
                const bool removed = layout_engine.remove_monitor(monitor_id);
                const hive::layout::LayoutApplyPlan plan = layout_engine.recalculate_plan();
                const std::string body = "{\"ok\":true,\"op\":\"remove\",\"monitor_id\":\""
                    + escape_json_string(monitor_id)
                    + "\",\"removed\":" + std::string(removed ? "true" : "false")
                    + ",\"monitor_count\":" + std::to_string(layout_engine.monitors().size())
                    + ",\"placements\":" + format_placements_array_json(plan.placements) + "}";
                hive::ipc::IpcFrame ack;
                ack.type = hive::ipc::kMsgLayoutAck;
                ack.flags = 0;
                ack.payload.assign(body.begin(), body.end());
                if (!client.send_frame(ack, 2000)) {
                    break;
                }
                continue;
            }
            if (op != "upsert") {
                if (!send_error(client, "Unsupported LAYOUT_MONITOR_SET op")) {
                    break;
                }
                continue;
            }
            const int64_t x_raw = extract_json_int64(json, "x", 0LL);
            const int64_t y_raw = extract_json_int64(json, "y", 0LL);
            const uint64_t w_raw = extract_json_uint64(json, "width", 0ULL);
            const uint64_t h_raw = extract_json_uint64(json, "height", 0ULL);
            const uint64_t dpi_raw = extract_json_uint64(json, "dpi_scale_milli", 1000ULL);
            const uint64_t hz_raw = extract_json_uint64(json, "refresh_hz", 60ULL);
            const int64_t ws_raw = extract_json_int64(json, "active_workspace", 1LL);
            if (x_raw < -65536LL || x_raw > 65536LL || y_raw < -65536LL || y_raw > 65536LL
                || w_raw == 0ULL || w_raw > 16384ULL || h_raw == 0ULL || h_raw > 16384ULL
                || dpi_raw < 500ULL || dpi_raw > 4000ULL || hz_raw == 0ULL || hz_raw > 480ULL) {
                if (!send_error(client, "LAYOUT_MONITOR_SET dimensions out of bounds")) {
                    break;
                }
                continue;
            }
            if (ws_raw < hive::layout::kMinWorkspaceId || ws_raw > hive::layout::kMaxWorkspaceId) {
                if (!send_error(client, "LAYOUT_MONITOR_SET active_workspace out of range")) {
                    break;
                }
                continue;
            }
            hive::layout::MonitorArea mon{};
            mon.monitor_id = monitor_id;
            mon.node_id = extract_json_string(json, "node_id");
            mon.work_area = hive::layout::Rect{
                static_cast<int32_t>(x_raw),
                static_cast<int32_t>(y_raw),
                static_cast<uint32_t>(w_raw),
                static_cast<uint32_t>(h_raw)
            };
            mon.dpi_scale_milli = static_cast<uint32_t>(dpi_raw);
            mon.refresh_hz = static_cast<uint32_t>(hz_raw);
            mon.active_workspace = static_cast<int32_t>(ws_raw);
            std::string err;
            if (!layout_engine.upsert_monitor(mon, err)) {
                if (!send_error(client, err.empty() ? "Failed to upsert monitor" : err)) {
                    break;
                }
                continue;
            }
            const hive::layout::LayoutApplyPlan plan = layout_engine.recalculate_plan();
            const std::string body = "{\"ok\":true,\"op\":\"upsert\",\"monitor_id\":\""
                + escape_json_string(mon.monitor_id)
                + "\",\"monitor_count\":" + std::to_string(layout_engine.monitors().size())
                + ",\"active_border\":" + format_active_border_json(plan.active_border)
                + ",\"placements\":" + format_placements_array_json(plan.placements) + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgLayoutAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgLayoutWindowSync) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string op = extract_json_string(json, "op");
            const std::string window_id = extract_json_string(json, "window_id");
            const bool dry_run = extract_json_bool(json, "dry_run", true);
            std::string err;
            if (op == "remove") {
                if (!hive::layout::is_valid_layout_label(window_id)) {
                    if (!send_error(client, "Invalid LAYOUT_WINDOW_SYNC window_id")) {
                        break;
                    }
                    continue;
                }
                const bool removed = layout_engine.remove_window(window_id);
                const hive::layout::LayoutApplyPlan plan = layout_engine.recalculate_plan();
                size_t applied_count = 0;
                if (!platform_tiler.apply_plan(plan, dry_run, applied_count, err)) {
                    if (!send_error(client, err.empty() ? "Failed to apply layout plan" : err)) {
                        break;
                    }
                    continue;
                }
                const std::string body = "{\"ok\":true,\"op\":\"remove\",\"window_id\":\""
                    + escape_json_string(window_id)
                    + "\",\"removed\":" + std::string(removed ? "true" : "false")
                    + ",\"focused_window_id\":\"" + escape_json_string(layout_engine.focused_window_id())
                    + "\",\"applied_count\":" + std::to_string(applied_count)
                    + ",\"active_border\":" + format_active_border_json(plan.active_border)
                    + ",\"placements\":" + format_placements_array_json(plan.placements) + "}";
                hive::ipc::IpcFrame ack;
                ack.type = hive::ipc::kMsgLayoutAck;
                ack.flags = 0;
                ack.payload.assign(body.begin(), body.end());
                if (!client.send_frame(ack, 2000)) {
                    break;
                }
                continue;
            }
            if (op != "add" && op != "update") {
                if (!send_error(client, "Unsupported LAYOUT_WINDOW_SYNC op")) {
                    break;
                }
                continue;
            }
            const int64_t ws_raw = extract_json_int64(json, "workspace_id", 1LL);
            if (ws_raw < hive::layout::kMinWorkspaceId || ws_raw > hive::layout::kMaxWorkspaceId) {
                if (!send_error(client, "LAYOUT_WINDOW_SYNC workspace_id must be in 1..99")) {
                    break;
                }
                continue;
            }
            hive::layout::LayoutWindow win{};
            win.window_id = window_id;
            win.owner_node_id = extract_json_string(json, "owner_node_id");
            win.monitor_id = extract_json_string(json, "monitor_id");
            win.workspace_id = static_cast<int32_t>(ws_raw);
            win.is_proxy = extract_json_bool(json, "is_proxy", false);
            win.floating = extract_json_bool(json, "floating", false);
            win.fullscreen = extract_json_bool(json, "fullscreen", false);
            win.native_handle = extract_json_uint64(json, "native_handle", 0ULL);
            const bool ok = (op == "add")
                ? layout_engine.add_window(win, err)
                : layout_engine.update_window(win, err);
            if (!ok) {
                if (!send_error(client, err.empty() ? "Failed to sync layout window" : err)) {
                    break;
                }
                continue;
            }
            const hive::layout::LayoutApplyPlan plan = layout_engine.recalculate_plan();
            size_t applied_count = 0;
            if (!platform_tiler.apply_plan(plan, dry_run, applied_count, err)) {
                if (!send_error(client, err.empty() ? "Failed to apply layout plan" : err)) {
                    break;
                }
                continue;
            }
            platform_tiler.start_observer(layout_engine.config().binds, dry_run);
            const std::string body = "{\"ok\":true,\"op\":\"" + escape_json_string(op)
                + "\",\"window_id\":\"" + escape_json_string(win.window_id)
                + "\",\"focused_window_id\":\"" + escape_json_string(layout_engine.focused_window_id())
                + "\",\"active_workspace\":" + std::to_string(layout_engine.active_workspace())
                + ",\"applied_count\":" + std::to_string(applied_count)
                + ",\"active_border\":" + format_active_border_json(plan.active_border)
                + ",\"placements\":" + format_placements_array_json(plan.placements) + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgLayoutAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgLayoutDispatch) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string dispatcher = extract_json_string(json, "dispatcher");
            const std::string arg = extract_json_string(json, "arg");
            const bool dry_run = extract_json_bool(json, "dry_run", true);
            const hive::layout::DispatchResult d_res = layout_engine.dispatch(dispatcher, arg, dry_run);
            if (!d_res.ok) {
                if (!send_error(client, d_res.error.empty() ? "Layout dispatch failed" : d_res.error)) {
                    break;
                }
                continue;
            }
            size_t applied_count = 0;
            std::string err;
            if (!platform_tiler.apply_plan(d_res.plan, dry_run, applied_count, err)) {
                if (!send_error(client, err.empty() ? "Failed to apply layout plan" : err)) {
                    break;
                }
                continue;
            }
            const std::string body = "{\"ok\":true,\"dispatcher\":\"" + escape_json_string(dispatcher)
                + "\",\"focused_window_id\":\"" + escape_json_string(d_res.focused_window_id)
                + "\",\"active_monitor_id\":\"" + escape_json_string(d_res.active_monitor_id)
                + "\",\"active_workspace\":" + std::to_string(d_res.active_workspace)
                + ",\"edge_escape_dir\":\"" + escape_json_string(d_res.edge_escape_dir)
                + "\",\"layout\":\"" + std::string(hive::layout::layout_mode_to_string(layout_engine.config().general.layout))
                + "\",\"applied_count\":" + std::to_string(applied_count)
                + ",\"active_border\":" + format_active_border_json(d_res.plan.active_border)
                + ",\"placements\":" + format_placements_array_json(d_res.plan.placements) + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgLayoutAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgLayoutStateReq) {
            const hive::layout::TilerCapabilities caps = platform_tiler.probe_capabilities();
            const hive::layout::LayoutApplyPlan plan = layout_engine.recalculate_plan();
            const auto mons = layout_engine.monitors();
            std::string mons_json = "[";
            for (size_t i = 0; i < mons.size(); ++i) {
                if (i > 0U) {
                    mons_json += ",";
                }
                mons_json += "{\"monitor_id\":\"" + escape_json_string(mons[i].monitor_id)
                    + "\",\"node_id\":\"" + escape_json_string(mons[i].node_id)
                    + "\",\"work_area\":" + format_rect_json(mons[i].work_area)
                    + ",\"dpi_scale_milli\":" + std::to_string(mons[i].dpi_scale_milli)
                    + ",\"refresh_hz\":" + std::to_string(mons[i].refresh_hz)
                    + ",\"active_workspace\":" + std::to_string(mons[i].active_workspace) + "}";
            }
            mons_json += "]";
            const std::string caps_json = "{\"platform\":\"" + escape_json_string(caps.platform)
                + "\",\"backend\":\"" + escape_json_string(caps.backend)
                + "\",\"sip_safe\":" + std::string(caps.sip_safe ? "true" : "false")
                + ",\"snap_native_windows\":" + std::string(caps.snap_native_windows ? "true" : "false")
                + ",\"instant_virtual_workspaces\":" + std::string(caps.instant_virtual_workspaces ? "true" : "false")
                + ",\"supports_active_border_overlay\":" + std::string(caps.supports_active_border_overlay ? "true" : "false")
                + ",\"accessibility_trusted\":" + std::string(caps.accessibility_trusted ? "true" : "false")
                + ",\"notes\":\"" + escape_json_string(caps.notes) + "\"}";
            const std::string body = "{\"layout\":\""
                + std::string(hive::layout::layout_mode_to_string(layout_engine.config().general.layout))
                + "\",\"focused_window_id\":\"" + escape_json_string(layout_engine.focused_window_id())
                + "\",\"active_monitor_id\":\"" + escape_json_string(layout_engine.active_monitor_id())
                + "\",\"active_workspace\":" + std::to_string(layout_engine.active_workspace())
                + ",\"capabilities\":" + caps_json
                + ",\"monitors\":" + mons_json
                + ",\"active_border\":" + format_active_border_json(plan.active_border)
                + ",\"placements\":" + format_placements_array_json(plan.placements) + "}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgLayoutStateResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgLayoutBezierEvalReq) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string curve = extract_json_string(json, "curve");
            const double x = extract_json_double(json, "x", std::numeric_limits<double>::quiet_NaN());
            double y = 0.0;
            std::string err;
            if (!layout_engine.config().beziers.try_eval(curve, x, y, err)) {
                if (!send_error(client, err.empty() ? "Bezier eval failed" : err)) {
                    break;
                }
                continue;
            }
            const std::string body = "{\"curve\":\"" + escape_json_string(curve)
                + "\",\"x\":" + format_double_json(x)
                + ",\"y\":" + format_double_json(y) + "}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgLayoutBezierEvalResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        auto format_vfs_stub_json = [&](const hive::transfer::VirtualFileStubInfo& info) -> std::string {
            return "{\"stub_id\":\"" + escape_json_string(info.stub_id)
                + "\",\"owner_node_id\":\"" + escape_json_string(info.owner_node_id)
                + "\",\"display_name\":\"" + escape_json_string(info.display_name)
                + "\",\"file_size_bytes\":" + std::to_string(info.file_size_bytes)
                + ",\"chunk_size_bytes\":" + std::to_string(info.chunk_size_bytes)
                + ",\"sha256_hex\":\"" + escape_json_string(info.sha256_hex)
                + "\",\"mime_type\":\"" + escape_json_string(info.mime_type)
                + "\",\"state\":\"" + std::string(hive::transfer::stub_state_name(info.state))
                + "\",\"bytes_hydrated\":" + std::to_string(info.bytes_hydrated)
                + ",\"hydrated_range_count\":" + std::to_string(info.hydrated_range_count)
                + ",\"virtual_path\":\"" + escape_json_string(info.virtual_path)
                + "\",\"backend\":\"" + escape_json_string(info.backend)
                + "\",\"dry_run\":" + std::string(info.dry_run ? "true" : "false") + "}";
        };

        if (req.type == hive::ipc::kMsgVfsStubCreate) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            hive::transfer::VirtualFileStubSpec spec{};
            spec.stub_id = extract_json_string(json, "stub_id");
            spec.owner_node_id = extract_json_string(json, "owner_node_id");
            spec.display_name = extract_json_string(json, "display_name");
            spec.file_size_bytes = extract_json_uint64(json, "file_size_bytes", 0ULL);
            const uint64_t chunk_raw = extract_json_uint64(
                json,
                "chunk_size_bytes",
                static_cast<uint64_t>(hive::transfer::kDefaultChunkBytes)
            );
            if (chunk_raw < static_cast<uint64_t>(hive::transfer::kMinChunkBytes)
                || chunk_raw > static_cast<uint64_t>(hive::transfer::kMaxChunkBytes)) {
                if (!send_error(client, "chunk_size_bytes out of bounds (4 KiB..4 MiB)")) {
                    break;
                }
                continue;
            }
            spec.chunk_size_bytes = static_cast<uint32_t>(chunk_raw);
            spec.sha256_hex = extract_json_string(json, "sha256_hex");
            spec.mime_type = extract_json_string(json, "mime_type");
            spec.dry_run = extract_json_bool(json, "dry_run", true);

            hive::transfer::VirtualFileStubInfo info{};
            std::string err;
            if (!vfs_registry.register_stub(spec, info, err)) {
                if (!send_error(client, err.empty() ? "Failed to register virtual file stub" : err)) {
                    break;
                }
                continue;
            }
            const std::string body = format_vfs_stub_json(info);
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgVfsAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgVfsStubHydrate) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string stub_id = extract_json_string(json, "stub_id");
            const uint64_t offset = extract_json_uint64(json, "offset", 0ULL);
            const uint64_t length = extract_json_uint64(json, "length", 0ULL);
            hive::transfer::VirtualFileStubInfo info{};
            std::string err;
            if (!vfs_registry.record_range_hydrated(stub_id, offset, length, info, err)) {
                if (!send_error(client, err.empty() ? "Failed to record hydrated range" : err)) {
                    break;
                }
                continue;
            }
            const std::string body = format_vfs_stub_json(info);
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgVfsAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgVfsStubMissingReq) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string stub_id = extract_json_string(json, "stub_id");
            const uint64_t offset = extract_json_uint64(json, "offset", 0ULL);
            const uint64_t length = extract_json_uint64(json, "length", 0ULL);
            std::vector<hive::transfer::ByteRange> missing;
            std::string err;
            if (!vfs_registry.compute_missing_ranges(stub_id, offset, length, missing, err)) {
                if (!send_error(client, err.empty() ? "Failed to compute missing ranges" : err)) {
                    break;
                }
                continue;
            }
            std::string missing_json = "[";
            for (size_t i = 0; i < missing.size(); ++i) {
                if (i > 0U) {
                    missing_json += ",";
                }
                missing_json += "{\"offset\":" + std::to_string(missing[i].offset)
                    + ",\"length\":" + std::to_string(missing[i].length) + "}";
            }
            missing_json += "]";
            const std::string body = "{\"stub_id\":\"" + escape_json_string(stub_id)
                + "\",\"missing\":" + missing_json + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgVfsAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgVfsStubRemove) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string stub_id = extract_json_string(json, "stub_id");
            const bool dry_run = extract_json_bool(json, "dry_run", true);
            const bool removed = vfs_registry.remove_stub(stub_id, dry_run);
            const std::string body = "{\"stub_id\":\"" + escape_json_string(stub_id)
                + "\",\"removed\":" + std::string(removed ? "true" : "false") + "}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgVfsAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgVfsListReq) {
            const hive::transfer::VirtualFsCapabilities caps = vfs_registry.probe_capabilities();
            const auto stubs = vfs_registry.list();
            std::string stubs_json = "[";
            for (size_t i = 0; i < stubs.size(); ++i) {
                if (i > 0U) {
                    stubs_json += ",";
                }
                stubs_json += format_vfs_stub_json(stubs[i]);
            }
            stubs_json += "]";
            const std::string caps_json = "{\"platform\":\"" + escape_json_string(caps.platform)
                + "\",\"backend\":\"" + escape_json_string(caps.backend)
                + "\",\"provider_available\":" + std::string(caps.provider_available ? "true" : "false")
                + ",\"sip_safe\":" + std::string(caps.sip_safe ? "true" : "false")
                + ",\"kernel_intact\":" + std::string(caps.kernel_intact ? "true" : "false")
                + ",\"supports_on_demand_hydration\":" + std::string(caps.supports_on_demand_hydration ? "true" : "false")
                + ",\"notes\":\"" + escape_json_string(caps.notes) + "\"}";
            const std::string body = "{\"capabilities\":" + caps_json + ",\"stubs\":" + stubs_json + "}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgVfsListResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgHyprlandProbeReq) {
            const auto hw = hive::linux_native::probe_linux_hardware_capabilities();
            const auto session = hive::linux_native::HyprlandIpcClient::detect_session();
            const bool hypr_active = hw.hyprland_active && session.socket_available;
            const std::string body = "{\"platform\":\"" + escape_json_string(hw.platform)
                + "\",\"wayland_session\":" + std::string(hw.wayland_session ? "true" : "false")
                + ",\"hyprland_active\":" + std::string(hypr_active ? "true" : "false")
                + ",\"delegate_wm_to_hyprland\":" + std::string(hypr_active ? "true" : "false")
                + ",\"aquamarine_headless_ready\":" + std::string(hw.aquamarine_headless_ready ? "true" : "false")
                + ",\"capture_backend\":\"" + escape_json_string(hw.capture_backend)
                + "\",\"encoder_backend\":\"" + escape_json_string(hw.encoder_backend)
                + "\",\"decoder_backend\":\"" + escape_json_string(hw.decoder_backend)
                + "\",\"audio_backend\":\"" + escape_json_string(hw.audio_backend)
                + "\",\"input_backend\":\"" + escape_json_string(hw.input_backend)
                + "\",\"dri_render_node\":" + std::string(hw.dri_render_node ? "true" : "false")
                + ",\"nvidia_device\":" + std::string(hw.nvidia_device ? "true" : "false")
                + ",\"pipewire_socket\":" + std::string(hw.pipewire_socket ? "true" : "false")
                + ",\"uinput_writable\":" + std::string(hw.uinput_writable ? "true" : "false")
                + ",\"libei_ready\":" + std::string(hw.libei_ready ? "true" : "false")
                + ",\"fuse_device\":" + std::string(hw.fuse_device ? "true" : "false")
                + ",\"notes\":\"" + escape_json_string(hw.notes) + "\"}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgHyprlandProbeResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgHyprlandDispatchReq) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            const std::string command = extract_json_string(json, "command");
            const bool dry_run = extract_json_bool(json, "dry_run", true);
            if (!hive::linux_native::is_safe_single_hypr_command(command)) {
                if (!send_error(client, "Unsafe or invalid Hyprland command")) {
                    break;
                }
                continue;
            }

            std::string body;
            if (dry_run) {
                body = "{\"dispatched\":false,\"dry_run\":true,\"command\":\""
                    + escape_json_string(command) + "\",\"response\":\"dry-run-ok\"}";
            } else {
                const auto session = hive::linux_native::HyprlandIpcClient::detect_session();
                if (!session.socket_available) {
                    if (!send_error(client, "Hyprland .socket.sock is not active")) {
                        break;
                    }
                    continue;
                }
                std::string hypr_resp;
                std::string hypr_err;
                if (!hive::linux_native::HyprlandIpcClient::send_command(
                        session.command_socket_path,
                        command,
                        hypr_resp,
                        hypr_err
                    )) {
                    if (!send_error(client, hypr_err.empty() ? "Hyprland dispatch failed" : hypr_err)) {
                        break;
                    }
                    continue;
                }
                body = "{\"dispatched\":true,\"dry_run\":false,\"command\":\""
                    + escape_json_string(command) + "\",\"response\":\""
                    + escape_json_string(hypr_resp) + "\"}";
            }

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgHyprlandAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgHyprlandMonitorsReq) {
            const auto session = hive::linux_native::HyprlandIpcClient::detect_session();
            bool hypr_active = false;
            std::string raw_monitors = "[]";
            if (session.socket_available) {
                std::string hypr_resp;
                std::string hypr_err;
                if (hive::linux_native::HyprlandIpcClient::send_command(
                        session.command_socket_path,
                        "j/monitors",
                        hypr_resp,
                        hypr_err
                    )) {
                    hypr_active = true;
                    raw_monitors = hypr_resp.empty() ? "[]" : hypr_resp;
                }
            }
            const std::string body = "{\"hyprland_active\":" + std::string(hypr_active ? "true" : "false")
                + ",\"raw_monitors_json\":\"" + escape_json_string(raw_monitors) + "\"}";
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgHyprlandAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgAndroidViewportSet) {
            const std::string json(req.payload.begin(), req.payload.end());
            const uint64_t raw_panel_w = extract_json_uint64(json, "panel_width_px", 1440ULL);
            const uint64_t raw_panel_h = extract_json_uint64(json, "panel_height_px", 3088ULL);
            const uint64_t raw_dpi = extract_json_uint64(json, "dpi", 500ULL);
            const uint64_t raw_refresh = extract_json_uint64(json, "refresh_hz", 120ULL);
            const uint64_t raw_rot = extract_json_uint64(json, "rotation_deg", 0ULL);
            const uint64_t raw_crop_x = extract_json_uint64(json, "crop_x", 0ULL);
            const uint64_t raw_crop_y = extract_json_uint64(json, "crop_y", 0ULL);
            const uint64_t raw_crop_w = extract_json_uint64(json, "crop_width", 0ULL);
            const uint64_t raw_crop_h = extract_json_uint64(json, "crop_height", 0ULL);

            if (raw_panel_w > 0xFFFFFFFFULL || raw_panel_h > 0xFFFFFFFFULL
                || raw_dpi > 0xFFFFFFFFULL || raw_refresh > 0xFFFFFFFFULL
                || raw_rot > 360ULL || raw_crop_x > 0xFFFFFFFFULL
                || raw_crop_y > 0xFFFFFFFFULL || raw_crop_w > 0xFFFFFFFFULL
                || raw_crop_h > 0xFFFFFFFFULL) {
                if (!send_error(client, "Android viewport numeric field out of range")) {
                    break;
                }
                continue;
            }

            hive::mobile::AndroidViewportSpec spec{};
            spec.device_serial = extract_json_string(json, "device_serial");
            spec.node_id = extract_json_string(json, "node_id");
            spec.panel_width_px = static_cast<uint32_t>(raw_panel_w);
            spec.panel_height_px = static_cast<uint32_t>(raw_panel_h);
            spec.dpi = static_cast<uint32_t>(raw_dpi);
            spec.refresh_hz = static_cast<uint32_t>(raw_refresh);
            spec.rotation_deg = static_cast<uint16_t>(raw_rot);
            spec.safe_area.x = static_cast<uint32_t>(raw_crop_x);
            spec.safe_area.y = static_cast<uint32_t>(raw_crop_y);
            spec.safe_area.width = static_cast<uint32_t>(raw_crop_w);
            spec.safe_area.height = static_cast<uint32_t>(raw_crop_h);
            spec.dry_run = extract_json_bool(json, "dry_run", true);

            hive::mobile::AndroidViewportRecord rec{};
            std::string err;
            if (!android_viewports.upsert(spec, rec, err)) {
                if (!send_error(client, err.empty() ? "Invalid Android viewport spec" : err)) {
                    break;
                }
                continue;
            }

            std::ostringstream oss;
            oss.imbue(std::locale::classic());
            oss << std::fixed << std::setprecision(4)
                << "{\"device_serial\":\"" << escape_json_string(rec.spec.device_serial) << "\""
                << ",\"node_id\":\"" << escape_json_string(rec.spec.node_id) << "\""
                << ",\"panel_width_px\":" << rec.spec.panel_width_px
                << ",\"panel_height_px\":" << rec.spec.panel_height_px
                << ",\"dpi\":" << rec.spec.dpi
                << ",\"refresh_hz\":" << rec.spec.refresh_hz
                << ",\"rotation_deg\":" << rec.spec.rotation_deg
                << ",\"crop_x\":" << rec.geometry.normalized_crop.x
                << ",\"crop_y\":" << rec.geometry.normalized_crop.y
                << ",\"crop_width\":" << rec.geometry.normalized_crop.width
                << ",\"crop_height\":" << rec.geometry.normalized_crop.height
                << ",\"dry_run\":" << (rec.spec.dry_run ? "true" : "false")
                << ",\"stream_width_px\":" << rec.geometry.stream_width_px
                << ",\"stream_height_px\":" << rec.geometry.stream_height_px
                << ",\"physical_width_mm\":" << rec.geometry.physical_width_mm
                << ",\"physical_height_mm\":" << rec.geometry.physical_height_mm
                << ",\"usable_area_ratio\":" << rec.geometry.usable_area_ratio
                << "}";
            const std::string body = oss.str();

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgAndroidAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgAndroidViewportRemove) {
            const std::string json(req.payload.begin(), req.payload.end());
            const std::string device_serial = extract_json_string(json, "device_serial");
            if (!hive::mobile::is_valid_adb_serial(device_serial)) {
                if (!send_error(client, "Invalid ADB device serial")) {
                    break;
                }
                continue;
            }
            const bool removed = android_viewports.remove(device_serial);
            const std::string body = "{\"device_serial\":\"" + escape_json_string(device_serial)
                + "\",\"removed\":" + (removed ? "true" : "false") + "}";

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgAndroidAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgAndroidViewportListReq) {
            const auto list = android_viewports.list();
            std::ostringstream oss;
            oss.imbue(std::locale::classic());
            oss << std::fixed << std::setprecision(4) << "{\"viewports\":[";
            for (size_t i = 0U; i < list.size(); ++i) {
                if (i > 0U) {
                    oss << ',';
                }
                const auto& rec = list[i];
                oss << "{\"device_serial\":\"" << escape_json_string(rec.spec.device_serial) << "\""
                    << ",\"node_id\":\"" << escape_json_string(rec.spec.node_id) << "\""
                    << ",\"panel_width_px\":" << rec.spec.panel_width_px
                    << ",\"panel_height_px\":" << rec.spec.panel_height_px
                    << ",\"dpi\":" << rec.spec.dpi
                    << ",\"refresh_hz\":" << rec.spec.refresh_hz
                    << ",\"rotation_deg\":" << rec.spec.rotation_deg
                    << ",\"crop_x\":" << rec.geometry.normalized_crop.x
                    << ",\"crop_y\":" << rec.geometry.normalized_crop.y
                    << ",\"crop_width\":" << rec.geometry.normalized_crop.width
                    << ",\"crop_height\":" << rec.geometry.normalized_crop.height
                    << ",\"dry_run\":" << (rec.spec.dry_run ? "true" : "false")
                    << ",\"stream_width_px\":" << rec.geometry.stream_width_px
                    << ",\"stream_height_px\":" << rec.geometry.stream_height_px
                    << ",\"physical_width_mm\":" << rec.geometry.physical_width_mm
                    << ",\"physical_height_mm\":" << rec.geometry.physical_height_mm
                    << ",\"usable_area_ratio\":" << rec.geometry.usable_area_ratio
                    << "}";
            }
            oss << "]}";
            const std::string body = oss.str();

            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgAndroidViewportListResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgAppleUsbmuxProbeReq) {
            const auto caps = hive::mobile::probe_usbmux_capabilities();
            std::ostringstream oss;
            oss.imbue(std::locale::classic());
            oss << "{\"platform\":\"" << escape_json_string(caps.platform) << "\""
                << ",\"endpoint\":\"" << escape_json_string(caps.endpoint) << "\""
                << ",\"daemon_available\":" << (caps.daemon_available ? "true" : "false")
                << ",\"videotoolbox_hw_ready\":" << (caps.videotoolbox_hw_ready ? "true" : "false")
                << ",\"sip_safe\":" << (caps.sip_safe ? "true" : "false")
                << ",\"notes\":\"" << escape_json_string(caps.notes) << "\""
                << "}";
            const std::string body = oss.str();

            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgAppleUsbmuxProbeResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgAppleDeviceRegister) {
            const std::string json(req.payload.begin(), req.payload.end());
            const uint64_t raw_w = extract_json_uint64(json, "width_px", 2732ULL);
            const uint64_t raw_h = extract_json_uint64(json, "height_px", 2048ULL);
            const uint64_t raw_dpi = extract_json_uint64(json, "dpi", 264ULL);
            const uint64_t raw_hz = extract_json_uint64(json, "refresh_hz", 120ULL);
            const uint64_t raw_port = extract_json_uint64(json, "usbmux_port", 47821ULL);

            if (raw_w > 0xFFFFFFFFULL || raw_h > 0xFFFFFFFFULL
                || raw_dpi > 0xFFFFFFFFULL || raw_hz > 0xFFFFFFFFULL
                || raw_port > 65535ULL) {
                if (!send_error(client, "Apple device numeric field out of range")) {
                    break;
                }
                continue;
            }

            hive::mobile::AppleDeviceSessionSpec spec{};
            spec.udid = extract_json_string(json, "udid");
            spec.node_id = extract_json_string(json, "node_id");
            spec.device_name = extract_json_string(json, "device_name");
            spec.width_px = static_cast<uint32_t>(raw_w);
            spec.height_px = static_cast<uint32_t>(raw_h);
            spec.dpi = static_cast<uint32_t>(raw_dpi);
            spec.refresh_hz = static_cast<uint32_t>(raw_hz);
            spec.usbmux_port = static_cast<uint16_t>(raw_port);
            const std::string codec = extract_json_string(json, "codec");
            spec.codec = codec.empty() ? "hevc" : codec;
            spec.dry_run = extract_json_bool(json, "dry_run", true);

            hive::mobile::AppleDeviceSessionRecord rec{};
            std::string err;
            if (!universal_clients.upsert_apple(spec, rec, err)) {
                if (!send_error(client, err.empty() ? "Invalid Apple device session" : err)) {
                    break;
                }
                continue;
            }

            std::ostringstream oss;
            oss.imbue(std::locale::classic());
            oss << std::fixed << std::setprecision(4)
                << "{\"kind\":\"apple\""
                << ",\"udid\":\"" << escape_json_string(rec.spec.udid) << "\""
                << ",\"node_id\":\"" << escape_json_string(rec.spec.node_id) << "\""
                << ",\"device_name\":\"" << escape_json_string(rec.spec.device_name) << "\""
                << ",\"width_px\":" << rec.spec.width_px
                << ",\"height_px\":" << rec.spec.height_px
                << ",\"dpi\":" << rec.spec.dpi
                << ",\"refresh_hz\":" << rec.spec.refresh_hz
                << ",\"usbmux_port\":" << rec.spec.usbmux_port
                << ",\"codec\":\"" << escape_json_string(rec.spec.codec) << "\""
                << ",\"dry_run\":" << (rec.spec.dry_run ? "true" : "false")
                << ",\"stream_width_px\":" << rec.stream_width_px
                << ",\"stream_height_px\":" << rec.stream_height_px
                << ",\"physical_width_mm\":" << rec.physical_width_mm
                << ",\"physical_height_mm\":" << rec.physical_height_mm
                << "}";
            const std::string body = oss.str();

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgUniversalClientsAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgWebClientRegister) {
            const std::string json(req.payload.begin(), req.payload.end());
            const uint64_t raw_w = extract_json_uint64(json, "width_px", 1920ULL);
            const uint64_t raw_h = extract_json_uint64(json, "height_px", 1080ULL);
            const uint64_t raw_scale = extract_json_uint64(json, "dpi_scale_milli", 1000ULL);
            const uint64_t raw_hz = extract_json_uint64(json, "refresh_hz", 60ULL);

            if (raw_w > 0xFFFFFFFFULL || raw_h > 0xFFFFFFFFULL
                || raw_scale > 0xFFFFFFFFULL || raw_hz > 0xFFFFFFFFULL) {
                if (!send_error(client, "WebCodecs client numeric field out of range")) {
                    break;
                }
                continue;
            }

            hive::mobile::WebCodecsClientSpec spec{};
            spec.client_id = extract_json_string(json, "client_id");
            spec.node_id = extract_json_string(json, "node_id");
            spec.display_name = extract_json_string(json, "display_name");
            spec.width_px = static_cast<uint32_t>(raw_w);
            spec.height_px = static_cast<uint32_t>(raw_h);
            spec.dpi_scale_milli = static_cast<uint32_t>(raw_scale);
            spec.refresh_hz = static_cast<uint32_t>(raw_hz);
            const std::string codec = extract_json_string(json, "codec");
            spec.codec = codec.empty() ? "avc1.640028" : codec;
            spec.webtransport_supported = extract_json_bool(json, "webtransport_supported", false);
            spec.dry_run = extract_json_bool(json, "dry_run", true);

            hive::mobile::WebCodecsClientRecord rec{};
            std::string err;
            if (!universal_clients.upsert_web(spec, rec, err)) {
                if (!send_error(client, err.empty() ? "Invalid WebCodecs client spec" : err)) {
                    break;
                }
                continue;
            }

            std::ostringstream oss;
            oss.imbue(std::locale::classic());
            oss << std::fixed << std::setprecision(4)
                << "{\"kind\":\"web\""
                << ",\"client_id\":\"" << escape_json_string(rec.spec.client_id) << "\""
                << ",\"node_id\":\"" << escape_json_string(rec.spec.node_id) << "\""
                << ",\"display_name\":\"" << escape_json_string(rec.spec.display_name) << "\""
                << ",\"width_px\":" << rec.spec.width_px
                << ",\"height_px\":" << rec.spec.height_px
                << ",\"dpi_scale_milli\":" << rec.spec.dpi_scale_milli
                << ",\"refresh_hz\":" << rec.spec.refresh_hz
                << ",\"codec\":\"" << escape_json_string(rec.spec.codec) << "\""
                << ",\"webtransport_supported\":" << (rec.spec.webtransport_supported ? "true" : "false")
                << ",\"dry_run\":" << (rec.spec.dry_run ? "true" : "false")
                << ",\"stream_width_px\":" << rec.stream_width_px
                << ",\"stream_height_px\":" << rec.stream_height_px
                << ",\"physical_width_mm\":" << rec.physical_width_mm
                << ",\"physical_height_mm\":" << rec.physical_height_mm
                << "}";
            const std::string body = oss.str();

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgUniversalClientsAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgUniversalClientsListReq) {
            const auto apple_list = universal_clients.list_apple();
            const auto web_list = universal_clients.list_web();
            std::ostringstream oss;
            oss.imbue(std::locale::classic());
            oss << std::fixed << std::setprecision(4) << "{\"apple_devices\":[";
            for (size_t i = 0U; i < apple_list.size(); ++i) {
                if (i > 0U) {
                    oss << ',';
                }
                const auto& rec = apple_list[i];
                oss << "{\"udid\":\"" << escape_json_string(rec.spec.udid) << "\""
                    << ",\"node_id\":\"" << escape_json_string(rec.spec.node_id) << "\""
                    << ",\"device_name\":\"" << escape_json_string(rec.spec.device_name) << "\""
                    << ",\"width_px\":" << rec.spec.width_px
                    << ",\"height_px\":" << rec.spec.height_px
                    << ",\"dpi\":" << rec.spec.dpi
                    << ",\"refresh_hz\":" << rec.spec.refresh_hz
                    << ",\"usbmux_port\":" << rec.spec.usbmux_port
                    << ",\"codec\":\"" << escape_json_string(rec.spec.codec) << "\""
                    << ",\"dry_run\":" << (rec.spec.dry_run ? "true" : "false")
                    << ",\"stream_width_px\":" << rec.stream_width_px
                    << ",\"stream_height_px\":" << rec.stream_height_px
                    << ",\"physical_width_mm\":" << rec.physical_width_mm
                    << ",\"physical_height_mm\":" << rec.physical_height_mm
                    << "}";
            }
            oss << "],\"web_clients\":[";
            for (size_t i = 0U; i < web_list.size(); ++i) {
                if (i > 0U) {
                    oss << ',';
                }
                const auto& rec = web_list[i];
                oss << "{\"client_id\":\"" << escape_json_string(rec.spec.client_id) << "\""
                    << ",\"node_id\":\"" << escape_json_string(rec.spec.node_id) << "\""
                    << ",\"display_name\":\"" << escape_json_string(rec.spec.display_name) << "\""
                    << ",\"width_px\":" << rec.spec.width_px
                    << ",\"height_px\":" << rec.spec.height_px
                    << ",\"dpi_scale_milli\":" << rec.spec.dpi_scale_milli
                    << ",\"refresh_hz\":" << rec.spec.refresh_hz
                    << ",\"codec\":\"" << escape_json_string(rec.spec.codec) << "\""
                    << ",\"webtransport_supported\":" << (rec.spec.webtransport_supported ? "true" : "false")
                    << ",\"dry_run\":" << (rec.spec.dry_run ? "true" : "false")
                    << ",\"stream_width_px\":" << rec.stream_width_px
                    << ",\"stream_height_px\":" << rec.stream_height_px
                    << ",\"physical_width_mm\":" << rec.physical_width_mm
                    << ",\"physical_height_mm\":" << rec.physical_height_mm
                    << "}";
            }
            oss << "]}";
            const std::string body = oss.str();

            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgUniversalClientsAck;
            ack.flags = 0;
            ack.payload.assign(body.begin(), body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (!send_error(client, "Unsupported IPC message type")) {
            break;
        }
    }
    };

#if defined(_WIN32)
    MSG init_msg{};
    ::PeekMessageW(&init_msg, nullptr, WM_USER, WM_USER, PM_NOREMOVE);
    const DWORD ui_thread_id = ::GetCurrentThreadId();
    static constexpr UINT kHiveUiInvokeMsg = WM_APP + 1U;
    WNDCLASSEXW ui_wc{};
    ui_wc.cbSize = sizeof(ui_wc);
    ui_wc.lpfnWndProc = [](HWND hwnd, UINT umsg, WPARAM wparam, LPARAM lparam) -> LRESULT {
        if (umsg == kHiveUiInvokeMsg && lparam != 0) {
            auto* fn = reinterpret_cast<std::function<void()>*>(lparam);
            if (*fn) {
                (*fn)();
            }
            return 0;
        }
        return ::DefWindowProcW(hwnd, umsg, wparam, lparam);
    };
    ui_wc.hInstance = ::GetModuleHandleW(nullptr);
    ui_wc.lpszClassName = L"HiveUiMarshalWindow";
    ::RegisterClassExW(&ui_wc);
    HWND ui_msg_hwnd = ::CreateWindowExW(
        0, ui_wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, ui_wc.hInstance, nullptr);
    hive::proxy::set_win_ui_dispatcher([ui_msg_hwnd, ui_thread_id](std::function<void()> fn) {
        if (::GetCurrentThreadId() == ui_thread_id) {
            fn();
        } else if (ui_msg_hwnd != nullptr) {
            ::SendMessageW(ui_msg_hwnd, kHiveUiInvokeMsg, 0, reinterpret_cast<LPARAM>(&fn));
        } else {
            fn();
        }
    });

    std::atomic<bool> quit_requested{false};
    std::thread ipc_udp_thread([&]() {
        run_ipc_udp_loop();
        quit_requested.store(true);
        ::PostThreadMessageW(ui_thread_id, WM_QUIT, 0, 0);
    });
    MSG msg{};
    while (!quit_requested.load()) {
        const BOOL gm = ::GetMessageW(&msg, nullptr, 0, 0);
        if (gm <= 0) {
            break;
        }
        ::TranslateMessage(&msg);
        ::DispatchMessageW(&msg);
    }
    ipc_udp_thread.join();
    hive::proxy::set_win_ui_dispatcher(nullptr);
    if (ui_msg_hwnd != nullptr) {
        ::DestroyWindow(ui_msg_hwnd);
    }
#elif defined(__APPLE__)
    CFRunLoopRef main_run_loop = CFRunLoopGetMain();
    std::atomic<bool> quit_requested{false};
    std::thread ipc_udp_thread([&]() {
        run_ipc_udp_loop();
        quit_requested.store(true);
        if (main_run_loop != nullptr) {
            CFRunLoopStop(main_run_loop);
        }
    });
    while (!quit_requested.load()) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, true);
    }
    ipc_udp_thread.join();
#else
    run_ipc_udp_loop();
#endif

    universal_clients.clear();
    android_viewports.clear();
    vfs_registry.clear();
    popup_tree.clear();
    platform_tiler.stop_observer();
    proxy_windows.destroy_all();
    vdisplay_manager.destroy_all();
    audio_pipeline.stop();
    video_pipeline.stop();
    input_capture.stop();
    media_channel.clear_keys();
    media_channel.close_socket();
    udp_channel.clear_keys();
    udp_channel.close_socket();
    key_store.clear();
    client.close_socket();
    return 0;
}
