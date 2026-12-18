#include "hyprland_ipc.hpp"

#include <chrono>
#include <cstdlib>
#include <cstring>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace hive::linux_native {

namespace {

constexpr size_t kMaxSunPathBytes = 103U;

bool is_alnum_dot_underscore_dash(char ch) {
    const unsigned char uch = static_cast<unsigned char>(ch);
    return (uch >= 'A' && uch <= 'Z')
        || (uch >= 'a' && uch <= 'z')
        || (uch >= '0' && uch <= '9')
        || ch == '.' || ch == '_' || ch == '-';
}

bool is_valid_window_selector(std::string_view sel) {
    if (sel.empty() || sel.size() > 64U) {
        return false;
    }
    for (char ch : sel) {
        if (!is_alnum_dot_underscore_dash(ch) && ch != ':') {
            return false;
        }
    }
    return true;
}

#ifndef _WIN32
std::string get_env_string(const char* name) {
    const char* val = std::getenv(name);
    return val ? std::string(val) : std::string();
}

bool is_socket_rw_accessible(const std::string& path) {
    if (path.empty() || path.size() > kMaxSunPathBytes) {
        return false;
    }
    return ::access(path.c_str(), R_OK | W_OK) == 0;
}

bool is_socket_r_accessible(const std::string& path) {
    if (path.empty() || path.size() > kMaxSunPathBytes) {
        return false;
    }
    return ::access(path.c_str(), R_OK) == 0;
}

int remaining_ms(std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return ms <= 0 ? 1 : static_cast<int>(ms);
}

bool connect_unix_nonblocking(
    const std::string& socket_path,
    int timeout_ms,
    int& out_fd,
    std::string& out_err
) {
    out_fd = -1;
    if (socket_path.empty() || socket_path.size() > kMaxSunPathBytes) {
        out_err = "Invalid or overlong UNIX socket path";
        return false;
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        out_err = "socket(AF_UNIX) failed";
        return false;
    }

#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        ::close(fd);
        out_err = "fcntl(O_NONBLOCK) failed";
        return false;
    }

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socket_path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        out_err = "Socket path exceeds sun_path";
        return false;
    }
    std::memcpy(addr.sun_path, socket_path.data(), socket_path.size());
    addr.sun_path[socket_path.size()] = '\0';

    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))) < 0) {
        if (errno != EINPROGRESS) {
            ::close(fd);
            out_err = std::string("connect() failed: ") + std::strerror(errno);
            return false;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int pr = ::poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 1);
        if (pr <= 0) {
            ::close(fd);
            out_err = pr == 0 ? "connect() timed out" : "poll() failed during connect";
            return false;
        }
        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0 || so_err != 0) {
            ::close(fd);
            out_err = "Async connect() error";
            return false;
        }
    }

    out_fd = fd;
    return true;
}

bool send_all_with_timeout(
    int fd,
    std::string_view data,
    std::chrono::steady_clock::time_point deadline,
    std::string& out_err
) {
    size_t sent = 0U;
    while (sent < data.size()) {
        const int rem = remaining_ms(deadline);
        if (rem <= 0) {
            out_err = "Timed out writing to Hyprland socket";
            return false;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int pr = ::poll(&pfd, 1, rem);
        if (pr <= 0) {
            out_err = pr == 0 ? "Timed out waiting for socket write" : "poll() write error";
            return false;
        }
#ifdef MSG_NOSIGNAL
        const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
#else
        const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, 0);
#endif
        if (n > 0) {
            sent += static_cast<size_t>(n);
        } else if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        } else {
            out_err = "send() failed on Hyprland socket";
            return false;
        }
    }
    return true;
}
#endif

}  // namespace

bool is_valid_hyprland_signature(std::string_view sig) {
    if (sig.empty() || sig.size() > kMaxHyprSignatureLen) {
        return false;
    }
    if (sig.find("..") != std::string_view::npos) {
        return false;
    }
    for (char ch : sig) {
        if (!is_alnum_dot_underscore_dash(ch)) {
            return false;
        }
    }
    return true;
}

bool is_valid_hyprland_output_name(std::string_view name) {
    if (name.empty() || name.size() > kMaxHyprOutputNameLen) {
        return false;
    }
    if (name.find("..") != std::string_view::npos) {
        return false;
    }
    for (char ch : name) {
        if (!is_alnum_dot_underscore_dash(ch)) {
            return false;
        }
    }
    return true;
}

bool is_safe_single_hypr_command(std::string_view cmd) {
    if (cmd.empty() || cmd.size() > kMaxHyprCommandBytes) {
        return false;
    }
    for (char ch : cmd) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        if (uch < 0x20U || uch == 0x7FU || ch == ';') {
            return false;
        }
    }

    size_t start = 0U;
    while (start < cmd.size() && cmd[start] == ' ') {
        ++start;
    }
    const std::string_view trimmed = cmd.substr(start);
    if (trimmed.empty()) {
        return false;
    }

    std::string lower;
    lower.reserve(trimmed.size());
    for (char ch : trimmed) {
        if (ch == ' ' && !lower.empty() && lower.back() == ' ') {
            continue;
        }
        const unsigned char uch = static_cast<unsigned char>(ch);
        lower.push_back(
            (uch >= 'A' && uch <= 'Z') ? static_cast<char>(uch + ('a' - 'A')) : ch
        );
    }

    if (lower == "dispatch exec"
        || lower == "dispatch execr"
        || lower.rfind("dispatch exec ", 0U) == 0U
        || lower.rfind("dispatch execr ", 0U) == 0U
        || lower.rfind("exec-once", 0U) == 0U) {
        return false;
    }
    return true;
}

bool build_batch_command(
    const std::vector<std::string>& commands,
    std::string& out_batch,
    std::string& out_err
) {
    out_batch.clear();
    out_err.clear();
    if (commands.empty()) {
        out_err = "Batch command list cannot be empty";
        return false;
    }

    std::string result = "[[BATCH]]";
    for (size_t i = 0U; i < commands.size(); ++i) {
        if (!is_safe_single_hypr_command(commands[i])) {
            out_err = "Unsafe Hyprland command in batch";
            return false;
        }
        if (i > 0U) {
            result.push_back(';');
        }
        result.append(commands[i]);
        if (result.size() > kMaxHyprCommandBytes) {
            out_err = "Batch command exceeds maximum byte limit";
            return false;
        }
    }

    out_batch = std::move(result);
    return true;
}

std::string build_headless_create_command(std::string_view output_name) {
    if (!is_valid_hyprland_output_name(output_name)) {
        return "";
    }
    return std::string("output create headless ") + std::string(output_name);
}

std::string build_headless_remove_command(std::string_view output_name) {
    if (!is_valid_hyprland_output_name(output_name)) {
        return "";
    }
    return std::string("output remove ") + std::string(output_name);
}

std::string build_monitor_rule_command(
    std::string_view output_name,
    uint32_t width,
    uint32_t height,
    uint32_t refresh_hz,
    uint32_t dpi_scale_milli
) {
    if (!is_valid_hyprland_output_name(output_name)) {
        return "";
    }
    if (width < 320U || width > 7680U
        || height < 240U || height > 4320U
        || refresh_hz < 24U || refresh_hz > 240U
        || dpi_scale_milli < 500U || dpi_scale_milli > 4000U) {
        return "";
    }

    uint32_t whole = dpi_scale_milli / 1000U;
    uint32_t hundredths = (dpi_scale_milli % 1000U + 5U) / 10U;
    if (hundredths >= 100U) {
        whole += 1U;
        hundredths -= 100U;
    }

    std::string cmd = "keyword monitor ";
    cmd.append(output_name);
    cmd.push_back(',');
    cmd.append(std::to_string(width));
    cmd.push_back('x');
    cmd.append(std::to_string(height));
    cmd.push_back('@');
    cmd.append(std::to_string(refresh_hz));
    cmd.append(",auto,");
    cmd.append(std::to_string(whole));
    cmd.push_back('.');
    if (hundredths < 10U) {
        cmd.push_back('0');
    }
    cmd.append(std::to_string(hundredths));
    return cmd;
}

std::string build_workspace_dispatch_command(uint32_t workspace_id) {
    if (workspace_id < 1U || workspace_id > 64U) {
        return "";
    }
    return "dispatch workspace " + std::to_string(workspace_id);
}

bool build_proxy_window_geometry_batch(
    std::string_view window_selector,
    int32_t x,
    int32_t y,
    uint32_t width,
    uint32_t height,
    std::string& out_batch,
    std::string& out_err
) {
    out_batch.clear();
    out_err.clear();
    if (!is_valid_window_selector(window_selector)) {
        out_err = "Invalid Hyprland window selector";
        return false;
    }
    if (width == 0U || height == 0U) {
        out_err = "Proxy window width and height must be positive";
        return false;
    }
    std::vector<std::string> cmds;
    cmds.push_back(
        "dispatch movewindowpixel exact " + std::to_string(x) + " " + std::to_string(y)
        + "," + std::string(window_selector)
    );
    cmds.push_back(
        "dispatch resizewindowpixel exact " + std::to_string(width) + " " + std::to_string(height)
        + "," + std::string(window_selector)
    );
    return build_batch_command(cmds, out_batch, out_err);
}

bool parse_hyprland_event_line(std::string_view line, HyprlandEvent& out) {
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
        line.remove_suffix(1U);
    }
    const size_t sep = line.find(">>");
    if (sep == std::string_view::npos || sep == 0U) {
        return false;
    }
    out.name = std::string(line.substr(0U, sep));
    out.data = std::string(line.substr(sep + 2U));
    return true;
}

HyprlandSessionInfo HyprlandIpcClient::detect_session() {
    HyprlandSessionInfo info;
#ifndef _WIN32
    info.signature = get_env_string("HYPRLAND_INSTANCE_SIGNATURE");
    info.xdg_runtime_dir = get_env_string("XDG_RUNTIME_DIR");
    info.wayland_display = get_env_string("WAYLAND_DISPLAY");

    if (!is_valid_hyprland_signature(info.signature)) {
        info.signature.clear();
        return info;
    }
    info.detected = true;

    auto try_base = [&](const std::string& base) -> bool {
        if (base.empty()) {
            return false;
        }
        const std::string dir = base + "/hypr/" + info.signature;
        const std::string cmd_sock = dir + "/.socket.sock";
        const std::string evt_sock = dir + "/.socket2.sock";
        if (is_socket_rw_accessible(cmd_sock)) {
            info.command_socket_path = cmd_sock;
            info.socket_available = true;
            if (is_socket_r_accessible(evt_sock)) {
                info.event_socket_path = evt_sock;
                info.event_socket_available = true;
            }
            return true;
        }
        return false;
    };

    if (!try_base(info.xdg_runtime_dir)) {
        try_base("/tmp");
    }
#endif
    return info;
}

HyprlandSessionInfo HyprlandIpcClient::probe_custom_sockets(
    std::string_view signature,
    std::string_view command_sock,
    std::string_view event_sock
) {
    HyprlandSessionInfo info;
    if (!is_valid_hyprland_signature(signature)) {
        return info;
    }
    info.signature = std::string(signature);
    info.detected = true;
#ifndef _WIN32
    const std::string cmd_path(command_sock);
    const std::string evt_path(event_sock);
    if (is_socket_rw_accessible(cmd_path)) {
        info.command_socket_path = cmd_path;
        info.socket_available = true;
    }
    if (is_socket_r_accessible(evt_path)) {
        info.event_socket_path = evt_path;
        info.event_socket_available = true;
    }
#else
    (void)command_sock;
    (void)event_sock;
#endif
    return info;
}

bool HyprlandIpcClient::send_command(
    const std::string& socket_path,
    std::string_view command,
    std::string& out_response,
    std::string& out_err,
    int timeout_ms
) {
    out_response.clear();
    out_err.clear();

    if (command.empty() || command.size() > kMaxHyprCommandBytes) {
        out_err = "Hyprland command is empty or exceeds max length";
        return false;
    }

#ifdef _WIN32
    (void)socket_path;
    (void)timeout_ms;
    out_err = "Hyprland AF_UNIX IPC unavailable on Windows";
    return false;
#else
    const int effective_timeout = timeout_ms > 0 ? timeout_ms : kDefaultHyprTimeoutMs;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(effective_timeout);

    int fd = -1;
    if (!connect_unix_nonblocking(socket_path, effective_timeout, fd, out_err)) {
        return false;
    }

    if (!send_all_with_timeout(fd, command, deadline, out_err)) {
        ::close(fd);
        return false;
    }

    char buf[4096];
    for (;;) {
        const int rem = remaining_ms(deadline);
        if (rem <= 0) {
            ::close(fd);
            out_err = "Timed out reading Hyprland socket response";
            return false;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, rem);
        if (pr <= 0) {
            ::close(fd);
            out_err = pr == 0 ? "Timed out waiting for Hyprland response" : "poll() read error";
            return false;
        }
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            const size_t chunk = static_cast<size_t>(n);
            if (out_response.size() + chunk > kMaxHyprResponseBytes) {
                ::close(fd);
                out_err = "Hyprland response exceeded max size";
                return false;
            }
            out_response.append(buf, chunk);
        } else if (n == 0) {
            break;
        } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        } else {
            ::close(fd);
            out_err = "recv() failed on Hyprland socket";
            return false;
        }
    }

    ::close(fd);
    return true;
#endif
}

bool HyprlandIpcClient::read_events(
    const std::string& event_socket_path,
    std::vector<HyprlandEvent>& out_events,
    size_t max_events,
    int timeout_ms,
    std::string& out_err
) {
    out_events.clear();
    out_err.clear();

#ifdef _WIN32
    (void)event_socket_path;
    (void)max_events;
    (void)timeout_ms;
    out_err = "Hyprland AF_UNIX IPC unavailable on Windows";
    return false;
#else
    if (max_events == 0U) {
        return true;
    }
    const int effective_timeout = timeout_ms > 0 ? timeout_ms : kDefaultHyprTimeoutMs;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(effective_timeout);

    int fd = -1;
    if (!connect_unix_nonblocking(event_socket_path, effective_timeout, fd, out_err)) {
        return false;
    }

    std::string buffer;
    char chunk[2048];
    while (out_events.size() < max_events) {
        const int rem = remaining_ms(deadline);
        if (rem <= 0) {
            break;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, rem);
        if (pr == 0) {
            break;
        }
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            out_err = "poll() failed on Hyprland event socket";
            return false;
        }
        const ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
        if (n > 0) {
            if (buffer.size() + static_cast<size_t>(n) > kMaxHyprResponseBytes) {
                ::close(fd);
                out_err = "Hyprland event stream buffer exceeded limit";
                return false;
            }
            buffer.append(chunk, static_cast<size_t>(n));
            size_t nl = std::string::npos;
            while ((nl = buffer.find('\n')) != std::string::npos) {
                const std::string_view line(buffer.data(), nl);
                HyprlandEvent ev;
                if (parse_hyprland_event_line(line, ev)) {
                    out_events.push_back(std::move(ev));
                    if (out_events.size() >= max_events) {
                        break;
                    }
                }
                buffer.erase(0U, nl + 1U);
            }
        } else if (n == 0) {
            if (!buffer.empty() && out_events.size() < max_events) {
                HyprlandEvent ev;
                if (parse_hyprland_event_line(buffer, ev)) {
                    out_events.push_back(std::move(ev));
                }
            }
            break;
        } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        } else {
            ::close(fd);
            out_err = "recv() failed on Hyprland event socket";
            return false;
        }
    }

    ::close(fd);
    return true;
#endif
}

LinuxHardwareCapabilities probe_linux_hardware_capabilities() {
    LinuxHardwareCapabilities caps;
#if defined(__linux__)
    caps.platform = "linux";
    const HyprlandSessionInfo session = HyprlandIpcClient::detect_session();
    const std::string xdg_runtime = session.xdg_runtime_dir.empty()
        ? get_env_string("XDG_RUNTIME_DIR")
        : session.xdg_runtime_dir;
    const std::string wayland_disp = session.wayland_display.empty()
        ? get_env_string("WAYLAND_DISPLAY")
        : session.wayland_display;

    bool wayland_socket_ok = false;
    if (!xdg_runtime.empty() && !wayland_disp.empty()) {
        const std::string wpath = xdg_runtime + "/" + wayland_disp;
        wayland_socket_ok = ::access(wpath.c_str(), R_OK | W_OK) == 0;
    }

    caps.hyprland_active = session.socket_available;
    caps.wayland_session = wayland_socket_ok || !wayland_disp.empty() || caps.hyprland_active;
    caps.aquamarine_headless_ready = caps.hyprland_active;

    caps.dri_render_node = ::access("/dev/dri/renderD128", R_OK | W_OK) == 0;
    caps.nvidia_device = (::access("/dev/nvidia0", F_OK) == 0)
        || (::access("/dev/nvidiactl", F_OK) == 0);
    if (!xdg_runtime.empty()) {
        const std::string pw_path = xdg_runtime + "/pipewire-0";
        caps.pipewire_socket = ::access(pw_path.c_str(), R_OK | W_OK) == 0;
    }
    caps.uinput_writable = ::access("/dev/uinput", W_OK) == 0;
    caps.libei_ready = caps.wayland_session;
    caps.fuse_device = ::access("/dev/fuse", R_OK | W_OK) == 0;

    caps.capture_backend = (caps.wayland_session || caps.hyprland_active)
        ? "ext-image-copy-capture-v1"
        : "stub";
    if (caps.nvidia_device) {
        caps.encoder_backend = "nvenc";
        caps.decoder_backend = "nvdec";
    } else if (caps.dri_render_node) {
        caps.encoder_backend = "vaapi";
        caps.decoder_backend = "vaapi";
    } else {
        caps.encoder_backend = "synthetic";
        caps.decoder_backend = "synthetic";
    }
    caps.audio_backend = caps.pipewire_socket ? "pipewire-native" : "pipewire-stub";
    if (caps.wayland_session || caps.hyprland_active) {
        caps.input_backend = "libei-hyprland";
    } else if (caps.uinput_writable) {
        caps.input_backend = "uinput";
    } else {
        caps.input_backend = "headless-stub";
    }
    caps.notes = caps.hyprland_active
        ? "Hyprland AF_UNIX IPC active; WM delegation enabled"
        : "Linux native probes completed (no active Hyprland socket)";
#elif defined(__APPLE__)
    caps.platform = "macos";
    caps.capture_backend = "stub";
    caps.encoder_backend = "synthetic";
    caps.decoder_backend = "synthetic";
    caps.audio_backend = "pipewire-stub";
    caps.input_backend = "headless-stub";
    caps.notes = "Linux/Hyprland backend inactive on this OS";
#else
    caps.platform = "windows";
    caps.capture_backend = "stub";
    caps.encoder_backend = "synthetic";
    caps.decoder_backend = "synthetic";
    caps.audio_backend = "pipewire-stub";
    caps.input_backend = "headless-stub";
    caps.notes = "Linux/Hyprland backend inactive on this OS";
#endif
    return caps;
}

}  // namespace hive::linux_native
