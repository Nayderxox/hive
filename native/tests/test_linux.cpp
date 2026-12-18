#include "hyprland_ipc.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace {

void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        std::exit(1);
    }
}

void test_validators_and_builders() {
    require(hive::linux_native::is_valid_hyprland_signature("abc123_def.9-xyz"), "valid signature");
    require(!hive::linux_native::is_valid_hyprland_signature(""), "reject empty signature");
    require(!hive::linux_native::is_valid_hyprland_signature("../evil"), "reject traversal signature");
    require(!hive::linux_native::is_valid_hyprland_signature("sig;whoami"), "reject semicolon signature");
    require(!hive::linux_native::is_valid_hyprland_signature(std::string_view("a\0b", 3)), "reject NUL signature");
    require(!hive::linux_native::is_valid_hyprland_signature(std::string(129U, 'a')), "reject >128 signature");

    require(hive::linux_native::is_valid_hyprland_output_name("HIVE-VD-1"), "valid output name");
    require(!hive::linux_native::is_valid_hyprland_output_name("HIVE VD 1"), "reject space output name");
    require(!hive::linux_native::is_valid_hyprland_output_name("HIVE,VD"), "reject comma output name");
    require(!hive::linux_native::is_valid_hyprland_output_name("HIVE;VD"), "reject semicolon output name");
    require(!hive::linux_native::is_valid_hyprland_output_name("a/b"), "reject slash output name");

    require(hive::linux_native::is_safe_single_hypr_command("dispatch workspace 2"), "valid single command");
    require(!hive::linux_native::is_safe_single_hypr_command("dispatch exec id;whoami"), "reject semicolon injection");
    require(!hive::linux_native::is_safe_single_hypr_command("dispatch workspace 2\nexec id"), "reject newline injection");
    require(!hive::linux_native::is_safe_single_hypr_command("dispatch exec whoami"), "reject dispatch exec");
    require(!hive::linux_native::is_safe_single_hypr_command("dispatch  exec whoami"), "reject dispatch multi-space exec");
    require(!hive::linux_native::is_safe_single_hypr_command("dispatch execr /bin/sh"), "reject dispatch execr");
    require(!hive::linux_native::is_safe_single_hypr_command("  exec-once /bin/sh"), "reject exec-once");

    require(
        hive::linux_native::build_headless_create_command("HIVE-VD-1") == "output create headless HIVE-VD-1",
        "headless create command"
    );
    require(
        hive::linux_native::build_headless_remove_command("HIVE-VD-1") == "output remove HIVE-VD-1",
        "headless remove command"
    );
    require(
        hive::linux_native::build_monitor_rule_command("HIVE-VD-1", 2560U, 1440U, 120U, 2000U)
            == "keyword monitor HIVE-VD-1,2560x1440@120,auto,2.00",
        "monitor rule 2.00"
    );
    require(
        hive::linux_native::build_monitor_rule_command("HIVE-VD-1", 1920U, 1080U, 60U, 1250U)
            == "keyword monitor HIVE-VD-1,1920x1080@60,auto,1.25",
        "monitor rule 1.25"
    );
    require(
        hive::linux_native::build_monitor_rule_command("HIVE-VD-1", 100U, 1080U, 60U, 1000U).empty(),
        "reject out-of-bounds width"
    );
    require(
        hive::linux_native::build_workspace_dispatch_command(3U) == "dispatch workspace 3",
        "workspace dispatch"
    );
    require(
        hive::linux_native::build_workspace_dispatch_command(0U).empty(),
        "reject workspace 0"
    );

    std::string batch;
    std::string err;
    require(
        hive::linux_native::build_batch_command(
            {"output create headless HIVE-VD-1", "dispatch workspace 2"},
            batch,
            err
        ),
        "build valid batch"
    );
    require(batch == "[[BATCH]]output create headless HIVE-VD-1;dispatch workspace 2", "exact batch format");
    require(
        !hive::linux_native::build_batch_command({"dispatch exec id;whoami"}, batch, err),
        "reject unsafe command in batch"
    );

    require(
        hive::linux_native::build_proxy_window_geometry_batch(
            "address:0x1234",
            100,
            200,
            1280U,
            720U,
            batch,
            err
        ),
        "proxy window geometry batch"
    );
    require(
        batch == "[[BATCH]]dispatch movewindowpixel exact 100 200,address:0x1234;dispatch resizewindowpixel exact 1280 720,address:0x1234",
        "proxy window geometry batch format"
    );
}

void test_event_parser_and_hw_probe() {
    hive::linux_native::HyprlandEvent ev;
    require(hive::linux_native::parse_hyprland_event_line("workspace>>2\n", ev), "parse workspace>>2");
    require(ev.name == "workspace" && ev.data == "2", "workspace event fields");

    require(hive::linux_native::parse_hyprland_event_line("activewindow>>kitty,zsh\r\n", ev), "parse activewindow");
    require(ev.name == "activewindow" && ev.data == "kitty,zsh", "activewindow fields");

    require(hive::linux_native::parse_hyprland_event_line("monitoradded>>HIVE-VD-1", ev), "parse monitoradded");
    require(ev.name == "monitoradded" && ev.data == "HIVE-VD-1", "monitoradded fields");

    require(hive::linux_native::parse_hyprland_event_line("fullscreen>>1", ev), "parse fullscreen");
    require(ev.name == "fullscreen" && ev.data == "1", "fullscreen fields");

    require(!hive::linux_native::parse_hyprland_event_line("malformed_no_sep", ev), "reject missing >>");
    require(!hive::linux_native::parse_hyprland_event_line(">>empty_name", ev), "reject empty event name");

    const auto caps = hive::linux_native::probe_linux_hardware_capabilities();
    require(!caps.platform.empty(), "platform populated");
    require(!caps.capture_backend.empty(), "capture_backend populated");
    require(!caps.encoder_backend.empty(), "encoder_backend populated");
}

#ifndef _WIN32
int bind_temp_unix_socket(const std::string& path) {
    ::unlink(path.c_str());
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        return -1;
    }
    std::memcpy(addr.sun_path, path.data(), path.size());
    addr.sun_path[path.size()] = '\0';
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))) < 0) {
        ::close(fd);
        return -1;
    }
    if (::listen(fd, 8) < 0) {
        ::close(fd);
        ::unlink(path.c_str());
        return -1;
    }
    return fd;
}

void test_mock_af_unix_hyprland_server() {
    const long pid = static_cast<long>(::getpid());
    const std::string cmd_sock = "/tmp/hive_hypr_" + std::to_string(pid) + "_cmd.sock";
    const std::string evt_sock = "/tmp/hive_hypr_" + std::to_string(pid) + "_evt.sock";

    const int cmd_listen = bind_temp_unix_socket(cmd_sock);
    const int evt_listen = bind_temp_unix_socket(evt_sock);
    require(cmd_listen >= 0 && evt_listen >= 0, "bind temp AF_UNIX mock Hyprland sockets");

    std::atomic<bool> stop{false};
    std::thread cmd_thread([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            pollfd pfd{};
            pfd.fd = cmd_listen;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1, 25) <= 0) {
                continue;
            }
            const int conn = ::accept(cmd_listen, nullptr, nullptr);
            if (conn < 0) {
                continue;
            }
            char buf[2048];
            const ssize_t n = ::recv(conn, buf, sizeof(buf), 0);
            if (n > 0) {
                const std::string req(buf, static_cast<size_t>(n));
                std::string reply = "unknown";
                if (req == "j/monitors") {
                    reply = "[{\"name\":\"DP-1\",\"width\":2560,\"height\":1440}]";
                } else if (req == "output create headless HIVE-VD-1") {
                    reply = "ok";
                } else if (req.rfind("[[BATCH]]", 0U) == 0U) {
                    reply = "ok;ok";
                }
                (void)::send(conn, reply.data(), reply.size(), 0);
            }
            ::close(conn);
        }
    });

    std::thread evt_thread([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            pollfd pfd{};
            pfd.fd = evt_listen;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1, 25) <= 0) {
                continue;
            }
            const int conn = ::accept(evt_listen, nullptr, nullptr);
            if (conn < 0) {
                continue;
            }
            const std::string events =
                "workspace>>2\n"
                "monitoradded>>HIVE-VD-1\n"
                "activewindow>>kitty,zsh\n";
            (void)::send(conn, events.data(), events.size(), 0);
            ::close(conn);
        }
    });

    const auto session = hive::linux_native::HyprlandIpcClient::probe_custom_sockets(
        "mock_sig_01",
        cmd_sock,
        evt_sock
    );
    require(session.detected, "mock session detected");
    require(session.socket_available, "mock command socket available");
    require(session.event_socket_available, "mock event socket available");

    std::string resp;
    std::string err;
    require(
        hive::linux_native::HyprlandIpcClient::send_command(cmd_sock, "j/monitors", resp, err, 1000),
        "send j/monitors"
    );
    require(resp == "[{\"name\":\"DP-1\",\"width\":2560,\"height\":1440}]", "j/monitors reply");

    require(
        hive::linux_native::HyprlandIpcClient::send_command(
            cmd_sock,
            "output create headless HIVE-VD-1",
            resp,
            err,
            1000
        ),
        "send output create headless"
    );
    require(resp == "ok", "headless create reply");

    std::string batch;
    require(
        hive::linux_native::build_batch_command(
            {"dispatch workspace 2", "keyword monitor HIVE-VD-1,1920x1080@60,auto,1.00"},
            batch,
            err
        ),
        "build batch for mock"
    );
    require(
        hive::linux_native::HyprlandIpcClient::send_command(cmd_sock, batch, resp, err, 1000),
        "send batch"
    );
    require(resp == "ok;ok", "batch reply");

    std::vector<hive::linux_native::HyprlandEvent> events;
    require(
        hive::linux_native::HyprlandIpcClient::read_events(evt_sock, events, 3U, 1000, err),
        "read events from mock .socket2.sock"
    );
    require(events.size() == 3U, "3 events received");
    require(events[0].name == "workspace" && events[0].data == "2", "event 0 workspace");
    require(events[1].name == "monitoradded" && events[1].data == "HIVE-VD-1", "event 1 monitoradded");
    require(events[2].name == "activewindow" && events[2].data == "kitty,zsh", "event 2 activewindow");

    stop.store(true, std::memory_order_release);
    cmd_thread.join();
    evt_thread.join();
    ::close(cmd_listen);
    ::close(evt_listen);
    ::unlink(cmd_sock.c_str());
    ::unlink(evt_sock.c_str());
}
#endif

}  // namespace

int main() {
    test_validators_and_builders();
    test_event_parser_and_hw_probe();
#ifndef _WIN32
    test_mock_af_unix_hyprland_server();
#endif
    std::cout << "hive_linux_tests: ALL PASSED\n";
    return 0;
}
