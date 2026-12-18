#include "android_viewport.hpp"
#include "apple_usbmux.hpp"

#include <atomic>
#include <cmath>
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

void test_serial_and_node_id_validation() {
    require(hive::mobile::is_valid_adb_serial("R5CT12345AB"), "valid USB serial");
    require(hive::mobile::is_valid_adb_serial("192.168.1.50:5555"), "valid TCP serial");
    require(!hive::mobile::is_valid_adb_serial(""), "reject empty serial");
    require(!hive::mobile::is_valid_adb_serial("../bad"), "reject traversal serial");
    require(!hive::mobile::is_valid_adb_serial("id;whoami"), "reject semicolon serial");
    require(!hive::mobile::is_valid_adb_serial("bad serial"), "reject space serial");
    require(!hive::mobile::is_valid_adb_serial("a/b"), "reject slash serial");
    require(!hive::mobile::is_valid_adb_serial(std::string_view("a\0b", 3)), "reject NUL serial");

    require(hive::mobile::is_valid_hex_node_id("0123456789abcdef"), "valid node id");
    require(!hive::mobile::is_valid_hex_node_id("0123456789ABCDEF"), "reject uppercase node id");
    require(!hive::mobile::is_valid_hex_node_id("012345"), "reject short node id");
}

void test_s22_ultra_safe_area_and_rotation() {
    hive::mobile::AndroidViewportSpec s22{};
    s22.device_serial = "R5CT12345AB";
    s22.node_id = "aaaa1111bbbb2222";
    s22.panel_width_px = 1440;
    s22.panel_height_px = 3088;
    s22.dpi = 500;
    s22.refresh_hz = 120;
    s22.rotation_deg = 0;
    s22.safe_area = {0, 0, 1440, 1600};

    hive::mobile::ComputedAndroidSinkGeometry geom{};
    std::string err;
    require(hive::mobile::validate_and_compute_viewport(s22, geom, err), "S22 Ultra top strip valid");
    require(geom.stream_width_px == 1440U && geom.stream_height_px == 1600U, "exact stream dims");
    require(std::abs(geom.physical_width_mm - (1440.0 * 25.4 / 500.0)) < 1e-6, "exact physical width mm");
    require(std::abs(geom.physical_height_mm - (1600.0 * 25.4 / 500.0)) < 1e-6, "exact physical height mm");
    require(std::abs(geom.usable_area_ratio - (1440.0 * 1600.0) / (1440.0 * 3088.0)) < 1e-6, "usable area ratio");

    // Odd-dimension crop + 90-degree rotation swaps and rounds down to even
    hive::mobile::AndroidViewportSpec rot = s22;
    rot.rotation_deg = 90;
    rot.safe_area = {10, 20, 1001, 1503};
    require(hive::mobile::validate_and_compute_viewport(rot, geom, err), "90 deg odd crop valid");
    require(geom.stream_width_px == 1502U && geom.stream_height_px == 1000U, "swapped & even-aligned");

    // Out-of-bounds crop rejected
    hive::mobile::AndroidViewportSpec oob = s22;
    oob.safe_area = {100, 0, 1400, 1600};
    require(!hive::mobile::validate_and_compute_viewport(oob, geom, err), "reject out-of-bounds crop");

    // Too small crop (< 128px) rejected
    hive::mobile::AndroidViewportSpec tiny = s22;
    tiny.safe_area = {0, 0, 127, 1600};
    require(!hive::mobile::validate_and_compute_viewport(tiny, geom, err), "reject <128px crop");
}

void test_touch_remapping_all_rotations() {
    hive::mobile::AndroidViewportSpec spec{};
    spec.device_serial = "R5CT12345AB";
    spec.node_id = "aaaa1111bbbb2222";
    spec.panel_width_px = 1440;
    spec.panel_height_px = 3088;
    spec.dpi = 500;
    spec.refresh_hz = 120;
    spec.safe_area = {100, 50, 1200, 1500};

    // Dead-zone touch outside safe area
    const auto dead = hive::mobile::map_panel_touch_to_safe_viewport(spec, 500U, 2500U);
    require(!dead.inside_safe_area, "dead zone touch outside safe area");

    const uint16_t rotations[4] = {0U, 90U, 180U, 270U};
    for (uint16_t deg : rotations) {
        spec.rotation_deg = deg;
        const uint32_t px = 420U;
        const uint32_t py = 780U;
        const auto norm = hive::mobile::map_panel_touch_to_safe_viewport(spec, px, py);
        require(norm.inside_safe_area, "safe touch inside");
        require(norm.norm_x >= 0.0 && norm.norm_x <= 1.0, "norm_x in [0,1]");
        require(norm.norm_y >= 0.0 && norm.norm_y <= 1.0, "norm_y in [0,1]");

        const auto back = hive::mobile::map_safe_viewport_to_panel(spec, norm.norm_x, norm.norm_y);
        const int dx = static_cast<int>(back.panel_x) - static_cast<int>(px);
        const int dy = static_cast<int>(back.panel_y) - static_cast<int>(py);
        require(std::abs(dx) <= 1 && std::abs(dy) <= 1, "touch round-trip within 1px");
    }
}

void test_registry_lifecycle_and_cap() {
    hive::mobile::AndroidViewportRegistry reg;
    hive::mobile::AndroidViewportRecord rec{};
    std::string err;

    for (size_t i = 0U; i < hive::mobile::kMaxAndroidViewports; ++i) {
        hive::mobile::AndroidViewportSpec spec{};
        spec.device_serial = "DEV-" + std::to_string(i);
        spec.node_id = "0123456789abcdef";
        require(reg.upsert(spec, rec, err), "upsert within cap");
    }

    hive::mobile::AndroidViewportSpec overflow{};
    overflow.device_serial = "DEV-OVERFLOW";
    overflow.node_id = "0123456789abcdef";
    require(!reg.upsert(overflow, rec, err), "reject 17th viewport");

    // Upserting existing serial succeeds even at cap
    hive::mobile::AndroidViewportSpec update{};
    update.device_serial = "DEV-0";
    update.node_id = "0123456789abcdef";
    update.safe_area = {0, 0, 1440, 1600};
    require(reg.upsert(update, rec, err), "upsert existing at cap");
    require(rec.geometry.stream_height_px == 1600U, "updated geometry");

    hive::mobile::AndroidViewportRecord found{};
    require(reg.find("DEV-0", found) && found.geometry.stream_height_px == 1600U, "find DEV-0");

    const auto listed = reg.list();
    require(listed.size() == hive::mobile::kMaxAndroidViewports, "list size 16");
    require(listed.front().spec.device_serial == "DEV-0", "sorted list");

    require(reg.remove("DEV-0"), "remove DEV-0");
    require(!reg.find("DEV-0", found), "DEV-0 removed");
    reg.clear();
    require(reg.list().empty(), "cleared registry");
}

void test_usbmux_framing_and_udid_validation() {
    hive::mobile::UsbmuxHeader hdr{128U, hive::mobile::kUsbmuxVersionPlist, hive::mobile::kUsbmuxMsgPlist, 42U};
    uint8_t raw[hive::mobile::kUsbmuxHeaderLen]{};
    hive::mobile::encode_usbmux_header(hdr, raw);
    hive::mobile::UsbmuxHeader decoded{};
    require(hive::mobile::decode_usbmux_header(raw, decoded), "decode valid usbmux header");
    require(decoded.length == 128U && decoded.version == 1U && decoded.message == 8U && decoded.tag == 42U, "usbmux header fields");

    uint8_t bad_len[hive::mobile::kUsbmuxHeaderLen]{};
    hive::mobile::encode_usbmux_header({12U, 1U, 8U, 1U}, bad_len);
    require(!hive::mobile::decode_usbmux_header(bad_len, decoded), "reject <16 byte usbmux header");

    require(hive::mobile::to_usbmux_port_number(47821U) == 0xCDBAU, "to_usbmux_port_number network byte order");

    const std::string plist = hive::mobile::build_usbmux_list_devices_plist();
    std::vector<uint8_t> pkt;
    require(hive::mobile::encode_usbmux_plist_packet(7U, plist, pkt), "encode plist packet");
    uint32_t out_tag = 0;
    std::string out_xml;
    require(hive::mobile::decode_usbmux_plist_packet(pkt, out_tag, out_xml), "decode plist packet");
    require(out_tag == 7U && out_xml == plist, "plist packet round-trip");

    require(hive::mobile::is_valid_apple_udid("0123456789abcdef0123456789abcdef01234567"), "valid 40-hex UDID");
    require(hive::mobile::is_valid_apple_udid("00008110-00123456789A001E"), "valid Apple Silicon dash UDID");
    require(!hive::mobile::is_valid_apple_udid("../badudid"), "reject traversal UDID");
    require(!hive::mobile::is_valid_apple_udid("00008110;whoami"), "reject semicolon UDID");
    require(!hive::mobile::is_valid_apple_udid("-00008110"), "reject leading dash UDID");

    const auto caps = hive::mobile::probe_usbmux_capabilities();
    require(!caps.platform.empty() && !caps.endpoint.empty() && caps.sip_safe, "probe_usbmux_capabilities");
}

#ifndef _WIN32
void test_mock_af_unix_usbmuxd_server() {
    const long pid = static_cast<long>(::getpid());
    const std::string sock_path = "/tmp/hive_usbmux_" + std::to_string(pid) + ".sock";
    ::unlink(sock_path.c_str());

    const int listen_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    require(listen_fd >= 0, "create AF_UNIX mock usbmuxd socket");
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size());
    addr.sun_path[sock_path.size()] = '\0';
    require(::bind(listen_fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))) == 0, "bind mock usbmuxd");
    require(::listen(listen_fd, 4) == 0, "listen mock usbmuxd");

    std::atomic<bool> stop{false};
    std::thread server([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            pollfd pfd{};
            pfd.fd = listen_fd;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1, 25) <= 0) {
                continue;
            }
            const int conn = ::accept(listen_fd, nullptr, nullptr);
            if (conn < 0) {
                continue;
            }
            uint8_t buf[4096];
            const ssize_t n = ::recv(conn, buf, sizeof(buf), 0);
            if (n >= static_cast<ssize_t>(hive::mobile::kUsbmuxHeaderLen)) {
                std::vector<uint8_t> req_bytes(buf, buf + n);
                uint32_t req_tag = 0;
                std::string req_xml;
                if (hive::mobile::decode_usbmux_plist_packet(req_bytes, req_tag, req_xml)
                    && req_xml.find("<string>ListDevices</string>") != std::string::npos) {
                    const std::string reply_xml =
                        "<plist version=\"1.0\"><dict><key>DeviceList</key><array/></dict></plist>";
                    std::vector<uint8_t> reply_pkt;
                    if (hive::mobile::encode_usbmux_plist_packet(req_tag, reply_xml, reply_pkt)) {
                        (void)::send(conn, reply_pkt.data(), reply_pkt.size(), 0);
                    }
                }
            }
            ::close(conn);
        }
    });

    std::string reply;
    std::string err;
    const bool ok = hive::mobile::send_usbmux_plist_request(
        sock_path,
        99U,
        hive::mobile::build_usbmux_list_devices_plist(),
        reply,
        err,
        1000
    );
    stop.store(true, std::memory_order_release);
    server.join();
    ::close(listen_fd);
    ::unlink(sock_path.c_str());

    require(ok, "send_usbmux_plist_request to mock AF_UNIX usbmuxd");
    require(reply.find("<key>DeviceList</key>") != std::string::npos, "mock usbmuxd reply contains DeviceList");
}
#endif

void test_universal_client_registry_caps() {
    hive::mobile::UniversalClientRegistry reg;
    hive::mobile::AppleDeviceSessionRecord apple_rec{};
    hive::mobile::WebCodecsClientRecord web_rec{};
    std::string err;

    for (size_t i = 0U; i < hive::mobile::kMaxAppleDevices; ++i) {
        hive::mobile::AppleDeviceSessionSpec spec{};
        spec.udid = "00008110-00123456789A00" + std::to_string(10U + i);
        spec.node_id = "0123456789abcdef";
        spec.device_name = "iPad Pro";
        require(reg.upsert_apple(spec, apple_rec, err), "upsert apple within cap");
    }
    hive::mobile::AppleDeviceSessionSpec apple_over{};
    apple_over.udid = "00008110-00123456789A9999";
    apple_over.node_id = "0123456789abcdef";
    require(!reg.upsert_apple(apple_over, apple_rec, err), "reject 17th apple device");
    require(reg.list_apple().size() == hive::mobile::kMaxAppleDevices, "apple list size 16");
    require(reg.remove_apple("00008110-00123456789A0010"), "remove apple device");

    for (size_t i = 0U; i < hive::mobile::kMaxWebClients; ++i) {
        hive::mobile::WebCodecsClientSpec spec{};
        spec.client_id = "web-" + std::to_string(i);
        spec.node_id = "fedcba9876543210";
        spec.display_name = "Browser";
        require(reg.upsert_web(spec, web_rec, err), "upsert web within cap");
    }
    hive::mobile::WebCodecsClientSpec web_over{};
    web_over.client_id = "web-overflow";
    web_over.node_id = "fedcba9876543210";
    require(!reg.upsert_web(web_over, web_rec, err), "reject 17th web client");
    require(reg.list_web().size() == hive::mobile::kMaxWebClients, "web list size 16");
    require(reg.remove_web("web-0"), "remove web client");

    reg.clear();
    require(reg.list_apple().empty() && reg.list_web().empty(), "cleared universal registry");
}

}  // namespace

int main() {
    test_serial_and_node_id_validation();
    test_s22_ultra_safe_area_and_rotation();
    test_touch_remapping_all_rotations();
    test_registry_lifecycle_and_cap();
    test_usbmux_framing_and_udid_validation();
#ifndef _WIN32
    test_mock_af_unix_usbmuxd_server();
#endif
    test_universal_client_registry_caps();
    std::cout << "hive_mobile_tests: ALL PASSED\n";
    return 0;
}
