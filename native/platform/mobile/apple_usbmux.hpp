#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace hive::mobile {

inline constexpr size_t kUsbmuxHeaderLen = 16U;
inline constexpr uint32_t kMaxUsbmuxPacketBytes = 1024U * 1024U;
inline constexpr uint32_t kUsbmuxVersionBinary = 0U;
inline constexpr uint32_t kUsbmuxVersionPlist = 1U;
inline constexpr uint32_t kUsbmuxMsgResult = 1U;
inline constexpr uint32_t kUsbmuxMsgConnect = 2U;
inline constexpr uint32_t kUsbmuxMsgListen = 3U;
inline constexpr uint32_t kUsbmuxMsgPlist = 8U;
inline constexpr size_t kMaxAppleDevices = 16U;
inline constexpr size_t kMaxWebClients = 16U;

struct UsbmuxHeader {
    uint32_t length = 0;
    uint32_t version = 0;
    uint32_t message = 0;
    uint32_t tag = 0;
};

struct UsbmuxCapabilities {
    std::string platform;
    std::string endpoint;
    bool daemon_available = false;
    bool videotoolbox_hw_ready = false;
    bool sip_safe = true;
    std::string notes;
};

struct AppleDeviceSessionSpec {
    std::string udid;
    std::string node_id;
    std::string device_name;
    uint32_t width_px = 2732;
    uint32_t height_px = 2048;
    uint32_t dpi = 264;
    uint32_t refresh_hz = 120;
    uint16_t usbmux_port = 47821;
    std::string codec = "hevc";
    bool dry_run = true;
};

struct AppleDeviceSessionRecord {
    AppleDeviceSessionSpec spec{};
    uint32_t stream_width_px = 0;
    uint32_t stream_height_px = 0;
    double physical_width_mm = 0.0;
    double physical_height_mm = 0.0;
};

struct WebCodecsClientSpec {
    std::string client_id;
    std::string node_id;
    std::string display_name;
    uint32_t width_px = 1920;
    uint32_t height_px = 1080;
    uint32_t dpi_scale_milli = 1000;
    uint32_t refresh_hz = 60;
    std::string codec = "avc1.640028";
    bool webtransport_supported = false;
    bool dry_run = true;
};

struct WebCodecsClientRecord {
    WebCodecsClientSpec spec{};
    uint32_t stream_width_px = 0;
    uint32_t stream_height_px = 0;
    double physical_width_mm = 0.0;
    double physical_height_mm = 0.0;
};

void encode_usbmux_header(const UsbmuxHeader& hdr, uint8_t out[kUsbmuxHeaderLen]);

bool decode_usbmux_header(const uint8_t in[kUsbmuxHeaderLen], UsbmuxHeader& out);

bool encode_usbmux_plist_packet(
    uint32_t tag,
    std::string_view plist_xml,
    std::vector<uint8_t>& out
);

bool decode_usbmux_plist_packet(
    const std::vector<uint8_t>& bytes,
    uint32_t& out_tag,
    std::string& out_plist_xml
);

uint16_t to_usbmux_port_number(uint16_t host_port);

std::string build_usbmux_list_devices_plist();

std::string build_usbmux_connect_plist(uint32_t device_id, uint16_t host_tcp_port);

UsbmuxCapabilities probe_usbmux_capabilities();

bool send_usbmux_plist_request(
    const std::string& socket_path,
    uint32_t tag,
    std::string_view plist_xml,
    std::string& out_reply_plist,
    std::string& out_err,
    int timeout_ms = 1000
);

bool is_valid_apple_udid(std::string_view udid);

bool is_valid_web_client_id(std::string_view id);

bool is_valid_webcodecs_string(std::string_view codec);

class UniversalClientRegistry {
public:
    bool upsert_apple(
        const AppleDeviceSessionSpec& spec,
        AppleDeviceSessionRecord& out_record,
        std::string& out_err
    );

    bool remove_apple(std::string_view udid);

    std::vector<AppleDeviceSessionRecord> list_apple() const;

    bool upsert_web(
        const WebCodecsClientSpec& spec,
        WebCodecsClientRecord& out_record,
        std::string& out_err
    );

    bool remove_web(std::string_view client_id);

    std::vector<WebCodecsClientRecord> list_web() const;

    void clear();

private:
    mutable std::mutex mu_;
    std::vector<AppleDeviceSessionRecord> apple_records_;
    std::vector<WebCodecsClientRecord> web_records_;
};

}  // namespace hive::mobile
