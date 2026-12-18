#include "apple_usbmux.hpp"

#include "android_viewport.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <sstream>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace hive::mobile {

namespace {

constexpr double kMmPerInch = 25.4;
constexpr size_t kMaxSunPathBytes = 103U;

void write_le32(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

uint32_t read_le32(const uint8_t* src) {
    return static_cast<uint32_t>(src[0])
        | (static_cast<uint32_t>(src[1]) << 8U)
        | (static_cast<uint32_t>(src[2]) << 16U)
        | (static_cast<uint32_t>(src[3]) << 24U);
}

bool is_alnum(char ch) {
    const unsigned char uch = static_cast<unsigned char>(ch);
    return (uch >= 'A' && uch <= 'Z')
        || (uch >= 'a' && uch <= 'z')
        || (uch >= '0' && uch <= '9');
}

#ifndef _WIN32
int remaining_ms(std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return ms <= 0 ? 1 : static_cast<int>(ms);
}

bool send_all_nb(int fd, const uint8_t* data, size_t len, std::chrono::steady_clock::time_point deadline) {
    size_t sent = 0U;
    while (sent < len) {
        const int rem = remaining_ms(deadline);
        if (rem <= 0) {
            return false;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int pr = ::poll(&pfd, 1, rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
#ifdef MSG_NOSIGNAL
        const ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
#else
        const ssize_t n = ::send(fd, data + sent, len - sent, 0);
#endif
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        return false;
    }
    return true;
}

bool recv_exact_nb(int fd, uint8_t* out, size_t len, std::chrono::steady_clock::time_point deadline) {
    size_t recvd = 0U;
    while (recvd < len) {
        const int rem = remaining_ms(deadline);
        if (rem <= 0) {
            return false;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        const ssize_t n = ::recv(fd, out + recvd, len - recvd, 0);
        if (n > 0) {
            recvd += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        return false;
    }
    return true;
}
#endif

}  // namespace

void encode_usbmux_header(const UsbmuxHeader& hdr, uint8_t out[kUsbmuxHeaderLen]) {
    write_le32(out + 0U, hdr.length);
    write_le32(out + 4U, hdr.version);
    write_le32(out + 8U, hdr.message);
    write_le32(out + 12U, hdr.tag);
}

bool decode_usbmux_header(const uint8_t in[kUsbmuxHeaderLen], UsbmuxHeader& out) {
    UsbmuxHeader hdr{};
    hdr.length = read_le32(in + 0U);
    hdr.version = read_le32(in + 4U);
    hdr.message = read_le32(in + 8U);
    hdr.tag = read_le32(in + 12U);
    if (hdr.length < kUsbmuxHeaderLen || hdr.length > kMaxUsbmuxPacketBytes) {
        return false;
    }
    out = hdr;
    return true;
}

bool encode_usbmux_plist_packet(
    uint32_t tag,
    std::string_view plist_xml,
    std::vector<uint8_t>& out
) {
    out.clear();
    if (plist_xml.empty() || plist_xml.size() > (kMaxUsbmuxPacketBytes - kUsbmuxHeaderLen)) {
        return false;
    }
    UsbmuxHeader hdr{};
    hdr.length = static_cast<uint32_t>(kUsbmuxHeaderLen + plist_xml.size());
    hdr.version = kUsbmuxVersionPlist;
    hdr.message = kUsbmuxMsgPlist;
    hdr.tag = tag;

    out.resize(hdr.length);
    encode_usbmux_header(hdr, out.data());
    std::memcpy(out.data() + kUsbmuxHeaderLen, plist_xml.data(), plist_xml.size());
    return true;
}

bool decode_usbmux_plist_packet(
    const std::vector<uint8_t>& bytes,
    uint32_t& out_tag,
    std::string& out_plist_xml
) {
    out_tag = 0;
    out_plist_xml.clear();
    if (bytes.size() < kUsbmuxHeaderLen) {
        return false;
    }
    UsbmuxHeader hdr{};
    if (!decode_usbmux_header(bytes.data(), hdr)) {
        return false;
    }
    if (hdr.length != bytes.size()
        || hdr.version != kUsbmuxVersionPlist
        || hdr.message != kUsbmuxMsgPlist) {
        return false;
    }
    out_tag = hdr.tag;
    out_plist_xml.assign(
        reinterpret_cast<const char*>(bytes.data() + kUsbmuxHeaderLen),
        bytes.size() - kUsbmuxHeaderLen
    );
    return true;
}

uint16_t to_usbmux_port_number(uint16_t host_port) {
    return static_cast<uint16_t>(((host_port & 0xFFU) << 8U) | ((host_port >> 8U) & 0xFFU));
}

std::string build_usbmux_list_devices_plist() {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
           "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
           "<plist version=\"1.0\">\n"
           "<dict>\n"
           "\t<key>MessageType</key>\n"
           "\t<string>ListDevices</string>\n"
           "\t<key>ClientVersionString</key>\n"
           "\t<string>HiveFabric-3.0</string>\n"
           "\t<key>ProgName</key>\n"
           "\t<string>hive-engine</string>\n"
           "</dict>\n"
           "</plist>\n";
}

std::string build_usbmux_connect_plist(uint32_t device_id, uint16_t host_tcp_port) {
    std::ostringstream oss;
    oss << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        << "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        << "<plist version=\"1.0\">\n"
        << "<dict>\n"
        << "\t<key>MessageType</key>\n"
        << "\t<string>Connect</string>\n"
        << "\t<key>DeviceID</key>\n"
        << "\t<integer>" << device_id << "</integer>\n"
        << "\t<key>PortNumber</key>\n"
        << "\t<integer>" << to_usbmux_port_number(host_tcp_port) << "</integer>\n"
        << "\t<key>ClientVersionString</key>\n"
        << "\t<string>HiveFabric-3.0</string>\n"
        << "\t<key>ProgName</key>\n"
        << "\t<string>hive-engine</string>\n"
        << "</dict>\n"
        << "</plist>\n";
    return oss.str();
}

UsbmuxCapabilities probe_usbmux_capabilities() {
    UsbmuxCapabilities caps{};
#ifdef __APPLE__
    caps.platform = "macos";
    caps.endpoint = "/var/run/usbmuxd";
    caps.daemon_available = (::access("/var/run/usbmuxd", R_OK | W_OK) == 0);
    caps.videotoolbox_hw_ready = true;
    caps.sip_safe = true;
    caps.notes = caps.daemon_available
        ? "Apple usbmuxd socket accessible; VideoToolbox HW encode ready"
        : "Apple usbmuxd socket not accessible; VideoToolbox HW encode ready";
#elif defined(_WIN32)
    caps.platform = "windows";
    caps.endpoint = "127.0.0.1:27015";
    caps.daemon_available = false;
    caps.videotoolbox_hw_ready = false;
    caps.sip_safe = true;
    caps.notes = "Windows usbmuxd probe uses passive TCP endpoint metadata (no socket connect)";
#else
    caps.platform = "linux";
    caps.endpoint = "/var/run/usbmuxd";
    caps.daemon_available = (::access("/var/run/usbmuxd", R_OK | W_OK) == 0);
    caps.videotoolbox_hw_ready = false;
    caps.sip_safe = true;
    caps.notes = caps.daemon_available
        ? "Linux usbmuxd socket accessible"
        : "Linux usbmuxd socket not accessible";
#endif
    return caps;
}

bool send_usbmux_plist_request(
    const std::string& socket_path,
    uint32_t tag,
    std::string_view plist_xml,
    std::string& out_reply_plist,
    std::string& out_err,
    int timeout_ms
) {
    out_reply_plist.clear();
    out_err.clear();

#ifdef _WIN32
    (void)socket_path;
    (void)tag;
    (void)plist_xml;
    (void)timeout_ms;
    out_err = "AF_UNIX usbmuxd transport is POSIX-only";
    return false;
#else
    if (socket_path.empty() || socket_path.size() > kMaxSunPathBytes) {
        out_err = "Invalid or overlong usbmuxd socket path";
        return false;
    }
    std::vector<uint8_t> packet;
    if (!encode_usbmux_plist_packet(tag, plist_xml, packet)) {
        out_err = "Invalid usbmuxd plist payload";
        return false;
    }

    const int clamped_timeout = std::max(50, timeout_ms);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(clamped_timeout);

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
            out_err = std::string("connect() failed: ") + std::strerror(errno);
            ::close(fd);
            return false;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int pr = ::poll(&pfd, 1, remaining_ms(deadline));
        if (pr <= 0) {
            ::close(fd);
            out_err = "usbmuxd connect timed out";
            return false;
        }
        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0 || so_err != 0) {
            ::close(fd);
            out_err = "usbmuxd connect failed";
            return false;
        }
    }

    if (!send_all_nb(fd, packet.data(), packet.size(), deadline)) {
        ::close(fd);
        out_err = "Failed to write usbmuxd plist request";
        return false;
    }

    uint8_t hdr_bytes[kUsbmuxHeaderLen]{};
    if (!recv_exact_nb(fd, hdr_bytes, kUsbmuxHeaderLen, deadline)) {
        ::close(fd);
        out_err = "Failed to read usbmuxd reply header";
        return false;
    }

    UsbmuxHeader hdr{};
    if (!decode_usbmux_header(hdr_bytes, hdr)) {
        ::close(fd);
        out_err = "Invalid usbmuxd reply header";
        return false;
    }

    std::vector<uint8_t> reply_bytes(hdr.length);
    std::memcpy(reply_bytes.data(), hdr_bytes, kUsbmuxHeaderLen);
    if (hdr.length > kUsbmuxHeaderLen) {
        if (!recv_exact_nb(fd, reply_bytes.data() + kUsbmuxHeaderLen, hdr.length - kUsbmuxHeaderLen, deadline)) {
            ::close(fd);
            out_err = "Failed to read usbmuxd reply payload";
            return false;
        }
    }
    ::close(fd);

    uint32_t reply_tag = 0;
    if (!decode_usbmux_plist_packet(reply_bytes, reply_tag, out_reply_plist)) {
        out_err = "Invalid usbmuxd plist reply packet";
        return false;
    }
    return true;
#endif
}

bool is_valid_apple_udid(std::string_view udid) {
    if (udid.size() < 8U || udid.size() > 64U) {
        return false;
    }
    if (udid.front() == '-' || udid.back() == '-') {
        return false;
    }
    if (udid.find("..") != std::string_view::npos) {
        return false;
    }
    for (char ch : udid) {
        if (!is_alnum(ch) && ch != '-') {
            return false;
        }
    }
    return true;
}

bool is_valid_web_client_id(std::string_view id) {
    if (id.empty() || id.size() > 64U) {
        return false;
    }
    if (id.find("..") != std::string_view::npos) {
        return false;
    }
    for (char ch : id) {
        if (!is_alnum(ch) && ch != '.' && ch != '_' && ch != '-') {
            return false;
        }
    }
    return true;
}

bool is_valid_webcodecs_string(std::string_view codec) {
    if (codec.size() < 4U || codec.size() > 32U) {
        return false;
    }
    for (char ch : codec) {
        if (!is_alnum(ch) && ch != '.' && ch != '_' && ch != '-') {
            return false;
        }
    }
    return codec == "canvas-2d-fallback"
        || codec.rfind("avc1.", 0U) == 0U
        || codec.rfind("hvc1.", 0U) == 0U
        || codec.rfind("hev1.", 0U) == 0U
        || codec.rfind("vp09.", 0U) == 0U
        || codec.rfind("av01.", 0U) == 0U;
}

bool UniversalClientRegistry::upsert_apple(
    const AppleDeviceSessionSpec& spec,
    AppleDeviceSessionRecord& out_record,
    std::string& out_err
) {
    out_err.clear();
    if (!is_valid_apple_udid(spec.udid)) {
        out_err = "Invalid Apple UDID";
        return false;
    }
    if (!is_valid_hex_node_id(spec.node_id)) {
        out_err = "Invalid 16-hex node_id";
        return false;
    }
    if (spec.width_px < 320U || spec.width_px > 7680U || spec.height_px < 240U || spec.height_px > 4320U) {
        out_err = "Apple display dimensions out of bounds";
        return false;
    }
    if (spec.dpi < 120U || spec.dpi > 600U) {
        out_err = "Apple DPI out of bounds";
        return false;
    }
    if (spec.refresh_hz < 24U || spec.refresh_hz > 120U) {
        out_err = "Apple refresh rate out of bounds";
        return false;
    }
    if (spec.usbmux_port < 1024U) {
        out_err = "Apple usbmux port out of bounds";
        return false;
    }
    if (spec.codec != "hevc" && spec.codec != "h264") {
        out_err = "Apple codec must be hevc or h264";
        return false;
    }

    AppleDeviceSessionRecord rec{};
    rec.spec = spec;
    rec.stream_width_px = spec.width_px & ~1U;
    rec.stream_height_px = spec.height_px & ~1U;
    rec.physical_width_mm = (static_cast<double>(rec.stream_width_px) * kMmPerInch) / static_cast<double>(spec.dpi);
    rec.physical_height_mm = (static_cast<double>(rec.stream_height_px) * kMmPerInch) / static_cast<double>(spec.dpi);

    std::lock_guard<std::mutex> lock(mu_);
    for (auto& existing : apple_records_) {
        if (existing.spec.udid == spec.udid) {
            existing = rec;
            out_record = rec;
            return true;
        }
    }
    if (apple_records_.size() >= kMaxAppleDevices) {
        out_err = "Apple device registry capacity reached";
        return false;
    }
    apple_records_.push_back(rec);
    out_record = rec;
    return true;
}

bool UniversalClientRegistry::remove_apple(std::string_view udid) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = apple_records_.begin(); it != apple_records_.end(); ++it) {
        if (it->spec.udid == udid) {
            apple_records_.erase(it);
            return true;
        }
    }
    return false;
}

std::vector<AppleDeviceSessionRecord> UniversalClientRegistry::list_apple() const {
    std::lock_guard<std::mutex> lock(mu_);
    auto copy = apple_records_;
    std::sort(copy.begin(), copy.end(), [](const auto& a, const auto& b) {
        return a.spec.udid < b.spec.udid;
    });
    return copy;
}

bool UniversalClientRegistry::upsert_web(
    const WebCodecsClientSpec& spec,
    WebCodecsClientRecord& out_record,
    std::string& out_err
) {
    out_err.clear();
    if (!is_valid_web_client_id(spec.client_id)) {
        out_err = "Invalid WebCodecs client_id";
        return false;
    }
    if (!is_valid_hex_node_id(spec.node_id)) {
        out_err = "Invalid 16-hex node_id";
        return false;
    }
    if (spec.width_px < 320U || spec.width_px > 7680U || spec.height_px < 240U || spec.height_px > 4320U) {
        out_err = "WebCodecs display dimensions out of bounds";
        return false;
    }
    if (spec.dpi_scale_milli < 500U || spec.dpi_scale_milli > 4000U) {
        out_err = "WebCodecs dpi_scale_milli out of bounds";
        return false;
    }
    if (spec.refresh_hz < 24U || spec.refresh_hz > 240U) {
        out_err = "WebCodecs refresh rate out of bounds";
        return false;
    }
    if (!is_valid_webcodecs_string(spec.codec)) {
        out_err = "Invalid WebCodecs codec string";
        return false;
    }

    WebCodecsClientRecord rec{};
    rec.spec = spec;
    rec.stream_width_px = spec.width_px & ~1U;
    rec.stream_height_px = spec.height_px & ~1U;
    const double dpi_scale = static_cast<double>(spec.dpi_scale_milli) / 1000.0;
    rec.physical_width_mm = (static_cast<double>(rec.stream_width_px) / dpi_scale) * kMmPerInch / 96.0;
    rec.physical_height_mm = (static_cast<double>(rec.stream_height_px) / dpi_scale) * kMmPerInch / 96.0;

    std::lock_guard<std::mutex> lock(mu_);
    for (auto& existing : web_records_) {
        if (existing.spec.client_id == spec.client_id) {
            existing = rec;
            out_record = rec;
            return true;
        }
    }
    if (web_records_.size() >= kMaxWebClients) {
        out_err = "WebCodecs client registry capacity reached";
        return false;
    }
    web_records_.push_back(rec);
    out_record = rec;
    return true;
}

bool UniversalClientRegistry::remove_web(std::string_view client_id) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = web_records_.begin(); it != web_records_.end(); ++it) {
        if (it->spec.client_id == client_id) {
            web_records_.erase(it);
            return true;
        }
    }
    return false;
}

std::vector<WebCodecsClientRecord> UniversalClientRegistry::list_web() const {
    std::lock_guard<std::mutex> lock(mu_);
    auto copy = web_records_;
    std::sort(copy.begin(), copy.end(), [](const auto& a, const auto& b) {
        return a.spec.client_id < b.spec.client_id;
    });
    return copy;
}

void UniversalClientRegistry::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    apple_records_.clear();
    web_records_.clear();
}

}  // namespace hive::mobile
