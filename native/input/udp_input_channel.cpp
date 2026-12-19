#include "udp_input_channel.hpp"
#include "chacha20_poly1305.hpp"
#include "hmac_sha256.hpp"

#include <cstring>
#include <limits>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace hive::input {

namespace {

inline void store32_be(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}

inline uint32_t load32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24U)
        | (static_cast<uint32_t>(p[1]) << 16U)
        | (static_cast<uint32_t>(p[2]) << 8U)
        | static_cast<uint32_t>(p[3]);
}

inline void store64_be(uint8_t* p, uint64_t v) {
    for (size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> ((7U - i) * 8U)) & 0xFFU);
    }
}

inline uint64_t load64_be(const uint8_t* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) {
        v = (v << 8U) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

bool is_allowed_ipv4(uint32_t addr, bool allow_loopback) {
    const uint8_t b0 = static_cast<uint8_t>((addr >> 24U) & 0xFFU);
    const uint8_t b1 = static_cast<uint8_t>((addr >> 16U) & 0xFFU);

    // Reject 0.0.0.0/8, multicast (224.0.0.0/4), broadcast/reserved (240.0.0.0/4)
    if (b0 == 0U || b0 >= 224U) {
        return false;
    }
    // Reject link-local 169.254.0.0/16
    if (b0 == 169U && b1 == 254U) {
        return false;
    }
    // Loopback 127.0.0.0/8
    if (b0 == 127U) {
        return allow_loopback;
    }
    // Private RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if (b0 == 10U) {
        return true;
    }
    if (b0 == 172U && b1 >= 16U && b1 <= 31U) {
        return true;
    }
    if (b0 == 192U && b1 == 168U) {
        return true;
    }
    // Tailscale CGNAT: 100.64.0.0/10
    if (b0 == 100U && b1 >= 64U && b1 <= 127U) {
        return true;
    }
    return false;
}

bool is_allowed_ipv6(const uint8_t b[16], bool allow_loopback) {
    bool all_zero = true;
    for (size_t i = 0; i < 16; ++i) {
        if (b[i] != 0U) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) {
        return false;  // ::
    }
    // Multicast ff00::/8
    if (b[0] == 0xFFU) {
        return false;
    }
    // Link-local fe80::/10
    if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) {
        return false;
    }
    // Loopback ::1
    bool is_loopback = true;
    for (size_t i = 0; i < 15; ++i) {
        if (b[i] != 0U) {
            is_loopback = false;
            break;
        }
    }
    if (is_loopback && b[15] == 1U) {
        return allow_loopback;
    }
    // IPv4-mapped ::ffff:a.b.c.d
    bool is_v4_mapped = true;
    for (size_t i = 0; i < 10; ++i) {
        if (b[i] != 0U) {
            is_v4_mapped = false;
            break;
        }
    }
    if (is_v4_mapped && b[10] == 0xFFU && b[11] == 0xFFU) {
        const uint32_t v4 = load32_be(b + 12);
        return is_allowed_ipv4(v4, allow_loopback);
    }
    // Unique Local IPv6 fc00::/7
    if ((b[0] & 0xFEU) == 0xFCU) {
        return true;
    }
    return false;
}

bool is_allowed_bind_ip(std::string_view ip, bool allow_loopback) {
    if (ip == "0.0.0.0" || ip == "::") {
        return true;
    }
    return is_allowed_peer_ip(ip, allow_loopback);
}

bool is_allowed_sockaddr(const sockaddr_storage& ss, size_t ss_len, bool allow_loopback) {
    if (ss.ss_family == AF_INET && ss_len >= sizeof(sockaddr_in)) {
        const auto* addr4 = reinterpret_cast<const sockaddr_in*>(&ss);
        return is_allowed_ipv4(ntohl(addr4->sin_addr.s_addr), allow_loopback);
    }
    if (ss.ss_family == AF_INET6 && ss_len >= sizeof(sockaddr_in6)) {
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        return is_allowed_ipv6(addr6->sin6_addr.s6_addr, allow_loopback);
    }
    return false;
}

}  // namespace

bool is_allowed_peer_ip(std::string_view ip, bool allow_loopback) {
    if (ip.empty() || ip.size() > 64U) {
        return false;
    }
    std::string ip_str(ip);

    in_addr v4{};
    if (::inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        const uint32_t host_addr = ntohl(v4.s_addr);
        return is_allowed_ipv4(host_addr, allow_loopback);
    }

    in6_addr v6{};
    if (::inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
        return is_allowed_ipv6(v6.s6_addr, allow_loopback);
    }
    return false;
}

UdpInputChannel::~UdpInputChannel() {
    clear_keys();
    close_socket();
}

void UdpInputChannel::clear_keys() {
    std::lock_guard<std::mutex> lock(mutex_);
    hive::ipc::secure_zero(key_.data(), key_.size());
    has_keys_ = false;
    session_epoch_ = 1;
    send_seq_ = 0;
    recv_max_seq_ = 0;
    recv_bitmap_ = 0;
}

void UdpInputChannel::close_socket_locked() {
#ifdef _WIN32
    if (sock_ != static_cast<uintptr_t>(INVALID_SOCKET)) {
        closesocket(static_cast<SOCKET>(sock_));
        sock_ = static_cast<uintptr_t>(INVALID_SOCKET);
    }
    if (wsa_initialized_) {
        WSACleanup();
        wsa_initialized_ = false;
    }
#else
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
#endif
    bound_port_ = 0;
    bound_family_ = 0;
    allow_loopback_ = false;
    has_peer_ = false;
    peer_addr_.fill(0);
    peer_addr_len_ = 0;
}

void UdpInputChannel::close_socket() {
    std::lock_guard<std::mutex> lock(mutex_);
    close_socket_locked();
}

bool UdpInputChannel::is_bound_locked() const {
#ifdef _WIN32
    return sock_ != static_cast<uintptr_t>(INVALID_SOCKET);
#else
    return fd_ >= 0;
#endif
}

bool UdpInputChannel::is_bound() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return is_bound_locked();
}

bool UdpInputChannel::has_peer() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return has_peer_;
}

bool UdpInputChannel::has_keys() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return has_keys_;
}

uint16_t UdpInputChannel::bound_port() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return bound_port_;
}

uintptr_t UdpInputChannel::native_handle() const {
    std::lock_guard<std::mutex> lock(mutex_);
#ifdef _WIN32
    return sock_;
#else
    return fd_ >= 0 ? static_cast<uintptr_t>(fd_) : ~uintptr_t{0};
#endif
}

bool UdpInputChannel::can_bind_and_peer(
    std::string_view bind_ip,
    std::string_view peer_ip,
    uint16_t peer_port,
    bool allow_loopback
) {
    if (!is_allowed_bind_ip(bind_ip, allow_loopback)) {
        return false;
    }
    std::string bind_str(bind_ip);
    int bind_family = AF_UNSPEC;
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, bind_str.c_str(), &v4) == 1) {
        bind_family = AF_INET;
    } else if (::inet_pton(AF_INET6, bind_str.c_str(), &v6) == 1) {
        bind_family = AF_INET6;
    } else {
        return false;
    }

    if (!peer_ip.empty() || peer_port > 0U) {
        if (peer_port == 0U || !is_allowed_peer_ip(peer_ip, allow_loopback)) {
            return false;
        }
        std::string peer_str(peer_ip);
        int peer_family = AF_UNSPEC;
        if (::inet_pton(AF_INET, peer_str.c_str(), &v4) == 1) {
            peer_family = AF_INET;
        } else if (::inet_pton(AF_INET6, peer_str.c_str(), &v6) == 1) {
            peer_family = AF_INET6;
        } else {
            return false;
        }
        if (peer_family != bind_family) {
            return false;
        }
    }
    return true;
}

bool UdpInputChannel::bind_local(
    std::string_view bind_ip,
    uint16_t port,
    bool allow_loopback,
    uint16_t* out_bound_port
) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_allowed_bind_ip(bind_ip, allow_loopback)) {
        return false;
    }

    std::string ip_str(bind_ip);
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = AF_UNSPEC;

    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        family = AF_INET;
        auto* addr4 = reinterpret_cast<sockaddr_in*>(&ss);
        addr4->sin_family = AF_INET;
        addr4->sin_addr = v4;
        addr4->sin_port = htons(port);
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
        family = AF_INET6;
        auto* addr6 = reinterpret_cast<sockaddr_in6*>(&ss);
        addr6->sin6_family = AF_INET6;
        addr6->sin6_addr = v6;
        addr6->sin6_port = htons(port);
        ss_len = sizeof(sockaddr_in6);
    } else {
        return false;
    }

#ifdef _WIN32
    WSADATA wsa_data{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        return false;
    }

    SOCKET s = ::socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        WSACleanup();
        return false;
    }
    u_long nonblock = 1;
    if (ioctlsocket(s, FIONBIO, &nonblock) != 0) {
        closesocket(s);
        WSACleanup();
        return false;
    }
    if (::bind(s, reinterpret_cast<const sockaddr*>(&ss), static_cast<int>(ss_len)) == SOCKET_ERROR) {
        closesocket(s);
        WSACleanup();
        return false;
    }
    sockaddr_storage bound_ss{};
    int bound_len = static_cast<int>(sizeof(bound_ss));
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&bound_ss), &bound_len) == SOCKET_ERROR) {
        closesocket(s);
        WSACleanup();
        return false;
    }
    {
        const int dscp_ef = 0xB8;
        if (family == AF_INET) {
            (void)::setsockopt(s, IPPROTO_IP, IP_TOS, reinterpret_cast<const char*>(&dscp_ef), sizeof(dscp_ef));
        } else {
            (void)::setsockopt(s, IPPROTO_IPV6, IPV6_TCLASS, reinterpret_cast<const char*>(&dscp_ef), sizeof(dscp_ef));
        }
    }
    close_socket_locked();
    sock_ = static_cast<uintptr_t>(s);
    wsa_initialized_ = true;
#else
    int fd = ::socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        ::close(fd);
        return false;
    }
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0) {
        ::close(fd);
        return false;
    }
    sockaddr_storage bound_ss{};
    socklen_t bound_len = sizeof(bound_ss);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound_ss), &bound_len) < 0) {
        ::close(fd);
        return false;
    }
    {
        const int dscp_ef = 0xB8;
        if (family == AF_INET) {
            (void)::setsockopt(fd, IPPROTO_IP, IP_TOS, &dscp_ef, sizeof(dscp_ef));
        } else {
            (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &dscp_ef, sizeof(dscp_ef));
        }
    }
    close_socket_locked();
    fd_ = fd;
#endif

    bound_family_ = family;
    allow_loopback_ = allow_loopback;
    if (family == AF_INET) {
        bound_port_ = ntohs(reinterpret_cast<const sockaddr_in*>(&bound_ss)->sin_port);
    } else {
        bound_port_ = ntohs(reinterpret_cast<const sockaddr_in6*>(&bound_ss)->sin6_port);
    }
    if (out_bound_port != nullptr) {
        *out_bound_port = bound_port_;
    }
    return true;
}

bool UdpInputChannel::set_peer(std::string_view peer_ip, uint16_t peer_port, bool allow_loopback) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (peer_port == 0U || !is_allowed_peer_ip(peer_ip, allow_loopback)) {
        return false;
    }
    std::string ip_str(peer_ip);
    sockaddr_storage ss{};
    int ss_len = 0;

    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        if (bound_family_ != 0 && bound_family_ != AF_INET) {
            return false;
        }
        auto* addr4 = reinterpret_cast<sockaddr_in*>(&ss);
        addr4->sin_family = AF_INET;
        addr4->sin_addr = v4;
        addr4->sin_port = htons(peer_port);
        ss_len = static_cast<int>(sizeof(sockaddr_in));
    } else if (::inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
        if (bound_family_ != 0 && bound_family_ != AF_INET6) {
            return false;
        }
        auto* addr6 = reinterpret_cast<sockaddr_in6*>(&ss);
        addr6->sin6_family = AF_INET6;
        addr6->sin6_addr = v6;
        addr6->sin6_port = htons(peer_port);
        ss_len = static_cast<int>(sizeof(sockaddr_in6));
    } else {
        return false;
    }

    if (static_cast<size_t>(ss_len) > peer_addr_.size()) {
        return false;
    }
    peer_addr_.fill(0);
    std::memcpy(peer_addr_.data(), &ss, static_cast<size_t>(ss_len));
    peer_addr_len_ = ss_len;
    has_peer_ = true;
    return true;
}

bool UdpInputChannel::can_configure_keys_locked(const uint8_t key[32], uint32_t session_epoch) const {
    if (key == nullptr) {
        return false;
    }
    if (has_keys_ && hive::ipc::ct_equal(key_.data(), key, 32U)) {
        if (session_epoch < session_epoch_) {
            return false;
        }
    }
    return true;
}

bool UdpInputChannel::can_configure_keys(const uint8_t key[32], uint32_t session_epoch) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return can_configure_keys_locked(key, session_epoch);
}

bool UdpInputChannel::configure_keys(const uint8_t key[32], uint32_t session_epoch) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!can_configure_keys_locked(key, session_epoch)) {
        return false;
    }
    if (has_keys_ && hive::ipc::ct_equal(key_.data(), key, 32U) && session_epoch == session_epoch_) {
        return true;
    }
    std::memcpy(key_.data(), key, 32U);
    has_keys_ = true;
    session_epoch_ = session_epoch;
    send_seq_ = 0;
    recv_max_seq_ = 0;
    recv_bitmap_ = 0;
    return true;
}

bool UdpInputChannel::seal_event_packet_locked(const InputEvent& ev, uint8_t out_packet[kUdpInputPacketLen]) {
    if (!has_keys_ || out_packet == nullptr) {
        return false;
    }
    if (send_seq_ == std::numeric_limits<uint64_t>::max()) {
        return false;
    }
    std::vector<uint8_t> pt;
    if (!serialize_input_event(ev, pt) || pt.size() != kInputEventWireLen) {
        return false;
    }

    const uint64_t seq = send_seq_ + 1ULL;
    store32_be(out_packet + 0, kUdpInputMagic);
    store32_be(out_packet + 4, session_epoch_);
    store64_be(out_packet + 8, seq);

    // Nonce is [4B session_epoch BE][8B packet_seq BE] = out_packet[4..15]
    // AAD is first 16 header bytes = out_packet[0..15]
    if (!hive::crypto::aead_encrypt(
            key_.data(),
            out_packet + 4,
            out_packet,
            16U,
            pt.data(),
            kInputEventWireLen,
            out_packet + 16,
            out_packet + 52)) {
        return false;
    }

    send_seq_ = seq;
    return true;
}

bool UdpInputChannel::seal_event_packet(const InputEvent& ev, uint8_t out_packet[kUdpInputPacketLen]) {
    std::lock_guard<std::mutex> lock(mutex_);
    return seal_event_packet_locked(ev, out_packet);
}

bool UdpInputChannel::accept_or_reject_seq(uint64_t seq, bool commit) {
    if (seq == 0ULL) {
        return false;
    }
    if (seq > recv_max_seq_) {
        if (commit) {
            const uint64_t diff = seq - recv_max_seq_;
            if (diff >= 64ULL) {
                recv_bitmap_ = 1ULL;
            } else {
                recv_bitmap_ = (recv_bitmap_ << diff) | 1ULL;
            }
            recv_max_seq_ = seq;
        }
        return true;
    }
    const uint64_t diff = recv_max_seq_ - seq;
    if (diff >= 64ULL) {
        return false;
    }
    if ((recv_bitmap_ & (1ULL << diff)) != 0ULL) {
        return false;
    }
    if (commit) {
        recv_bitmap_ |= (1ULL << diff);
    }
    return true;
}

bool UdpInputChannel::open_event_packet_locked(const uint8_t packet[kUdpInputPacketLen], InputEvent& out) {
    if (!has_keys_ || packet == nullptr) {
        return false;
    }
    if (load32_be(packet + 0) != kUdpInputMagic) {
        return false;
    }
    const uint32_t epoch = load32_be(packet + 4);
    if (epoch != session_epoch_) {
        return false;
    }
    const uint64_t seq = load64_be(packet + 8);
    if (!accept_or_reject_seq(seq, false)) {
        return false;
    }

    std::array<uint8_t, kInputEventWireLen> pt{};
    if (!hive::crypto::aead_decrypt(
            key_.data(),
            packet + 4,
            packet,
            16U,
            packet + 16,
            kInputEventWireLen,
            packet + 52,
            pt.data())) {
        return false;
    }

    InputEvent parsed;
    if (!deserialize_input_event(pt.data(), pt.size(), parsed)) {
        return false;
    }

    // Commit anti-replay window only after full AEAD + wire validation succeeds
    accept_or_reject_seq(seq, true);
    out = parsed;
    return true;
}

bool UdpInputChannel::open_event_packet(const uint8_t packet[kUdpInputPacketLen], InputEvent& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    return open_event_packet_locked(packet, out);
}

bool UdpInputChannel::send_event(const InputEvent& ev) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_bound_locked() || !has_peer_) {
        return false;
    }
    uint8_t packet[kUdpInputPacketLen]{};
    if (!seal_event_packet_locked(ev, packet)) {
        return false;
    }
#ifdef _WIN32
    const int sent = ::sendto(
        static_cast<SOCKET>(sock_),
        reinterpret_cast<const char*>(packet),
        static_cast<int>(kUdpInputPacketLen),
        0,
        reinterpret_cast<const sockaddr*>(peer_addr_.data()),
        peer_addr_len_
    );
    return sent == static_cast<int>(kUdpInputPacketLen);
#else
    const ssize_t sent = ::sendto(
        fd_,
        packet,
        kUdpInputPacketLen,
        0,
        reinterpret_cast<const sockaddr*>(peer_addr_.data()),
        static_cast<socklen_t>(peer_addr_len_)
    );
    return sent == static_cast<ssize_t>(kUdpInputPacketLen);
#endif
}

bool UdpInputChannel::recv_event(InputEvent& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_bound_locked()) {
        return false;
    }
    uint8_t packet[kUdpInputPacketLen + 1]{};
    sockaddr_storage src{};
#ifdef _WIN32
    int src_len = sizeof(src);
    const int recvd = ::recvfrom(
        static_cast<SOCKET>(sock_),
        reinterpret_cast<char*>(packet),
        static_cast<int>(sizeof(packet)),
        0,
        reinterpret_cast<sockaddr*>(&src),
        &src_len
    );
    if (recvd != static_cast<int>(kUdpInputPacketLen) || src_len <= 0) {
        return false;
    }
    if (!is_allowed_sockaddr(src, static_cast<size_t>(src_len), allow_loopback_)) {
        return false;
    }
#else
    socklen_t src_len = sizeof(src);
    const ssize_t recvd = ::recvfrom(
        fd_,
        packet,
        sizeof(packet),
        0,
        reinterpret_cast<sockaddr*>(&src),
        &src_len
    );
    if (recvd != static_cast<ssize_t>(kUdpInputPacketLen)) {
        return false;
    }
    if (!is_allowed_sockaddr(src, static_cast<size_t>(src_len), allow_loopback_)) {
        return false;
    }
#endif
    return open_event_packet_locked(packet, out);
}

}  // namespace hive::input
