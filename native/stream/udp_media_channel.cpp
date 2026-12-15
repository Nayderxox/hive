#include "udp_media_channel.hpp"
#include "chacha20_poly1305.hpp"
#include "hmac_sha256.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <string>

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

namespace hive::stream {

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
    for (size_t i = 0; i < 16U; ++i) {
        if (b[i] != 0U) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) {
        return false;  // ::
    }
    if (b[0] == 0xFFU) {
        return false;  // Multicast ff00::/8
    }
    if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) {
        return false;  // Link-local fe80::/10
    }
    bool is_loopback = true;
    for (size_t i = 0; i < 15U; ++i) {
        if (b[i] != 0U) {
            is_loopback = false;
            break;
        }
    }
    if (is_loopback && b[15] == 1U) {
        return allow_loopback;
    }
    bool is_v4_mapped = true;
    for (size_t i = 0; i < 10U; ++i) {
        if (b[i] != 0U) {
            is_v4_mapped = false;
            break;
        }
    }
    if (is_v4_mapped && b[10] == 0xFFU && b[11] == 0xFFU) {
        return is_allowed_ipv4(load32_be(b + 12), allow_loopback);
    }
    // Unique Local IPv6 fc00::/7
    if ((b[0] & 0xFEU) == 0xFCU) {
        return true;
    }
    return false;
}

bool is_allowed_peer_ip(std::string_view ip, bool allow_loopback) {
    if (ip.empty() || ip.size() > 64U) {
        return false;
    }
    std::string ip_str(ip);

    in_addr v4{};
    if (::inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        return is_allowed_ipv4(ntohl(v4.s_addr), allow_loopback);
    }

    in6_addr v6{};
    if (::inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
        return is_allowed_ipv6(v6.s6_addr, allow_loopback);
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

UdpMediaChannel::~UdpMediaChannel() {
    clear_keys();
    close_socket();
}

void UdpMediaChannel::clear_keys() {
    std::lock_guard<std::mutex> lock(mutex_);
    hive::ipc::secure_zero(key_.data(), key_.size());
    has_keys_ = false;
    session_epoch_ = 1;
    send_seq_ = 0;
    next_frame_id_ = 0;
    recv_max_seq_ = 0;
    recv_bitmap_.fill(0ULL);
    reassembler_.reset();
}

void UdpMediaChannel::close_socket_locked() {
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

void UdpMediaChannel::close_socket() {
    std::lock_guard<std::mutex> lock(mutex_);
    close_socket_locked();
}

bool UdpMediaChannel::is_bound_locked() const {
#ifdef _WIN32
    return sock_ != static_cast<uintptr_t>(INVALID_SOCKET);
#else
    return fd_ >= 0;
#endif
}

bool UdpMediaChannel::is_bound() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return is_bound_locked();
}

bool UdpMediaChannel::has_peer() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return has_peer_;
}

uint16_t UdpMediaChannel::bound_port() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return bound_port_;
}

uint16_t UdpMediaChannel::max_shard_bytes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return max_shard_bytes_;
}

uintptr_t UdpMediaChannel::native_handle() const {
    std::lock_guard<std::mutex> lock(mutex_);
#ifdef _WIN32
    return sock_;
#else
    return fd_ >= 0 ? static_cast<uintptr_t>(fd_) : ~uintptr_t{0};
#endif
}

MediaStats UdpMediaChannel::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    MediaStats copy = stats_;
    copy.frames_dropped_incomplete = reassembler_.frames_dropped_incomplete();
    return copy;
}

void UdpMediaChannel::set_stream_params(uint16_t max_shard_bytes, uint8_t fec_parity_shards) {
    std::lock_guard<std::mutex> lock(mutex_);
    max_shard_bytes_ = std::clamp(
        max_shard_bytes,
        kMinShardBytes,
        static_cast<uint16_t>(kMaxShardBytes)
    );
    fec_parity_shards_ = std::min(fec_parity_shards, kMaxParityShards);
}

bool UdpMediaChannel::can_bind_and_peer(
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

bool UdpMediaChannel::bind_local(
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

    constexpr int kMediaSocketBufBytes = 2 * 1024 * 1024;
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
    const int buf_bytes = kMediaSocketBufBytes;
    (void)::setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf_bytes), static_cast<int>(sizeof(buf_bytes)));
    (void)::setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf_bytes), static_cast<int>(sizeof(buf_bytes)));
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
    const int buf_bytes = kMediaSocketBufBytes;
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_bytes, sizeof(buf_bytes));
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_bytes, sizeof(buf_bytes));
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

bool UdpMediaChannel::set_peer(std::string_view peer_ip, uint16_t peer_port, bool allow_loopback) {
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

bool UdpMediaChannel::can_configure_keys_locked(const uint8_t key[32], uint32_t session_epoch) const {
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

bool UdpMediaChannel::can_configure_keys(const uint8_t key[32], uint32_t session_epoch) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return can_configure_keys_locked(key, session_epoch);
}

bool UdpMediaChannel::configure_keys(const uint8_t key[32], uint32_t session_epoch) {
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
    next_frame_id_ = 0;
    recv_max_seq_ = 0;
    recv_bitmap_.fill(0ULL);
    reassembler_.reset();
    return true;
}

bool UdpMediaChannel::accept_or_reject_seq(uint64_t seq, bool commit) {
    if (seq == 0ULL) {
        return false;
    }
    if (seq > recv_max_seq_) {
        if (commit) {
            const uint64_t shift = seq - recv_max_seq_;
            if (shift >= 256ULL) {
                recv_bitmap_.fill(0ULL);
                recv_bitmap_[0] = 1ULL;
            } else {
                const size_t word_shift = static_cast<size_t>(shift / 64ULL);
                const unsigned bit_shift = static_cast<unsigned>(shift % 64ULL);
                for (int i = 3; i >= 0; --i) {
                    uint64_t val = 0ULL;
                    if (i >= static_cast<int>(word_shift)) {
                        val = recv_bitmap_[static_cast<size_t>(i) - word_shift] << bit_shift;
                        if (bit_shift > 0U && i > static_cast<int>(word_shift)) {
                            val |= recv_bitmap_[static_cast<size_t>(i) - word_shift - 1U] >> (64U - bit_shift);
                        }
                    }
                    recv_bitmap_[static_cast<size_t>(i)] = val;
                }
                recv_bitmap_[0] |= 1ULL;
            }
            recv_max_seq_ = seq;
        }
        return true;
    }
    const uint64_t diff = recv_max_seq_ - seq;
    if (diff >= 256ULL) {
        return false;
    }
    const size_t word = static_cast<size_t>(diff / 64ULL);
    const unsigned bit = static_cast<unsigned>(diff % 64ULL);
    if ((recv_bitmap_[word] & (1ULL << bit)) != 0ULL) {
        return false;
    }
    if (commit) {
        recv_bitmap_[word] |= (1ULL << bit);
    }
    return true;
}

bool UdpMediaChannel::seal_frame_locked(
    StreamKind kind,
    uint8_t flags,
    const uint8_t* data,
    size_t len,
    uint8_t parity_override,
    uint32_t* out_frame_id,
    std::vector<std::vector<uint8_t>>& out_packets
) {
    out_packets.clear();
    if (!has_keys_ || data == nullptr || len == 0U || len > kMaxFrameBytes
        || !is_valid_stream_kind(static_cast<uint8_t>(kind))
        || parity_override > kMaxParityShards) {
        return false;
    }

    const size_t logical_len = 4U + len;
    const size_t k_calc = (logical_len + max_shard_bytes_ - 1U) / max_shard_bytes_;
    if (k_calc == 0U || k_calc > kMaxDataShards) {
        return false;
    }
    const uint8_t k = static_cast<uint8_t>(k_calc);
    const uint8_t m = parity_override;
    const size_t shard_len = (logical_len + k - 1U) / k;
    if (shard_len < 1U || shard_len > kMaxShardBytes) {
        return false;
    }

    const size_t total_shards = static_cast<size_t>(k) + static_cast<size_t>(m);
    if (send_seq_ > std::numeric_limits<uint64_t>::max() - total_shards) {
        return false;
    }

    std::vector<std::vector<uint8_t>> data_bufs(k, std::vector<uint8_t>(shard_len, 0U));
    std::vector<std::vector<uint8_t>> parity_bufs(m, std::vector<uint8_t>(shard_len, 0U));

    uint8_t len_prefix[4]{};
    store32_be(len_prefix, static_cast<uint32_t>(len));
    for (size_t i = 0; i < 4U; ++i) {
        data_bufs[i / shard_len][i % shard_len] = len_prefix[i];
    }

    size_t remaining = len;
    size_t src_pos = 0U;
    size_t logical_pos = 4U;
    while (remaining > 0U) {
        const size_t s_idx = logical_pos / shard_len;
        const size_t s_off = logical_pos % shard_len;
        const size_t chunk = std::min(remaining, shard_len - s_off);
        std::memcpy(data_bufs[s_idx].data() + s_off, data + src_pos, chunk);
        src_pos += chunk;
        logical_pos += chunk;
        remaining -= chunk;
    }

    if (m > 0U) {
        std::array<const uint8_t*, kMaxDataShards> data_ptrs{};
        std::array<uint8_t*, kMaxParityShards> parity_ptrs{};
        for (uint8_t j = 0; j < k; ++j) {
            data_ptrs[j] = data_bufs[j].data();
        }
        for (uint8_t i = 0; i < m; ++i) {
            parity_ptrs[i] = parity_bufs[i].data();
        }
        if (!encode_parity(data_ptrs.data(), k, m, shard_len, parity_ptrs.data())) {
            return false;
        }
    }

    uint32_t frame_id = next_frame_id_ + 1U;
    if (frame_id == 0U) {
        frame_id = 1U;
    }

    std::vector<std::vector<uint8_t>> packets;
    packets.reserve(total_shards);
    const size_t pkt_len = kMediaHeaderLen + shard_len + kMediaTagLen;

    for (size_t s = 0; s < total_shards; ++s) {
        std::vector<uint8_t> pkt(pkt_len, 0U);
        MediaPacketHeader hdr;
        hdr.session_epoch = session_epoch_;
        hdr.packet_seq = send_seq_ + 1ULL + static_cast<uint64_t>(s);
        hdr.frame_id = frame_id;
        hdr.shard_idx = static_cast<uint16_t>(s);
        hdr.data_shards = k;
        hdr.parity_shards = m;
        hdr.stream_kind = kind;
        hdr.frame_flags = flags;
        hdr.shard_len = static_cast<uint16_t>(shard_len);
        encode_media_header(hdr, pkt.data());

        const uint8_t* pt = (s < k) ? data_bufs[s].data() : parity_bufs[s - k].data();
        // Nonce is pkt[4..15], AAD is pkt[0..27]
        if (!hive::crypto::aead_encrypt(
                key_.data(),
                pkt.data() + 4,
                pkt.data(),
                kMediaHeaderLen,
                pt,
                shard_len,
                pkt.data() + kMediaHeaderLen,
                pkt.data() + kMediaHeaderLen + shard_len)) {
            return false;
        }
        packets.push_back(std::move(pkt));
    }

    send_seq_ += static_cast<uint64_t>(total_shards);
    next_frame_id_ = frame_id;
    if (out_frame_id != nullptr) {
        *out_frame_id = frame_id;
    }
    out_packets = std::move(packets);
    return true;
}

bool UdpMediaChannel::seal_frame(
    StreamKind kind,
    uint8_t flags,
    const uint8_t* data,
    size_t len,
    uint8_t parity_override,
    uint32_t* out_frame_id,
    std::vector<std::vector<uint8_t>>& out_packets
) {
    std::lock_guard<std::mutex> lock(mutex_);
    return seal_frame_locked(kind, flags, data, len, parity_override, out_frame_id, out_packets);
}

bool UdpMediaChannel::ingest_packet_locked(
    const uint8_t* packet,
    size_t len,
    bool& out_frame_ready,
    AssembledFrame& out_frame
) {
    out_frame_ready = false;
    if (!has_keys_ || packet == nullptr || len < kMediaHeaderLen + kMediaTagLen + 1U) {
        ++stats_.packets_dropped;
        return false;
    }

    MediaPacketHeader hdr;
    if (!decode_media_header(packet, hdr)) {
        ++stats_.packets_dropped;
        return false;
    }
    if (hdr.session_epoch != session_epoch_) {
        ++stats_.packets_dropped;
        return false;
    }
    if (len != kMediaHeaderLen + static_cast<size_t>(hdr.shard_len) + kMediaTagLen) {
        ++stats_.packets_dropped;
        return false;
    }
    if (!accept_or_reject_seq(hdr.packet_seq, false)) {
        ++stats_.packets_dropped;
        return false;
    }

    std::vector<uint8_t> pt(hdr.shard_len, 0U);
    if (!hive::crypto::aead_decrypt(
            key_.data(),
            packet + 4,
            packet,
            kMediaHeaderLen,
            packet + kMediaHeaderLen,
            hdr.shard_len,
            packet + kMediaHeaderLen + hdr.shard_len,
            pt.data())) {
        ++stats_.packets_dropped;
        return false;
    }

    // Commit anti-replay window only after AEAD verification succeeds
    accept_or_reject_seq(hdr.packet_seq, true);
    ++stats_.packets_recv;
    stats_.bytes_recv += static_cast<uint64_t>(len);

    const bool ok = reassembler_.ingest_shard(hdr, pt.data(), pt.size(), out_frame_ready, out_frame);
    stats_.frames_dropped_incomplete = reassembler_.frames_dropped_incomplete();
    if (!ok) {
        ++stats_.packets_dropped;
        return false;
    }
    if (out_frame_ready) {
        ++stats_.frames_completed;
        if (out_frame.recovered_via_fec) {
            ++stats_.frames_fec_recovered;
        }
        stats_.last_frame_id = out_frame.frame_id;
        stats_.last_stream_kind = static_cast<uint8_t>(out_frame.kind);
        stats_.last_frame_bytes = static_cast<uint32_t>(out_frame.payload.size());
    }
    return true;
}

bool UdpMediaChannel::ingest_packet(
    const uint8_t* packet,
    size_t len,
    bool& out_frame_ready,
    AssembledFrame& out_frame
) {
    std::lock_guard<std::mutex> lock(mutex_);
    return ingest_packet_locked(packet, len, out_frame_ready, out_frame);
}

bool UdpMediaChannel::send_frame(
    StreamKind kind,
    uint8_t flags,
    const uint8_t* data,
    size_t len,
    uint32_t* out_frame_id,
    uint32_t* out_shards_sent
) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_bound_locked() || !has_peer_) {
        return false;
    }
    uint32_t frame_id = 0;
    std::vector<std::vector<uint8_t>> packets;
    if (!seal_frame_locked(kind, flags, data, len, fec_parity_shards_, &frame_id, packets)) {
        return false;
    }

    uint32_t shards_sent = 0;
    for (const auto& pkt : packets) {
#ifdef _WIN32
        const int sent = ::sendto(
            static_cast<SOCKET>(sock_),
            reinterpret_cast<const char*>(pkt.data()),
            static_cast<int>(pkt.size()),
            0,
            reinterpret_cast<const sockaddr*>(peer_addr_.data()),
            peer_addr_len_
        );
        if (sent != static_cast<int>(pkt.size())) {
            return false;
        }
#else
        const ssize_t sent = ::sendto(
            fd_,
            pkt.data(),
            pkt.size(),
            0,
            reinterpret_cast<const sockaddr*>(peer_addr_.data()),
            static_cast<socklen_t>(peer_addr_len_)
        );
        if (sent != static_cast<ssize_t>(pkt.size())) {
            return false;
        }
#endif
        ++shards_sent;
        ++stats_.packets_sent;
        stats_.bytes_sent += static_cast<uint64_t>(pkt.size());
    }

    ++stats_.frames_sent;
    if (out_frame_id != nullptr) {
        *out_frame_id = frame_id;
    }
    if (out_shards_sent != nullptr) {
        *out_shards_sent = shards_sent;
    }
    return true;
}

bool UdpMediaChannel::recv_packet(bool& out_frame_ready, AssembledFrame& out_frame) {
    std::lock_guard<std::mutex> lock(mutex_);
    out_frame_ready = false;
    if (!is_bound_locked()) {
        return false;
    }

    constexpr size_t kMaxWirePacket = kMediaHeaderLen + kMaxShardBytes + kMediaTagLen;
    std::array<uint8_t, kMaxWirePacket + 1U> buf{};
    sockaddr_storage src{};

#ifdef _WIN32
    int src_len = static_cast<int>(sizeof(src));
    const int recvd = ::recvfrom(
        static_cast<SOCKET>(sock_),
        reinterpret_cast<char*>(buf.data()),
        static_cast<int>(buf.size()),
        0,
        reinterpret_cast<sockaddr*>(&src),
        &src_len
    );
    if (recvd == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            return false;
        }
        ++stats_.packets_dropped;
        return true;
    }
    if (recvd <= 0 || static_cast<size_t>(recvd) > kMaxWirePacket || src_len <= 0
        || !is_allowed_sockaddr(src, static_cast<size_t>(src_len), allow_loopback_)) {
        ++stats_.packets_dropped;
        return true;
    }
    ingest_packet_locked(buf.data(), static_cast<size_t>(recvd), out_frame_ready, out_frame);
    return true;
#else
    socklen_t src_len = sizeof(src);
    const ssize_t recvd = ::recvfrom(
        fd_,
        buf.data(),
        buf.size(),
        0,
        reinterpret_cast<sockaddr*>(&src),
        &src_len
    );
    if (recvd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return false;
        }
        ++stats_.packets_dropped;
        return true;
    }
    if (recvd == 0 || static_cast<size_t>(recvd) > kMaxWirePacket
        || !is_allowed_sockaddr(src, static_cast<size_t>(src_len), allow_loopback_)) {
        ++stats_.packets_dropped;
        return true;
    }
    ingest_packet_locked(buf.data(), static_cast<size_t>(recvd), out_frame_ready, out_frame);
    return true;
#endif
}

}  // namespace hive::stream
