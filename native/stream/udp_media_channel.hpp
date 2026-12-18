#pragma once

#include "media_packet.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string_view>
#include <vector>

namespace hive::stream {

struct MediaStats {
    uint64_t packets_sent = 0;
    uint64_t packets_recv = 0;
    uint64_t packets_dropped = 0;
    uint64_t frames_sent = 0;
    uint64_t frames_completed = 0;
    uint64_t frames_fec_recovered = 0;
    uint64_t frames_dropped_incomplete = 0;
    uint64_t bytes_sent = 0;
    uint64_t bytes_recv = 0;
    uint32_t last_frame_id = 0;
    uint8_t last_stream_kind = 0;
    uint32_t last_frame_bytes = 0;
};

class UdpMediaChannel {
public:
    static constexpr uint16_t kMinShardBytes = 256;
    static constexpr uint16_t kDefaultShardBytes = 1200;
    static constexpr uint8_t kDefaultParityShards = 2;

    UdpMediaChannel() = default;
    ~UdpMediaChannel();

    UdpMediaChannel(const UdpMediaChannel&) = delete;
    UdpMediaChannel& operator=(const UdpMediaChannel&) = delete;

    static bool can_bind_and_peer(
        std::string_view bind_ip,
        std::string_view peer_ip,
        uint16_t peer_port,
        bool allow_loopback
    );

    bool bind_local(std::string_view bind_ip, uint16_t port, bool allow_loopback, uint16_t* out_bound_port = nullptr);
    bool set_peer(std::string_view peer_ip, uint16_t peer_port, bool allow_loopback);

    bool can_configure_keys(const uint8_t key[32], uint32_t session_epoch) const;
    bool configure_keys(const uint8_t key[32], uint32_t session_epoch);

    void set_stream_params(uint16_t max_shard_bytes, uint8_t fec_parity_shards);

    void clear_keys();
    void close_socket();

    bool is_bound() const;
    bool has_peer() const;
    uint16_t bound_port() const;
    uint16_t max_shard_bytes() const;
    uintptr_t native_handle() const;
    MediaStats stats() const;

    // Deterministic packet-level API (used by both live UDP methods and unit tests).
    bool seal_frame(
        StreamKind kind,
        uint8_t flags,
        const uint8_t* data,
        size_t len,
        uint8_t parity_override,
        uint32_t* out_frame_id,
        std::vector<std::vector<uint8_t>>& out_packets
    );

    bool ingest_packet(
        const uint8_t* packet,
        size_t len,
        bool& out_frame_ready,
        AssembledFrame& out_frame
    );

    // Live non-blocking UDP API.
    bool send_frame(
        StreamKind kind,
        uint8_t flags,
        const uint8_t* data,
        size_t len,
        uint32_t* out_frame_id = nullptr,
        uint32_t* out_shards_sent = nullptr
    );

    // Returns false only on EAGAIN / no datagram (or unbound socket).
    // Increments packets_dropped on bad source IP / bad AEAD / replay.
    bool recv_packet(bool& out_frame_ready, AssembledFrame& out_frame);

private:
    bool is_bound_locked() const;
    void close_socket_locked();
    bool can_configure_keys_locked(const uint8_t key[32], uint32_t session_epoch) const;
    bool accept_or_reject_seq(uint64_t seq, bool commit);

    bool seal_frame_locked(
        StreamKind kind,
        uint8_t flags,
        const uint8_t* data,
        size_t len,
        uint8_t parity_override,
        uint32_t* out_frame_id,
        std::vector<std::vector<uint8_t>>& out_packets
    );

    bool ingest_packet_locked(
        const uint8_t* packet,
        size_t len,
        bool& out_frame_ready,
        AssembledFrame& out_frame
    );

    mutable std::mutex mutex_;
    std::array<uint8_t, 32> key_{};
    bool has_keys_ = false;
    uint32_t session_epoch_ = 1;
    uint64_t send_seq_ = 0;
    uint32_t next_frame_id_ = 0;

    uint16_t max_shard_bytes_ = kDefaultShardBytes;
    uint8_t fec_parity_shards_ = kDefaultParityShards;

    uint64_t recv_max_seq_ = 0;
    std::array<uint64_t, 4> recv_bitmap_{};

    FrameReassembler reassembler_;
    MediaStats stats_{};

    uint16_t bound_port_ = 0;
    int bound_family_ = 0;
    bool allow_loopback_ = false;
    bool has_peer_ = false;
    std::array<uint8_t, 128> peer_addr_{};
    int peer_addr_len_ = 0;

#ifdef _WIN32
    uintptr_t sock_ = ~uintptr_t{0};
    bool wsa_initialized_ = false;
#else
    int fd_ = -1;
#endif
};

}  // namespace hive::stream
