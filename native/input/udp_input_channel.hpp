#pragma once

#include "input_event.hpp"

#include <array>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>

namespace hive::input {

inline constexpr size_t kUdpInputPacketLen = 68;  // 4B magic + 4B epoch + 8B seq + 36B ciphertext + 16B tag
inline constexpr uint32_t kUdpInputMagic = 0x48494E50U;  // "HINP"

bool is_allowed_peer_ip(std::string_view ip, bool allow_loopback);

class UdpInputChannel {
public:
    UdpInputChannel() = default;
    ~UdpInputChannel();

    UdpInputChannel(const UdpInputChannel&) = delete;
    UdpInputChannel& operator=(const UdpInputChannel&) = delete;

    // Pre-validates bind_ip and optional peer endpoint (including address family match)
    // without mutating socket or key state.
    static bool can_bind_and_peer(
        std::string_view bind_ip,
        std::string_view peer_ip,
        uint16_t peer_port,
        bool allow_loopback
    );

    // Binds a non-blocking UDP socket on bind_ip:port (port=0 picks ephemeral).
    // bind_ip may be "0.0.0.0", "::", a private LAN IP, or loopback when allow_loopback=true.
    bool bind_local(std::string_view bind_ip, uint16_t port, bool allow_loopback, uint16_t* out_bound_port = nullptr);

    // Sets the remote peer endpoint; rejects public, multicast, broadcast, 0.0.0.0, link-local,
    // and loopback (unless allow_loopback=true).
    bool set_peer(std::string_view peer_ip, uint16_t peer_port, bool allow_loopback);

    // Returns false if key is null or if the same key attempts a session_epoch rollback
    // without mutating channel state.
    bool can_configure_keys(const uint8_t key[32], uint32_t session_epoch) const;

    // Configures the 32-byte ChaCha20-Poly1305 key and session epoch.
    // Returns false if key is null or if the same key attempts a session_epoch rollback.
    // Same key + same epoch preserves send_seq_ and replay state to prevent nonce reuse.
    bool configure_keys(const uint8_t key[32], uint32_t session_epoch);

    void clear_keys();
    void close_socket();

    bool is_bound() const;
    bool has_peer() const;
    bool has_keys() const;
    uint16_t bound_port() const;
    uintptr_t native_handle() const;

    // Encrypts and sends an InputEvent to the configured peer.
    bool send_event(const InputEvent& ev);

    // Non-blocking receive & decrypt. Returns false if no packet or packet was invalid/replayed.
    bool recv_event(InputEvent& out);

    // Packet-level helpers (also used for deterministic anti-replay & tamper tests).
    bool seal_event_packet(const InputEvent& ev, uint8_t out_packet[kUdpInputPacketLen]);
    bool open_event_packet(const uint8_t packet[kUdpInputPacketLen], InputEvent& out);

private:
    bool is_bound_locked() const;
    void close_socket_locked();
    bool can_configure_keys_locked(const uint8_t key[32], uint32_t session_epoch) const;
    bool seal_event_packet_locked(const InputEvent& ev, uint8_t out_packet[kUdpInputPacketLen]);
    bool open_event_packet_locked(const uint8_t packet[kUdpInputPacketLen], InputEvent& out);
    bool accept_or_reject_seq(uint64_t seq, bool commit);

    mutable std::mutex mutex_;
    std::array<uint8_t, 32> key_{};
    bool has_keys_ = false;
    uint32_t session_epoch_ = 1;
    uint64_t send_seq_ = 0;

    uint64_t recv_max_seq_ = 0;
    uint64_t recv_bitmap_ = 0;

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

}  // namespace hive::input
