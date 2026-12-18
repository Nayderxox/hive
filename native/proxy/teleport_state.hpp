#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace hive::proxy {

inline constexpr size_t kMaxTeleportedWindows = 64;
inline constexpr int32_t kMinWindowCoord = -65536;
inline constexpr int32_t kMaxWindowCoord = 65536;
inline constexpr uint32_t kMaxWindowDim = 16384;

enum class TeleportWindowState : uint8_t {
    kLocalNative = 0,
    kDraggingEdge = 1,
    kProvisioningVDisplay = 2,
    kActiveRemoteProxy = 3,
    kReturningHome = 4,
};

enum class TeleportAction : uint8_t {
    kBeginDrag = 0,
    kProvision = 1,
    kCommitRemote = 2,
    kUpdateGeometry = 3,
    kReturnHome = 4,
    kCancel = 5,
};

bool parse_teleport_action(std::string_view s, TeleportAction& out);
std::string_view teleport_action_name(TeleportAction action);
std::string_view teleport_state_name(TeleportWindowState state);

struct TeleportWindowRecord {
    std::string window_id;
    std::string owner_node_id;
    std::string host_node_id;
    std::string target_display_id;
    std::string vdisplay_key;
    uint32_t app_pid = 0;
    int32_t x = 0;
    int32_t y = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t dpi_scale_milli = 1000;
    TeleportWindowState state = TeleportWindowState::kLocalNative;
    uint64_t generation = 0;
    bool zero_ms_native = true;
};

struct TeleportCommandRequest {
    TeleportAction action = TeleportAction::kBeginDrag;
    std::string window_id;
    std::string owner_node_id;
    std::string host_node_id;
    std::string target_display_id;
    std::string vdisplay_key;
    uint32_t app_pid = 0;
    int32_t x = 0;
    int32_t y = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t dpi_scale_milli = 1000;
};

struct PeerReleaseResult {
    std::vector<TeleportWindowRecord> returned_windows;
    std::vector<std::string> orphaned_vdisplay_keys;
};

class TeleportStateMachine {
public:
    TeleportStateMachine() = default;

    bool apply(const TeleportCommandRequest& req, TeleportWindowRecord& out, std::string& err);
    bool find(std::string_view window_id, TeleportWindowRecord& out) const;
    std::vector<TeleportWindowRecord> list() const;
    size_t vdisplay_refcount(std::string_view vdisplay_key) const;
    PeerReleaseResult release_peer(std::string_view peer_node_id);
    void clear();

private:
    size_t vdisplay_refcount_locked(std::string_view vdisplay_key) const;

    mutable std::mutex mu_;
    std::vector<TeleportWindowRecord> windows_;
};

}  // namespace hive::proxy
