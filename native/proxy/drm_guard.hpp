#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace hive::proxy {

inline constexpr uint32_t kBlackFrameDrmThreshold = 5;

enum class DrmProtectionReason {
    kNone,
    kWindowDisplayAffinity,
    kHdcpProtected,
    kProtectedContentProcess,
    kBlackFrameHeuristic,
};

std::string_view drm_reason_name(DrmProtectionReason reason);

struct DrmCheckInput {
    std::string window_id;
    uint32_t app_pid = 0;
    std::string process_name;
    std::string title;
    bool display_affinity_protected = false;
    bool hdcp_active = false;
    uint32_t consecutive_black_frames = 0;
    bool dry_run = true;
};

struct DrmGuardResult {
    std::string window_id;
    bool protected_content = false;
    DrmProtectionReason reason = DrmProtectionReason::kNone;
    std::string action = "allow";
    std::string toast_message;
    std::string platform;
    std::string popup_hook_backend;
    bool popup_hook_ready = false;
};

struct DrmPlatformProbe {
    std::string platform;
    std::string popup_hook_backend;
    bool popup_hook_ready = false;
    bool display_affinity_protected = false;
};

DrmGuardResult evaluate_drm_guard(const DrmCheckInput& input);
DrmGuardResult check_window_drm_guard(DrmCheckInput input);

namespace detail {

DrmPlatformProbe probe_platform_drm_and_popup(uint32_t app_pid, bool dry_run);

}  // namespace detail

}  // namespace hive::proxy
