#include "drm_guard.hpp"
#include "proxy_window.hpp"

#include <algorithm>
#include <array>
#include <cctype>

namespace hive::proxy {

namespace {

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

bool contains_protected_signature(std::string_view text) {
    if (text.empty()) {
        return false;
    }
    static constexpr std::array<std::string_view, 10> kSignatures = {
        "netflix",
        "apple tv",
        "appletv",
        "prime video",
        "disney+",
        "disneyplus",
        "max.com",
        "hbo max",
        "sky go",
        "now tv",
    };
    const std::string lower = to_lower_ascii(text);
    return std::any_of(kSignatures.begin(), kSignatures.end(), [&](std::string_view sig) {
        return lower.find(sig) != std::string::npos;
    });
}

}  // namespace

std::string_view drm_reason_name(DrmProtectionReason reason) {
    switch (reason) {
        case DrmProtectionReason::kNone: return "none";
        case DrmProtectionReason::kWindowDisplayAffinity: return "window_display_affinity";
        case DrmProtectionReason::kHdcpProtected: return "hdcp_protected";
        case DrmProtectionReason::kProtectedContentProcess: return "protected_content_process";
        case DrmProtectionReason::kBlackFrameHeuristic: return "black_frame_heuristic";
    }
    return "none";
}

DrmGuardResult evaluate_drm_guard(const DrmCheckInput& input) {
    DrmGuardResult res{};
    res.window_id = input.window_id;

    if (input.display_affinity_protected) {
        res.protected_content = true;
        res.reason = DrmProtectionReason::kWindowDisplayAffinity;
        res.action = "block_with_toast";
        res.toast_message =
            "Cannot teleport protected DRM window (OS display capture affinity is locked).";
        return res;
    }

    if (input.hdcp_active) {
        res.protected_content = true;
        res.reason = DrmProtectionReason::kHdcpProtected;
        res.action = "block_with_toast";
        res.toast_message =
            "Cannot teleport HDCP-protected window; keep playback on the local display.";
        return res;
    }

    if (input.consecutive_black_frames >= kBlackFrameDrmThreshold) {
        res.protected_content = true;
        res.reason = DrmProtectionReason::kBlackFrameHeuristic;
        res.action = "block_with_toast";
        res.toast_message =
            "Teleport blocked: repeated black frames indicate hardware-protected DRM content.";
        return res;
    }

    if (contains_protected_signature(input.process_name) || contains_protected_signature(input.title)) {
        res.protected_content = true;
        res.reason = DrmProtectionReason::kProtectedContentProcess;
        res.action = "block_with_toast";
        res.toast_message =
            "Cannot teleport protected streaming media window across the mesh.";
        return res;
    }

    res.protected_content = false;
    res.reason = DrmProtectionReason::kNone;
    res.action = "allow";
    res.toast_message.clear();
    return res;
}

DrmGuardResult check_window_drm_guard(DrmCheckInput input) {
    input.process_name = sanitize_window_title(input.process_name);
    input.title = sanitize_window_title(input.title);

    const DrmPlatformProbe probe = detail::probe_platform_drm_and_popup(input.app_pid, input.dry_run);
    if (!input.dry_run && probe.display_affinity_protected) {
        input.display_affinity_protected = true;
    }

    DrmGuardResult res = evaluate_drm_guard(input);
    res.platform = probe.platform;
    res.popup_hook_backend = probe.popup_hook_backend;
    res.popup_hook_ready = probe.popup_hook_ready;
    return res;
}

}  // namespace hive::proxy
