#include "drm_guard.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011U
#endif

namespace hive::proxy::detail {

namespace {

struct WinDrmEnumContext {
    DWORD target_pid = 0;
    bool protected_found = false;
};

BOOL CALLBACK enum_windows_drm_cb(HWND hwnd, LPARAM lparam) {
    auto* ctx = reinterpret_cast<WinDrmEnumContext*>(lparam);
    if (ctx == nullptr) {
        return FALSE;
    }
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != ctx->target_pid) {
        return TRUE;
    }
    DWORD affinity = 0;
    if (GetWindowDisplayAffinity(hwnd, &affinity)) {
        if (affinity == WDA_MONITOR || affinity == WDA_EXCLUDEFROMCAPTURE) {
            ctx->protected_found = true;
            return FALSE;
        }
    }
    return TRUE;
}

}  // namespace

DrmPlatformProbe probe_platform_drm_and_popup(uint32_t app_pid, bool dry_run) {
    DrmPlatformProbe probe{};
    probe.platform = "Windows";
    probe.popup_hook_backend = "win-event-object-create";
    probe.popup_hook_ready = true;
    probe.display_affinity_protected = false;

    if (dry_run || app_pid == 0U) {
        return probe;
    }

    WinDrmEnumContext ctx{};
    ctx.target_pid = static_cast<DWORD>(app_pid);
    EnumWindows(enum_windows_drm_cb, reinterpret_cast<LPARAM>(&ctx));
    probe.display_affinity_protected = ctx.protected_found;
    return probe;
}

}  // namespace hive::proxy::detail
