#include "platform_tiler.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>

namespace hive::layout::detail {

namespace {

class WinPlatformTiler final : public PlatformTilerBackend {
public:
    TilerCapabilities probe_capabilities() const override {
        TilerCapabilities caps{};
        caps.platform = "windows";
        caps.backend = "windows-deferwindowpos";
        caps.sip_safe = true;
        caps.snap_native_windows = false;
        caps.instant_virtual_workspaces = true;
        caps.supports_active_border_overlay = true;
        caps.accessibility_trusted = true;
        caps.notes = "Batched BeginDeferWindowPos/DeferWindowPos/EndDeferWindowPos + WS_EX_LAYERED|WS_EX_TRANSPARENT border overlay";
        return caps;
    }

    bool apply_plan(
        const LayoutApplyPlan& plan,
        bool dry_run,
        size_t& out_applied_count,
        std::string& out_err
    ) override {
        out_applied_count = 0U;
        if (dry_run) {
            out_applied_count = plan.placements.size();
            return true;
        }

        const DWORD border_ex_style = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
        (void)border_ex_style;

        if (plan.placements.empty()) {
            return true;
        }

        HDWP hdwp = BeginDeferWindowPos(static_cast<int>(plan.placements.size()));
        if (hdwp == nullptr) {
            out_err = "BeginDeferWindowPos failed";
            return false;
        }

        for (const auto& p : plan.placements) {
            if (p.is_proxy || p.native_handle == 0ULL) {
                ++out_applied_count;
                continue;
            }
            HWND hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(p.native_handle));
            if (!IsWindow(hwnd)) {
                continue;
            }
            const UINT flags = SWP_NOZORDER | SWP_NOACTIVATE | (p.visible ? SWP_SHOWWINDOW : SWP_HIDEWINDOW);
            HDWP next = DeferWindowPos(
                hdwp,
                hwnd,
                nullptr,
                static_cast<int>(p.target_rect.x),
                static_cast<int>(p.target_rect.y),
                static_cast<int>(p.target_rect.width),
                static_cast<int>(p.target_rect.height),
                flags
            );
            if (next == nullptr) {
                out_err = "DeferWindowPos failed";
                return false;
            }
            hdwp = next;
            ++out_applied_count;
        }

        if (!EndDeferWindowPos(hdwp)) {
            out_err = "EndDeferWindowPos failed";
            return false;
        }
        return true;
    }
};

}  // namespace

std::unique_ptr<PlatformTilerBackend> create_platform_tiler_backend() {
    return std::make_unique<WinPlatformTiler>();
}

}  // namespace hive::layout::detail
