#include "platform_tiler.hpp"

#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>

#include <limits>

namespace hive::layout::detail {

namespace {

class MacPlatformTiler final : public PlatformTilerBackend {
public:
    TilerCapabilities probe_capabilities() const override {
        TilerCapabilities caps{};
        caps.platform = "macos";
        caps.backend = "macos-axuielement-sip-safe";
        caps.sip_safe = true;
        caps.snap_native_windows = true;
        caps.instant_virtual_workspaces = true;
        caps.supports_active_border_overlay = true;
        caps.accessibility_trusted = false;
        caps.notes = "SIP-ON public AXUIElement snapping for native windows; Metal bezier animation for proxy windows";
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

        if (!AXIsProcessTrusted()) {
            out_err = "macOS Accessibility permission required for live AXUIElement tiling";
            return false;
        }

        for (const auto& p : plan.placements) {
            if (p.is_proxy || !p.visible) {
                ++out_applied_count;
                continue;
            }
            if (p.native_handle == 0ULL
                || p.native_handle > static_cast<uint64_t>(std::numeric_limits<pid_t>::max())) {
                ++out_applied_count;
                continue;
            }
            AXUIElementRef app_ref = AXUIElementCreateApplication(static_cast<pid_t>(p.native_handle));
            if (app_ref == nullptr) {
                continue;
            }
            CFTypeRef win_ref = nullptr;
            const AXError win_err = AXUIElementCopyAttributeValue(app_ref, kAXFocusedWindowAttribute, &win_ref);
            if (win_err == kAXErrorSuccess && win_ref != nullptr) {
                CGPoint pt = CGPointMake(static_cast<CGFloat>(p.target_rect.x), static_cast<CGFloat>(p.target_rect.y));
                CGSize sz = CGSizeMake(static_cast<CGFloat>(p.target_rect.width), static_cast<CGFloat>(p.target_rect.height));
                AXValueRef pos_val = AXValueCreate(static_cast<AXValueType>(kAXValueCGPointType), &pt);
                AXValueRef size_val = AXValueCreate(static_cast<AXValueType>(kAXValueCGSizeType), &sz);
                if (pos_val != nullptr) {
                    AXUIElementSetAttributeValue(static_cast<AXUIElementRef>(win_ref), kAXPositionAttribute, pos_val);
                    CFRelease(pos_val);
                }
                if (size_val != nullptr) {
                    AXUIElementSetAttributeValue(static_cast<AXUIElementRef>(win_ref), kAXSizeAttribute, size_val);
                    CFRelease(size_val);
                }
                CFRelease(win_ref);
                ++out_applied_count;
            }
            CFRelease(app_ref);
        }
        return true;
    }
};

}  // namespace

std::unique_ptr<PlatformTilerBackend> create_platform_tiler_backend() {
    return std::make_unique<MacPlatformTiler>();
}

}  // namespace hive::layout::detail
