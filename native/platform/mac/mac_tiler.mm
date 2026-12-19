#include "platform_tiler.hpp"

#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>

#include <atomic>
#include <limits>
#include <string>
#include <unordered_map>
#include <vector>

extern "C" AXError _AXUIElementGetWindow(AXUIElementRef element, CGWindowID* out_wid);

namespace hive::layout::detail {

namespace {

uint64_t parse_cg_window_id(const std::string& window_id, uint64_t native_handle) {
    if (window_id.rfind("mac-", 0) == 0) {
        try {
            return std::stoull(window_id.substr(4));
        } catch (...) {
        }
    }
    return native_handle;
}

pid_t find_pid_for_cg_window(CGWindowID target_wid) {
    CFArrayRef list = CGWindowListCopyWindowInfo(
        kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
        kCGNullWindowID
    );
    if (list == nullptr) {
        return 0;
    }
    pid_t found = 0;
    const CFIndex count = CFArrayGetCount(list);
    for (CFIndex i = 0; i < count; ++i) {
        CFDictionaryRef dict = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(list, i));
        if (dict == nullptr) {
            continue;
        }
        CFNumberRef wid_num = static_cast<CFNumberRef>(CFDictionaryGetValue(dict, kCGWindowNumber));
        CFNumberRef pid_num = static_cast<CFNumberRef>(CFDictionaryGetValue(dict, kCGWindowOwnerPID));
        uint32_t wid = 0;
        int32_t pid = 0;
        if (wid_num != nullptr && pid_num != nullptr
            && CFNumberGetValue(wid_num, kCFNumberSInt32Type, &wid)
            && CFNumberGetValue(pid_num, kCFNumberSInt32Type, &pid)
            && wid == target_wid) {
            found = static_cast<pid_t>(pid);
            break;
        }
    }
    CFRelease(list);
    return found;
}

AXUIElementRef find_ax_window(AXUIElementRef app_ref, uint64_t target_wid, const Rect* hint_rect) {
    CFTypeRef windows_ref = nullptr;
    if (AXUIElementCopyAttributeValue(app_ref, kAXWindowsAttribute, &windows_ref) == kAXErrorSuccess
        && windows_ref != nullptr) {
        if (CFGetTypeID(windows_ref) == CFArrayGetTypeID()) {
            CFArrayRef arr = static_cast<CFArrayRef>(windows_ref);
            const CFIndex count = CFArrayGetCount(arr);
            AXUIElementRef first_std = nullptr;
            for (CFIndex i = 0; i < count; ++i) {
                AXUIElementRef candidate = static_cast<AXUIElementRef>(CFArrayGetValueAtIndex(arr, i));
                if (candidate == nullptr) {
                    continue;
                }
                if (target_wid != 0ULL) {
                    CGWindowID wid = 0;
                    if (_AXUIElementGetWindow(candidate, &wid) == kAXErrorSuccess
                        && static_cast<uint64_t>(wid) == target_wid) {
                        CFRetain(candidate);
                        CFRelease(windows_ref);
                        return candidate;
                    }
                }
                if (hint_rect != nullptr && hint_rect->width > 0 && hint_rect->height > 0) {
                    CFTypeRef pos_val = nullptr;
                    CFTypeRef size_val = nullptr;
                    CGPoint pt{};
                    CGSize sz{};
                    if (AXUIElementCopyAttributeValue(candidate, kAXPositionAttribute, &pos_val) == kAXErrorSuccess
                        && pos_val != nullptr
                        && AXUIElementCopyAttributeValue(candidate, kAXSizeAttribute, &size_val) == kAXErrorSuccess
                        && size_val != nullptr) {
                        const bool got_pt = AXValueGetValue(static_cast<AXValueRef>(pos_val),
                            static_cast<AXValueType>(kAXValueCGPointType), &pt);
                        const bool got_sz = AXValueGetValue(static_cast<AXValueRef>(size_val),
                            static_cast<AXValueType>(kAXValueCGSizeType), &sz);
                        CFRelease(pos_val);
                        CFRelease(size_val);
                        if (got_pt && got_sz
                            && std::abs(pt.x - hint_rect->x) < 4.0
                            && std::abs(pt.y - hint_rect->y) < 4.0
                            && std::abs(sz.width - hint_rect->width) < 4.0
                            && std::abs(sz.height - hint_rect->height) < 4.0) {
                            CFRetain(candidate);
                            CFRelease(windows_ref);
                            return candidate;
                        }
                    } else {
                        if (pos_val != nullptr) CFRelease(pos_val);
                        if (size_val != nullptr) CFRelease(size_val);
                    }
                }
                if (first_std == nullptr) {
                    CFTypeRef subrole = nullptr;
                    if (AXUIElementCopyAttributeValue(candidate, kAXSubroleAttribute, &subrole) == kAXErrorSuccess
                        && subrole != nullptr) {
                        const bool is_std = CFGetTypeID(subrole) == CFStringGetTypeID()
                            && CFStringCompare(static_cast<CFStringRef>(subrole), kAXStandardWindowSubrole, 0) == kCFCompareEqualTo;
                        CFRelease(subrole);
                        if (is_std) {
                            first_std = candidate;
                        }
                    }
                }
            }
            if (first_std != nullptr) {
                CFRetain(first_std);
                CFRelease(windows_ref);
                return first_std;
            }
            if (count > 0) {
                AXUIElementRef first = static_cast<AXUIElementRef>(CFArrayGetValueAtIndex(arr, 0));
                if (first != nullptr) {
                    CFRetain(first);
                    CFRelease(windows_ref);
                    return first;
                }
            }
        }
        CFRelease(windows_ref);
    }
    CFTypeRef focused = nullptr;
    if (AXUIElementCopyAttributeValue(app_ref, kAXFocusedWindowAttribute, &focused) == kAXErrorSuccess
        && focused != nullptr) {
        return static_cast<AXUIElementRef>(focused);
    }
    return nullptr;
}

class MacPlatformTiler final : public PlatformTilerBackend {
public:
    ~MacPlatformTiler() override {
        stop_observer();
        hide_border_overlay();
    }

    TilerCapabilities probe_capabilities() const override {
        TilerCapabilities caps{};
        caps.platform = "macos";
        caps.backend = "macos-axuielement-sip-safe";
        caps.sip_safe = true;
        caps.snap_native_windows = true;
        caps.instant_virtual_workspaces = true;
        caps.supports_active_border_overlay = true;
        caps.accessibility_trusted = AXIsProcessTrusted();
        caps.notes = "SIP-ON public AXUIElement per-window snapping + NSWindow active border overlay";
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

        bool has_focused = false;
        Rect focused_rect{};

        for (const auto& p : plan.placements) {
            if (p.is_proxy || !p.visible) {
                ++out_applied_count;
                continue;
            }
            const uint64_t cg_wid = parse_cg_window_id(p.window_id, p.native_handle);
            pid_t pid = 0;
            if (cg_wid != 0ULL) {
                pid = find_pid_for_cg_window(static_cast<CGWindowID>(cg_wid));
            }
            if (pid == 0 && p.native_handle > 0ULL
                && p.native_handle <= static_cast<uint64_t>(std::numeric_limits<pid_t>::max())) {
                pid = static_cast<pid_t>(p.native_handle);
            }
            if (pid <= 0) {
                ++out_applied_count;
                continue;
            }
            AXUIElementRef app_ref = AXUIElementCreateApplication(pid);
            if (app_ref == nullptr) {
                continue;
            }
            AXUIElementRef win_ref = find_ax_window(app_ref, cg_wid, &p.target_rect);
            if (win_ref != nullptr) {
                CGPoint pt = CGPointMake(static_cast<CGFloat>(p.target_rect.x), static_cast<CGFloat>(p.target_rect.y));
                CGSize sz = CGSizeMake(static_cast<CGFloat>(p.target_rect.width), static_cast<CGFloat>(p.target_rect.height));
                AXValueRef pos_val = AXValueCreate(static_cast<AXValueType>(kAXValueCGPointType), &pt);
                AXValueRef size_val = AXValueCreate(static_cast<AXValueType>(kAXValueCGSizeType), &sz);
                if (pos_val != nullptr) {
                    AXUIElementSetAttributeValue(win_ref, kAXPositionAttribute, pos_val);
                    CFRelease(pos_val);
                }
                if (size_val != nullptr) {
                    AXUIElementSetAttributeValue(win_ref, kAXSizeAttribute, size_val);
                    CFRelease(size_val);
                }
                if (p.focused) {
                    AXUIElementSetAttributeValue(win_ref, kAXMainAttribute, kCFBooleanTrue);
                    has_focused = true;
                    focused_rect = p.target_rect;
                }
                CFRelease(win_ref);
                ++out_applied_count;
            }
            CFRelease(app_ref);
        }

        if (has_focused) {
            update_border_overlay(focused_rect, plan.active_border);
        } else {
            hide_border_overlay();
        }
        return true;
    }

    void start_observer(const std::vector<KeyBind>& binds, bool dry_run) override {
        stop_observer();
        if (dry_run) {
            return;
        }
        observer_running_.store(true);
        binds_ = binds;
        CFArrayRef list = CGWindowListCopyWindowInfo(
            kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
            kCGNullWindowID
        );
        if (list != nullptr) {
            const CFIndex count = CFArrayGetCount(list);
            for (CFIndex i = 0; i < count; ++i) {
                CFDictionaryRef dict = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(list, i));
                if (dict == nullptr) {
                    continue;
                }
                CFNumberRef layer_num = static_cast<CFNumberRef>(CFDictionaryGetValue(dict, kCGWindowLayer));
                int32_t layer = 0;
                if (layer_num != nullptr && CFNumberGetValue(layer_num, kCFNumberSInt32Type, &layer) && layer != 0) {
                    continue;
                }
                CFNumberRef wid_num = static_cast<CFNumberRef>(CFDictionaryGetValue(dict, kCGWindowNumber));
                CFNumberRef pid_num = static_cast<CFNumberRef>(CFDictionaryGetValue(dict, kCGWindowOwnerPID));
                uint32_t wid = 0;
                int32_t pid = 0;
                if (wid_num == nullptr || pid_num == nullptr
                    || !CFNumberGetValue(wid_num, kCFNumberSInt32Type, &wid)
                    || !CFNumberGetValue(pid_num, kCFNumberSInt32Type, &pid)) {
                    continue;
                }
                CFStringRef name_ref = static_cast<CFStringRef>(CFDictionaryGetValue(dict, kCGWindowName));
                CFStringRef owner_ref = static_cast<CFStringRef>(CFDictionaryGetValue(dict, kCGWindowOwnerName));
                char title_buf[256]{};
                char owner_buf[128]{};
                if (name_ref != nullptr) {
                    CFStringGetCString(name_ref, title_buf, sizeof(title_buf), kCFStringEncodingUTF8);
                }
                if (owner_ref != nullptr) {
                    CFStringGetCString(owner_ref, owner_buf, sizeof(owner_buf), kCFStringEncodingUTF8);
                }
                if (title_buf[0] == '\0' && owner_buf[0] == '\0') {
                    continue;
                }
                CGRect bounds{};
                CFDictionaryRef bounds_dict = static_cast<CFDictionaryRef>(CFDictionaryGetValue(dict, kCGWindowBounds));
                if (bounds_dict != nullptr) {
                    CGRectMakeWithDictionaryRepresentation(bounds_dict, &bounds);
                }
                TilerWindowEvent ev;
                ev.op = "show";
                ev.window_id = "mac-" + std::to_string(wid);
                ev.native_handle = wid;
                ev.title = title_buf[0] != '\0' ? title_buf : owner_buf;
                ev.app_class = owner_buf;
                ev.x = static_cast<int32_t>(bounds.origin.x);
                ev.y = static_cast<int32_t>(bounds.origin.y);
                ev.width = static_cast<int32_t>(bounds.size.width);
                ev.height = static_cast<int32_t>(bounds.size.height);
                emit_tiler_window_event(ev);

                if (ax_observers_.find(static_cast<pid_t>(pid)) == ax_observers_.end() && AXIsProcessTrusted()) {
                    AXObserverRef obs = nullptr;
                    if (AXObserverCreate(static_cast<pid_t>(pid), &MacPlatformTiler::ax_callback, &obs) == kAXErrorSuccess
                        && obs != nullptr) {
                        AXUIElementRef app_ref = AXUIElementCreateApplication(static_cast<pid_t>(pid));
                        if (app_ref != nullptr) {
                            AXObserverAddNotification(obs, app_ref, kAXWindowCreatedNotification, this);
                            AXObserverAddNotification(obs, app_ref, kAXUIElementDestroyedNotification, this);
                            AXObserverAddNotification(obs, app_ref, kAXFocusedWindowChangedNotification, this);
                            CFRelease(app_ref);
                        }
                        CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(obs), kCFRunLoopDefaultMode);
                        ax_observers_[static_cast<pid_t>(pid)] = obs;
                    }
                }
            }
            CFRelease(list);
        }
    }

    void stop_observer() override {
        observer_running_.store(false);
        for (auto& kv : ax_observers_) {
            if (kv.second != nullptr) {
                CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(kv.second), kCFRunLoopDefaultMode);
                CFRelease(kv.second);
            }
        }
        ax_observers_.clear();
    }

private:
    NSWindow* border_window_ = nil;  // Accessed/mutated exclusively on main queue.
    std::atomic<bool> observer_running_{false};
    std::vector<KeyBind> binds_;
    std::unordered_map<pid_t, AXObserverRef> ax_observers_;

    static void ax_callback(AXObserverRef /*observer*/, AXUIElementRef element, CFStringRef notification, void* refcon) {
        auto* self = static_cast<MacPlatformTiler*>(refcon);
        if (self == nullptr || !self->observer_running_.load()) {
            return;
        }
        CGWindowID wid = 0;
        (void)_AXUIElementGetWindow(element, &wid);
        TilerWindowEvent ev;
        if (CFStringCompare(notification, kAXWindowCreatedNotification, 0) == kCFCompareEqualTo) {
            ev.op = "show";
        } else if (CFStringCompare(notification, kAXUIElementDestroyedNotification, 0) == kCFCompareEqualTo) {
            ev.op = "destroy";
        } else if (CFStringCompare(notification, kAXFocusedWindowChangedNotification, 0) == kCFCompareEqualTo) {
            ev.op = "focus";
        } else {
            return;
        }
        ev.window_id = "mac-" + std::to_string(wid);
        ev.native_handle = wid;
        emit_tiler_window_event(ev);
    }

    void update_border_overlay(const Rect& r, const ActiveBorderSpec& border) {
        if (r.width <= 4 || r.height <= 4) {
            return;
        }
        const uint32_t rgba = border.color_rgba;
        const CGFloat red = static_cast<CGFloat>((rgba >> 24U) & 0xFFU) / 255.0;
        const CGFloat green = static_cast<CGFloat>((rgba >> 16U) & 0xFFU) / 255.0;
        const CGFloat blue = static_cast<CGFloat>((rgba >> 8U) & 0xFFU) / 255.0;
        const CGFloat alpha = static_cast<CGFloat>(rgba & 0xFFU) / 255.0;
        const CGFloat border_w = static_cast<CGFloat>(border.border_size > 0 ? border.border_size : 2);
        const Rect rect_copy = r;
        dispatch_async(dispatch_get_main_queue(), ^{
            CGFloat primary_h = 0.0;
            NSScreen* primary = [NSScreen screens].firstObject;
            if (primary != nil) {
                primary_h = primary.frame.size.height;
            }
            const CGFloat flipped_y = primary_h > 0.0
                ? (primary_h - static_cast<CGFloat>(rect_copy.y) - static_cast<CGFloat>(rect_copy.height))
                : static_cast<CGFloat>(rect_copy.y);
            const NSRect frame = NSMakeRect(
                static_cast<CGFloat>(rect_copy.x),
                flipped_y,
                static_cast<CGFloat>(rect_copy.width),
                static_cast<CGFloat>(rect_copy.height)
            );
            if (border_window_ == nil) {
                border_window_ = [[NSWindow alloc]
                    initWithContentRect:frame
                    styleMask:NSWindowStyleMaskBorderless
                    backing:NSBackingStoreBuffered
                    defer:NO];
                [border_window_ setOpaque:NO];
                [border_window_ setBackgroundColor:[NSColor clearColor]];
                [border_window_ setIgnoresMouseEvents:YES];
                [border_window_ setHasShadow:NO];
                [border_window_ setLevel:NSFloatingWindowLevel];
                NSView* content = [border_window_ contentView];
                [content setWantsLayer:YES];
                content.layer.cornerRadius = 6.0;
            } else {
                [border_window_ setFrame:frame display:YES];
            }
            NSView* content = [border_window_ contentView];
            content.layer.borderWidth = border_w;
            content.layer.borderColor = [[NSColor colorWithRed:red green:green blue:blue alpha:alpha] CGColor];
            [border_window_ orderFrontRegardless];
        });
    }

    void hide_border_overlay() {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSWindow* win = border_window_;
            border_window_ = nil;
            if (win != nil) {
                [win orderOut:nil];
                [win close];
            }
        });
    }
};

}  // namespace

std::unique_ptr<PlatformTilerBackend> create_platform_tiler_backend() {
    return std::make_unique<MacPlatformTiler>();
}

}  // namespace hive::layout::detail
