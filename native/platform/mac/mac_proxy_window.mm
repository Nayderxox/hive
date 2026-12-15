#include "proxy_window.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>

#include <algorithm>

@interface HiveBorderlessProxyWindow : NSWindow
@end

@implementation HiveBorderlessProxyWindow
- (BOOL)canBecomeKeyWindow {
    return YES;
}
- (BOOL)canBecomeMainWindow {
    return YES;
}
@end

namespace hive::proxy::detail {

namespace {

constexpr uint64_t kMacDryRunBaseHandle = 0x4D500001ULL;
constexpr uint64_t kMacLiveBaseHandle = 0x4D508001ULL;

struct MacWindowEntry {
    NSWindow* window = nil;
    CGFloat dpi_scale = 1.0;
};

template <typename Fn>
void run_on_main_sync(Fn&& fn) {
    if ([NSThread isMainThread]) {
        fn();
    } else {
        Fn* fn_ptr = &fn;
        dispatch_sync(dispatch_get_main_queue(), ^{
            (*fn_ptr)();
        });
    }
}

bool has_gui_session() {
    CFDictionaryRef session = CGSessionCopyCurrentDictionary();
    if (session == nullptr) {
        return false;
    }
    CFRelease(session);
    return true;
}

class MacProxyWindowBackend final : public ProxyWindowBackend {
public:
    ~MacProxyWindowBackend() override {
        @autoreleasepool {
            if (!active_windows_.empty()) {
                auto windows_copy = active_windows_;
                active_windows_.clear();
                run_on_main_sync([&]() {
                    @autoreleasepool {
                        for (auto& kv : windows_copy) {
                            NSWindow* win = kv.second.window;
                            if (win != nil) {
                                [win orderOut:nil];
                                [win close];
                            }
                        }
                    }
                });
            }
        }
    }

    ProxyWindowCapabilities probe_capabilities() const override {
        ProxyWindowCapabilities caps;
        caps.platform = "Darwin";
        caps.backend = "metal-cametallayer";
        caps.chroma444_shader_ready = true;
        caps.sip_safe = true;
        caps.max_proxy_windows = kMaxProxyWindows;

        @autoreleasepool {
            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            caps.gpu_compositor_available = (dev != nil);
            if (caps.gpu_compositor_available) {
                caps.notes = "SIP-safe AppKit borderless NSWindow + CAMetalLayer available";
            } else {
                caps.notes = "Metal default device unavailable on this host";
            }
        }
        return caps;
    }

    bool create_window(
        const ProxyWindowSpec& spec,
        uint64_t& out_handle_id,
        std::string& out_backend,
        std::string& out_err
    ) override {
        if (spec.dry_run) {
            out_handle_id = kMacDryRunBaseHandle + dry_run_seq_++;
            out_backend = "metal-cametallayer-dryrun";
            return true;
        }

        if (!has_gui_session()) {
            out_err = "No active macOS GUI session attached";
            return false;
        }

        bool ok = false;
        std::string local_err;
        NSWindow* created_win = nil;
        const CGFloat scale = std::max<CGFloat>(0.5, static_cast<CGFloat>(spec.dpi_scale_milli) / 1000.0);

        run_on_main_sync([&]() {
            @autoreleasepool {
                [NSApplication sharedApplication];
                if ([[NSScreen screens] count] == 0) {
                    local_err = "No macOS NSScreen available for borderless proxy window";
                    return;
                }

                const NSRect frame = NSMakeRect(
                    static_cast<CGFloat>(spec.x),
                    static_cast<CGFloat>(spec.y),
                    static_cast<CGFloat>(spec.width) / scale,
                    static_cast<CGFloat>(spec.height) / scale
                );
                HiveBorderlessProxyWindow* win = [[HiveBorderlessProxyWindow alloc]
                    initWithContentRect:frame
                              styleMask:NSWindowStyleMaskBorderless
                                backing:NSBackingStoreBuffered
                                  defer:NO];
                if (win == nil) {
                    local_err = "Failed to allocate borderless NSWindow";
                    return;
                }

                [win setReleasedWhenClosed:NO];
                [win setOpaque:NO];
                [win setBackgroundColor:[NSColor clearColor]];
                [win setHasShadow:NO];
                NSString* title_ns = [NSString stringWithUTF8String:spec.title.c_str()];
                [win setTitle:(title_ns != nil ? title_ns : @"")];

                NSView* content_view = [win contentView];
                [content_view setWantsLayer:YES];

                CAMetalLayer* metal_layer = [CAMetalLayer layer];
                metal_layer.device = MTLCreateSystemDefaultDevice();
                metal_layer.contentsScale = scale;
                metal_layer.drawableSize = CGSizeMake(
                    static_cast<CGFloat>(spec.width),
                    static_cast<CGFloat>(spec.height)
                );
                [content_view setLayer:metal_layer];

                if (spec.visible) {
                    if (spec.focused) {
                        [win makeKeyAndOrderFront:nil];
                    } else {
                        [win orderFrontRegardless];
                    }
                } else {
                    [win orderOut:nil];
                }

                created_win = win;
                ok = true;
            }
        });

        if (!ok || created_win == nil) {
            out_err = local_err.empty() ? "Failed to create macOS borderless proxy window" : local_err;
            return false;
        }

        const uint64_t handle = kMacLiveBaseHandle + live_seq_++;
        active_windows_[handle] = MacWindowEntry{created_win, scale};
        out_handle_id = handle;
        out_backend = "metal-cametallayer";
        return true;
    }

    bool update_window(
        const ProxyWindowUpdate& upd,
        uint64_t native_handle_id,
        std::string& out_err
    ) override {
        auto it = active_windows_.find(native_handle_id);
        if (it == active_windows_.end()) {
            return true;
        }

        NSWindow* win = it->second.window;
        const CGFloat scale = it->second.dpi_scale;
        if (win == nil) {
            out_err = "Invalid macOS NSWindow handle";
            return false;
        }

        run_on_main_sync([&]() {
            @autoreleasepool {
                const NSRect frame = NSMakeRect(
                    static_cast<CGFloat>(upd.x),
                    static_cast<CGFloat>(upd.y),
                    static_cast<CGFloat>(upd.width) / scale,
                    static_cast<CGFloat>(upd.height) / scale
                );
                [win setFrame:frame display:YES];

                CALayer* layer = [[win contentView] layer];
                if ([layer isKindOfClass:[CAMetalLayer class]]) {
                    CAMetalLayer* metal_layer = static_cast<CAMetalLayer*>(layer);
                    metal_layer.contentsScale = scale;
                    metal_layer.drawableSize = CGSizeMake(
                        static_cast<CGFloat>(upd.width),
                        static_cast<CGFloat>(upd.height)
                    );
                }

                if (upd.visible) {
                    if (upd.focused) {
                        [win makeKeyAndOrderFront:nil];
                    } else {
                        [win orderFrontRegardless];
                    }
                } else {
                    [win orderOut:nil];
                }
            }
        });

        return true;
    }

    void destroy_window(std::string_view window_id, uint64_t native_handle_id) override {
        (void)window_id;
        auto it = active_windows_.find(native_handle_id);
        if (it == active_windows_.end()) {
            return;
        }
        NSWindow* win = it->second.window;
        active_windows_.erase(it);
        if (win != nil) {
            run_on_main_sync([&]() {
                @autoreleasepool {
                    [win orderOut:nil];
                    [win close];
                }
            });
        }
    }

private:
    uint64_t dry_run_seq_ = 0;
    uint64_t live_seq_ = 0;
    std::unordered_map<uint64_t, MacWindowEntry> active_windows_;
};

}  // namespace

std::unique_ptr<ProxyWindowBackend> create_platform_proxy_window_backend() {
    return std::make_unique<MacProxyWindowBackend>();
}

}  // namespace hive::proxy::detail
