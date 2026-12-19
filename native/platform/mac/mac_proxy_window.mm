#include "proxy_window.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

#import <AppKit/AppKit.h>
#import <AVFoundation/AVFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>

#include <algorithm>

@interface HiveBorderlessProxyWindow : NSWindow
@property (nonatomic, copy) NSString* hiveWindowId;
@property (nonatomic, copy) NSString* hiveOwnerNodeId;
@end

@implementation HiveBorderlessProxyWindow
- (BOOL)canBecomeKeyWindow {
    return YES;
}
- (BOOL)canBecomeMainWindow {
    return YES;
}
- (void)emitMouseKind:(NSString*)kind button:(uint32_t)btn pressed:(BOOL)pressed event:(NSEvent*)event {
    hive::proxy::ProxyInputEvent ev;
    ev.window_id = self.hiveWindowId ? [self.hiveWindowId UTF8String] : "";
    ev.owner_node_id = self.hiveOwnerNodeId ? [self.hiveOwnerNodeId UTF8String] : "";
    ev.kind = [kind UTF8String];
    NSPoint loc = [event locationInWindow];
    ev.x = static_cast<int32_t>(loc.x);
    ev.y = static_cast<int32_t>(self.frame.size.height - loc.y);
    ev.button = btn;
    ev.pressed = (pressed == YES);
    hive::proxy::emit_proxy_event(ev);
}
- (void)mouseMoved:(NSEvent*)event { [self emitMouseKind:@"mouse_move" button:0 pressed:NO event:event]; }
- (void)mouseDragged:(NSEvent*)event { [self emitMouseKind:@"mouse_move" button:0 pressed:NO event:event]; }
- (void)mouseDown:(NSEvent*)event { [self emitMouseKind:@"mouse_button" button:1 pressed:YES event:event]; }
- (void)mouseUp:(NSEvent*)event { [self emitMouseKind:@"mouse_button" button:1 pressed:NO event:event]; }
- (void)rightMouseDown:(NSEvent*)event { [self emitMouseKind:@"mouse_button" button:2 pressed:YES event:event]; }
- (void)rightMouseUp:(NSEvent*)event { [self emitMouseKind:@"mouse_button" button:2 pressed:NO event:event]; }
- (void)otherMouseDown:(NSEvent*)event { [self emitMouseKind:@"mouse_button" button:3 pressed:YES event:event]; }
- (void)otherMouseUp:(NSEvent*)event { [self emitMouseKind:@"mouse_button" button:3 pressed:NO event:event]; }
- (void)scrollWheel:(NSEvent*)event {
    hive::proxy::ProxyInputEvent ev;
    ev.window_id = self.hiveWindowId ? [self.hiveWindowId UTF8String] : "";
    ev.owner_node_id = self.hiveOwnerNodeId ? [self.hiveOwnerNodeId UTF8String] : "";
    ev.kind = "mouse_wheel";
    ev.wheel_delta = static_cast<int32_t>([event scrollingDeltaY] * 120.0);
    hive::proxy::emit_proxy_event(ev);
}
- (void)keyDown:(NSEvent*)event {
    hive::proxy::ProxyInputEvent ev;
    ev.window_id = self.hiveWindowId ? [self.hiveWindowId UTF8String] : "";
    ev.owner_node_id = self.hiveOwnerNodeId ? [self.hiveOwnerNodeId UTF8String] : "";
    ev.kind = "key";
    ev.key_code = static_cast<uint32_t>([event keyCode]);
    ev.pressed = true;
    hive::proxy::emit_proxy_event(ev);
}
- (void)keyUp:(NSEvent*)event {
    hive::proxy::ProxyInputEvent ev;
    ev.window_id = self.hiveWindowId ? [self.hiveWindowId UTF8String] : "";
    ev.owner_node_id = self.hiveOwnerNodeId ? [self.hiveOwnerNodeId UTF8String] : "";
    ev.kind = "key";
    ev.key_code = static_cast<uint32_t>([event keyCode]);
    ev.pressed = false;
    hive::proxy::emit_proxy_event(ev);
}
- (void)performClose:(id)sender {
    (void)sender;
    hive::proxy::ProxyInputEvent ev;
    ev.window_id = self.hiveWindowId ? [self.hiveWindowId UTF8String] : "";
    ev.owner_node_id = self.hiveOwnerNodeId ? [self.hiveOwnerNodeId UTF8String] : "";
    ev.kind = "close";
    hive::proxy::emit_proxy_event(ev);
}
@end

namespace hive::proxy::detail {

namespace {

constexpr uint64_t kMacDryRunBaseHandle = 0x4D500001ULL;
constexpr uint64_t kMacLiveBaseHandle = 0x4D508001ULL;

struct MacWindowEntry {
    NSWindow* window = nil;
    AVSampleBufferDisplayLayer* display_layer = nil;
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
                win.hiveWindowId = [NSString stringWithUTF8String:spec.window_id.c_str()];
                win.hiveOwnerNodeId = [NSString stringWithUTF8String:spec.owner_node_id.c_str()];
                [win setAcceptsMouseMovedEvents:YES];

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
                AVSampleBufferDisplayLayer* sbdl = [AVSampleBufferDisplayLayer layer];
                sbdl.frame = content_view.bounds;
                sbdl.autoresizingMask = kCALayerWidthSizable | kCALayerHeightSizable;
                sbdl.videoGravity = AVLayerVideoGravityResizeAspectFill;
                [metal_layer addSublayer:sbdl];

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
        __block AVSampleBufferDisplayLayer* attached_layer = nil;
        run_on_main_sync([&]() {
            @autoreleasepool {
                NSArray<CALayer*>* sublayers = created_win.contentView.layer.sublayers;
                if (sublayers.count > 0 && [sublayers.firstObject isKindOfClass:[AVSampleBufferDisplayLayer class]]) {
                    attached_layer = static_cast<AVSampleBufferDisplayLayer*>(sublayers.firstObject);
                }
            }
        });
        active_windows_[handle] = MacWindowEntry{created_win, attached_layer, scale};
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

    bool present_surface(
        uint64_t native_handle_id,
        uintptr_t native_surface,
        uint32_t /*width*/,
        uint32_t /*height*/
    ) override {
        auto it = active_windows_.find(native_handle_id);
        if (it == active_windows_.end() || native_surface == 0 || it->second.display_layer == nil) {
            return false;
        }
        CVPixelBufferRef pixel_buf = reinterpret_cast<CVPixelBufferRef>(native_surface);
        CMVideoFormatDescriptionRef fmt = nullptr;
        if (CMVideoFormatDescriptionCreateForImageBuffer(kCFAllocatorDefault, pixel_buf, &fmt) != noErr || fmt == nullptr) {
            return false;
        }
        CMSampleTimingInfo timing{};
        timing.duration = kCMTimeInvalid;
        timing.presentationTimeStamp = CMTimeMakeWithSeconds(CACurrentMediaTime(), 1000000);
        timing.decodeTimeStamp = kCMTimeInvalid;
        CMSampleBufferRef sample_buf = nullptr;
        const OSStatus st = CMSampleBufferCreateReadyWithImageBuffer(
            kCFAllocatorDefault,
            pixel_buf,
            fmt,
            &timing,
            &sample_buf
        );
        CFRelease(fmt);
        if (st != noErr || sample_buf == nullptr) {
            return false;
        }
        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sample_buf, YES);
        if (attachments != nullptr && CFArrayGetCount(attachments) > 0) {
            CFMutableDictionaryRef dict =
                (CFMutableDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
            CFDictionarySetValue(dict, kCMSampleAttachmentKey_DisplayImmediately, kCFBooleanTrue);
        }
        AVSampleBufferDisplayLayer* layer = it->second.display_layer;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (layer.status == AVQueuedSampleBufferRenderingStatusFailed) {
                [layer flush];
            }
            if ([layer isReadyForMoreMediaData]) {
                [layer enqueueSampleBuffer:sample_buf];
            }
            CFRelease(sample_buf);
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
