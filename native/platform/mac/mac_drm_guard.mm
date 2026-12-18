#include "drm_guard.hpp"

#import <ApplicationServices/ApplicationServices.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>

namespace hive::proxy::detail {

DrmPlatformProbe probe_platform_drm_and_popup(uint32_t app_pid, bool dry_run) {
    DrmPlatformProbe probe{};
    probe.platform = "Darwin";
    probe.popup_hook_backend = "ax-window-created";
    if (dry_run) {
        probe.popup_hook_ready = true;
        probe.display_affinity_protected = false;
        return probe;
    }

    probe.popup_hook_ready = static_cast<bool>(AXIsProcessTrusted());
    if (app_pid == 0U) {
        return probe;
    }

    @autoreleasepool {
        CFArrayRef window_list = CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly, kCGNullWindowID);
        if (window_list != nullptr) {
            NSArray* windows = (__bridge NSArray*)window_list;
            for (id item in windows) {
                if (![item isKindOfClass:[NSDictionary class]]) {
                    continue;
                }
                NSDictionary* dict = static_cast<NSDictionary*>(item);
                NSNumber* pid_num = dict[(__bridge NSString*)kCGWindowOwnerPID];
                if (pid_num == nil || [pid_num unsignedIntValue] != app_pid) {
                    continue;
                }
                NSNumber* sharing_num = dict[(__bridge NSString*)kCGWindowSharingState];
                if (sharing_num != nil && [sharing_num intValue] == kCGWindowSharingNone) {
                    probe.display_affinity_protected = true;
                    break;
                }
            }
            CFRelease(window_list);
        }
    }

    return probe;
}

}  // namespace hive::proxy::detail
