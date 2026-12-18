#include "virtual_display.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>

@protocol HiveCGVirtualDisplayDescriptor <NSObject>
- (void)setVendorID:(uint32_t)vendorID;
- (void)setProductID:(uint32_t)productID;
- (void)setSerialNum:(uint32_t)serialNum;
- (void)setName:(NSString*)name;
- (void)setMaxPixelsWide:(uint32_t)maxPixelsWide;
- (void)setMaxPixelsHigh:(uint32_t)maxPixelsHigh;
- (void)setSizeInMillimeters:(CGSize)sizeInMillimeters;
- (void)setDispatchQueue:(dispatch_queue_t)dispatchQueue;
@end

@protocol HiveCGVirtualDisplayMode <NSObject>
- (instancetype)initWithWidth:(uint32_t)width height:(uint32_t)height refreshRate:(double)refreshRate;
@end

@protocol HiveCGVirtualDisplaySettings <NSObject>
- (void)setHiDPI:(BOOL)hiDPI;
- (void)setModes:(NSArray*)modes;
@end

@protocol HiveCGVirtualDisplay <NSObject>
- (instancetype)initWithDescriptor:(id)descriptor;
- (BOOL)applySettings:(id)settings;
- (CGDirectDisplayID)displayID;
@end

namespace hive::proxy::detail {

namespace {

constexpr uint32_t kDryRunBaseDisplayId = 0x48560001U;
constexpr uint32_t kHiveVendorId = 0x4856U;
constexpr uint32_t kHiveProductId = 0x0001U;

struct RuntimeClasses {
    Class descriptor = Nil;
    Class mode = Nil;
    Class settings = Nil;
    Class display = Nil;

    bool all_available() const {
        return descriptor != Nil && mode != Nil && settings != Nil && display != Nil;
    }
};

RuntimeClasses load_cgvirtualdisplay_classes() {
    RuntimeClasses cls;
    cls.descriptor = NSClassFromString(@"CGVirtualDisplayDescriptor");
    cls.mode = NSClassFromString(@"CGVirtualDisplayMode");
    cls.settings = NSClassFromString(@"CGVirtualDisplaySettings");
    cls.display = NSClassFromString(@"CGVirtualDisplay");
    return cls;
}

class MacVirtualDisplayBackend final : public VirtualDisplayBackend {
public:
    MacVirtualDisplayBackend()
        : queue_(dispatch_queue_create("dev.hive.proxy.vdisplay", DISPATCH_QUEUE_SERIAL)) {}

    ~MacVirtualDisplayBackend() override {
        @autoreleasepool {
            active_displays_.clear();
        }
    }

    VirtualDisplayCapabilities probe_capabilities() const override {
        VirtualDisplayCapabilities caps;
        caps.platform = "Darwin";
        caps.sip_safe = true;
        caps.max_virtual_displays = kMaxVirtualDisplays;

        const RuntimeClasses cls = load_cgvirtualdisplay_classes();
        if (cls.all_available()) {
            caps.backend = "cgvirtualdisplay";
            caps.supported = true;
            caps.notes = "SIP-safe dynamic CGVirtualDisplay runtime available";
        } else {
            caps.backend = "cgvirtualdisplay-unavailable";
            caps.supported = false;
            caps.notes = "CGVirtualDisplay runtime classes not present on this macOS version";
        }
        return caps;
    }

    bool create_display(
        const VirtualDisplaySpec& spec,
        const ComputedDisplayMode& mode,
        uint32_t& out_os_display_id,
        std::string& out_backend,
        std::string& out_err
    ) override {
        if (spec.dry_run) {
            out_os_display_id = kDryRunBaseDisplayId + dry_run_seq_++;
            out_backend = "cgvirtualdisplay-dryrun";
            return true;
        }

        @autoreleasepool {
            const RuntimeClasses cls = load_cgvirtualdisplay_classes();
            if (!cls.all_available()) {
                out_err = "CGVirtualDisplay classes unavailable";
                return false;
            }

            id<HiveCGVirtualDisplayDescriptor> desc =
                static_cast<id<HiveCGVirtualDisplayDescriptor>>([[cls.descriptor alloc] init]);
            if (desc == nil
                || ![desc respondsToSelector:@selector(setVendorID:)]
                || ![desc respondsToSelector:@selector(setProductID:)]
                || ![desc respondsToSelector:@selector(setSerialNum:)]
                || ![desc respondsToSelector:@selector(setName:)]
                || ![desc respondsToSelector:@selector(setMaxPixelsWide:)]
                || ![desc respondsToSelector:@selector(setMaxPixelsHigh:)]
                || ![desc respondsToSelector:@selector(setSizeInMillimeters:)]
                || ![desc respondsToSelector:@selector(setDispatchQueue:)]) {
                out_err = "CGVirtualDisplayDescriptor missing required selectors";
                return false;
            }

            const uint32_t max_wide =
                std::max(mode.pixel_width, mode.hidpi ? mode.logical_width * 2U : mode.pixel_width);
            const uint32_t max_high =
                std::max(mode.pixel_height, mode.hidpi ? mode.logical_height * 2U : mode.pixel_height);

            const uint32_t serial = live_seq_++;
            [desc setVendorID:kHiveVendorId];
            [desc setProductID:kHiveProductId];
            [desc setSerialNum:serial];
            [desc setName:@"Hive Virtual Display"];
            [desc setMaxPixelsWide:max_wide];
            [desc setMaxPixelsHigh:max_high];
            [desc setSizeInMillimeters:CGSizeMake(mode.physical_width_mm, mode.physical_height_mm)];
            [desc setDispatchQueue:queue_];

            if (![cls.mode instancesRespondToSelector:@selector(initWithWidth:height:refreshRate:)]) {
                out_err = "CGVirtualDisplayMode missing initWithWidth:height:refreshRate:";
                return false;
            }
            id mode_alloc = [cls.mode alloc];
            if (mode_alloc == nil) {
                out_err = "Failed to allocate CGVirtualDisplayMode";
                return false;
            }
            id<HiveCGVirtualDisplayMode> vmode = [static_cast<id<HiveCGVirtualDisplayMode>>(mode_alloc)
                initWithWidth:mode.logical_width
                       height:mode.logical_height
                  refreshRate:static_cast<double>(mode.refresh_hz)];
            if (vmode == nil) {
                out_err = "Failed to initialize CGVirtualDisplayMode";
                return false;
            }

            id<HiveCGVirtualDisplaySettings> settings =
                static_cast<id<HiveCGVirtualDisplaySettings>>([[cls.settings alloc] init]);
            if (settings == nil
                || ![settings respondsToSelector:@selector(setHiDPI:)]
                || ![settings respondsToSelector:@selector(setModes:)]) {
                out_err = "CGVirtualDisplaySettings missing required selectors";
                return false;
            }
            [settings setHiDPI:(mode.hidpi ? YES : NO)];
            [settings setModes:@[ vmode ]];

            if (![cls.display instancesRespondToSelector:@selector(initWithDescriptor:)]) {
                out_err = "CGVirtualDisplay missing initWithDescriptor:";
                return false;
            }
            id disp_alloc = [cls.display alloc];
            if (disp_alloc == nil) {
                out_err = "Failed to allocate CGVirtualDisplay";
                return false;
            }
            id<HiveCGVirtualDisplay> disp =
                [static_cast<id<HiveCGVirtualDisplay>>(disp_alloc) initWithDescriptor:desc];
            if (disp == nil
                || ![disp respondsToSelector:@selector(applySettings:)]
                || ![disp respondsToSelector:@selector(displayID)]) {
                out_err = "Failed to instantiate CGVirtualDisplay";
                return false;
            }

            if (![disp applySettings:settings]) {
                out_err = "CGVirtualDisplay applySettings failed";
                return false;
            }

            const uint32_t display_id = static_cast<uint32_t>([disp displayID]);
            if (display_id == kCGNullDirectDisplay) {
                out_err = "CGVirtualDisplay returned null displayID";
                return false;
            }

            active_displays_[display_id] = disp;
            out_os_display_id = display_id;
            out_backend = "cgvirtualdisplay";
            return true;
        }
    }

    void destroy_display(std::string_view display_key, uint32_t os_display_id) override {
        (void)display_key;
        @autoreleasepool {
            active_displays_.erase(os_display_id);
        }
    }

private:
    dispatch_queue_t queue_;
    uint32_t dry_run_seq_ = 0;
    uint32_t live_seq_ = 1;
    std::unordered_map<uint32_t, id> active_displays_;
};

}  // namespace

std::unique_ptr<VirtualDisplayBackend> create_platform_virtual_display_backend() {
    return std::make_unique<MacVirtualDisplayBackend>();
}

}  // namespace hive::proxy::detail
