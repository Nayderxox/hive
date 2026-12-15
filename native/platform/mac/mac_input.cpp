#include "input_capture.hpp"
#include "hid_keymap.hpp"

#include <ApplicationServices/ApplicationServices.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>

#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>

namespace hive::input {

namespace {

uint64_t current_timestamp_us() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

// Public IOLLEvent device-dependent modifier bitmasks (macOS HID event flags).
constexpr uint64_t kDevLeftCtrl = 0x00000001ULL;
constexpr uint64_t kDevLeftShift = 0x00000002ULL;
constexpr uint64_t kDevRightShift = 0x00000004ULL;
constexpr uint64_t kDevLeftCmd = 0x00000008ULL;
constexpr uint64_t kDevRightCmd = 0x00000010ULL;
constexpr uint64_t kDevLeftAlt = 0x00000020ULL;
constexpr uint64_t kDevRightAlt = 0x00000040ULL;
constexpr uint64_t kDevRightCtrl = 0x00002000ULL;

bool is_modifier_pressed(uint32_t hid_usage, CGEventFlags flags) {
    const uint64_t raw = static_cast<uint64_t>(flags);
    auto check_pair = [raw](uint64_t family_mask, uint64_t specific_dev, uint64_t pair_dev) -> bool {
        if ((raw & family_mask) == 0ULL) {
            return false;
        }
        if ((raw & pair_dev) != 0ULL) {
            return (raw & specific_dev) != 0ULL;
        }
        return true;
    };
    switch (hid_usage) {
        case 0xE0U: return check_pair(kCGEventFlagMaskControl, kDevLeftCtrl, kDevLeftCtrl | kDevRightCtrl);
        case 0xE4U: return check_pair(kCGEventFlagMaskControl, kDevRightCtrl, kDevLeftCtrl | kDevRightCtrl);
        case 0xE1U: return check_pair(kCGEventFlagMaskShift, kDevLeftShift, kDevLeftShift | kDevRightShift);
        case 0xE5U: return check_pair(kCGEventFlagMaskShift, kDevRightShift, kDevLeftShift | kDevRightShift);
        case 0xE2U: return check_pair(kCGEventFlagMaskAlternate, kDevLeftAlt, kDevLeftAlt | kDevRightAlt);
        case 0xE6U: return check_pair(kCGEventFlagMaskAlternate, kDevRightAlt, kDevLeftAlt | kDevRightAlt);
        case 0xE3U: return check_pair(kCGEventFlagMaskCommand, kDevLeftCmd, kDevLeftCmd | kDevRightCmd);
        case 0xE7U: return check_pair(kCGEventFlagMaskCommand, kDevRightCmd, kDevLeftCmd | kDevRightCmd);
        case 0x39U: return (raw & static_cast<uint64_t>(kCGEventFlagMaskAlphaShift)) != 0ULL;
        default: return false;
    }
}

}  // namespace

GameGuardStatus probe_platform_game_guard() {
    GameGuardStatus st;
    st.platform = "macos";
    const bool trusted = AXIsProcessTrusted();
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
    const bool captured = CGDisplayIsCaptured(CGMainDisplayID()) != 0;
#ifdef __clang__
#pragma clang diagnostic pop
#endif
    st.accessibility_granted = trusted;
    if (captured) {
        st.game_guard_suspended = true;
        st.reason = "display_captured";
    } else if (!trusted) {
        st.game_guard_suspended = false;
        st.reason = "accessibility_denied";
    } else {
        st.game_guard_suspended = false;
        st.reason = "none";
    }
    return st;
}

struct PlatformInputCapture::Impl {
    std::atomic<bool> running{false};
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> swap_cmd_ctrl{false};
    std::mutex state_mutex;
    std::mutex cb_mutex;
    EventCallback callback;
    std::thread worker;
    CFRunLoopRef run_loop = nullptr;
    CFMachPortRef event_tap = nullptr;
    CFRunLoopSourceRef run_loop_source = nullptr;

    void emit(const InputEvent& ev) {
        std::lock_guard<std::mutex> lock(cb_mutex);
        if (callback) {
            callback(ev);
        }
    }

    static CGEventRef event_tap_callback(
        CGEventTapProxy /*proxy*/,
        CGEventType type,
        CGEventRef event,
        void* user_info
    ) {
        auto* self = static_cast<Impl*>(user_info);
        if (self == nullptr || event == nullptr) {
            return event;
        }
        if (type == kCGEventTapDisabledByTimeout || type == kCGEventTapDisabledByUserInput) {
            if (self->event_tap != nullptr) {
                CGEventTapEnable(self->event_tap, true);
            }
            return event;
        }

        const uint64_t ts = current_timestamp_us();
        switch (type) {
            case kCGEventMouseMoved:
            case kCGEventLeftMouseDragged:
            case kCGEventRightMouseDragged:
            case kCGEventOtherMouseDragged: {
                const int64_t dx = CGEventGetIntegerValueField(event, kCGMouseEventDeltaX);
                const int64_t dy = CGEventGetIntegerValueField(event, kCGMouseEventDeltaY);
                if (dx != 0 || dy != 0) {
                    InputEvent ev;
                    ev.type = InputEventType::kMouseMoveRel;
                    ev.timestamp_us = ts;
                    ev.dx = static_cast<int32_t>(dx);
                    ev.dy = static_cast<int32_t>(dy);
                    self->emit(ev);
                }
                break;
            }
            case kCGEventLeftMouseDown:
            case kCGEventLeftMouseUp:
            case kCGEventRightMouseDown:
            case kCGEventRightMouseUp:
            case kCGEventOtherMouseDown:
            case kCGEventOtherMouseUp: {
                const bool down = (type == kCGEventLeftMouseDown
                    || type == kCGEventRightMouseDown
                    || type == kCGEventOtherMouseDown);
                uint32_t btn = 1U;
                if (type == kCGEventRightMouseDown || type == kCGEventRightMouseUp) {
                    btn = 2U;
                } else if (type == kCGEventOtherMouseDown || type == kCGEventOtherMouseUp) {
                    btn = 3U;
                }
                // Keep x=0, y=0 so remote sinks click at their current cursor position
                // rather than warping to sender-local desktop coordinates.
                InputEvent ev;
                ev.type = down ? InputEventType::kMouseButtonDown : InputEventType::kMouseButtonUp;
                ev.timestamp_us = ts;
                ev.code = btn;
                self->emit(ev);
                break;
            }
            case kCGEventScrollWheel: {
                const int64_t dy = CGEventGetIntegerValueField(event, kCGScrollWheelEventPointDeltaAxis1);
                const int64_t dx = CGEventGetIntegerValueField(event, kCGScrollWheelEventPointDeltaAxis2);
                if (dx != 0 || dy != 0) {
                    InputEvent ev;
                    ev.type = InputEventType::kMouseScroll;
                    ev.timestamp_us = ts;
                    ev.dx = static_cast<int32_t>(dx);
                    ev.dy = static_cast<int32_t>(dy);
                    self->emit(ev);
                }
                break;
            }
            case kCGEventKeyDown:
            case kCGEventKeyUp: {
                const int64_t keycode = CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode);
                const uint32_t mapped = mac_keycode_to_hid_usage(static_cast<int32_t>(keycode));
                if (mapped != 0U) {
                    InputEvent ev;
                    ev.type = (type == kCGEventKeyDown) ? InputEventType::kKeyDown : InputEventType::kKeyUp;
                    ev.timestamp_us = ts;
                    ev.code = maybe_swap_cmd_ctrl(mapped, self->swap_cmd_ctrl.load());
                    self->emit(ev);
                }
                break;
            }
            case kCGEventFlagsChanged: {
                const int64_t keycode = CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode);
                const uint32_t mapped = mac_keycode_to_hid_usage(static_cast<int32_t>(keycode));
                if (mapped != 0U) {
                    const bool pressed = is_modifier_pressed(mapped, CGEventGetFlags(event));
                    InputEvent ev;
                    ev.type = pressed ? InputEventType::kKeyDown : InputEventType::kKeyUp;
                    ev.timestamp_us = ts;
                    ev.code = maybe_swap_cmd_ctrl(mapped, self->swap_cmd_ctrl.load());
                    self->emit(ev);
                }
                break;
            }
            default:
                break;
        }
        return event;
    }
};

PlatformInputCapture::PlatformInputCapture() : impl_(std::make_unique<Impl>()) {}

PlatformInputCapture::~PlatformInputCapture() {
    stop();
}

bool PlatformInputCapture::start(bool swap_cmd_ctrl, EventCallback cb) {
    stop();
    if (!AXIsProcessTrusted()) {
        return false;
    }

    impl_->stop_requested.store(false);
    impl_->swap_cmd_ctrl.store(swap_cmd_ctrl);
    {
        std::lock_guard<std::mutex> lock(impl_->cb_mutex);
        impl_->callback = std::move(cb);
    }

    std::atomic<bool> init_done{false};
    std::atomic<bool> init_ok{false};

    impl_->worker = std::thread([this, &init_done, &init_ok]() {
        const CGEventMask mask =
            CGEventMaskBit(kCGEventMouseMoved)
            | CGEventMaskBit(kCGEventLeftMouseDragged)
            | CGEventMaskBit(kCGEventRightMouseDragged)
            | CGEventMaskBit(kCGEventOtherMouseDragged)
            | CGEventMaskBit(kCGEventLeftMouseDown)
            | CGEventMaskBit(kCGEventLeftMouseUp)
            | CGEventMaskBit(kCGEventRightMouseDown)
            | CGEventMaskBit(kCGEventRightMouseUp)
            | CGEventMaskBit(kCGEventOtherMouseDown)
            | CGEventMaskBit(kCGEventOtherMouseUp)
            | CGEventMaskBit(kCGEventScrollWheel)
            | CGEventMaskBit(kCGEventKeyDown)
            | CGEventMaskBit(kCGEventKeyUp)
            | CGEventMaskBit(kCGEventFlagsChanged);

        CFMachPortRef tap = CGEventTapCreate(
            kCGSessionEventTap,
            kCGHeadInsertEventTap,
            kCGEventTapOptionListenOnly,
            mask,
            &Impl::event_tap_callback,
            impl_.get()
        );
        if (tap == nullptr) {
            init_ok.store(false);
            init_done.store(true);
            return;
        }

        CFRunLoopSourceRef source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0);
        if (source == nullptr) {
            CFRelease(tap);
            init_ok.store(false);
            init_done.store(true);
            return;
        }

        CFRunLoopRef loop = CFRunLoopGetCurrent();
        {
            std::lock_guard<std::mutex> lock(impl_->state_mutex);
            impl_->event_tap = tap;
            impl_->run_loop_source = source;
            impl_->run_loop = loop;
            CFRetain(loop);
        }

        CFRunLoopAddSource(loop, source, kCFRunLoopCommonModes);
        CGEventTapEnable(tap, true);

        impl_->running.store(true);
        init_ok.store(true);
        init_done.store(true);

        while (!impl_->stop_requested.load()) {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
        }

        CFRunLoopRemoveSource(loop, source, kCFRunLoopCommonModes);
        {
            std::lock_guard<std::mutex> lock(impl_->state_mutex);
            if (impl_->event_tap != nullptr) {
                CGEventTapEnable(impl_->event_tap, false);
                CFRelease(impl_->event_tap);
                impl_->event_tap = nullptr;
            }
            if (impl_->run_loop_source != nullptr) {
                CFRelease(impl_->run_loop_source);
                impl_->run_loop_source = nullptr;
            }
            if (impl_->run_loop != nullptr) {
                CFRelease(impl_->run_loop);
                impl_->run_loop = nullptr;
            }
        }
        impl_->running.store(false);
    });

    while (!init_done.load()) {
        std::this_thread::yield();
    }
    if (!init_ok.load()) {
        if (impl_->worker.joinable()) {
            impl_->worker.join();
        }
        return false;
    }
    return true;
}

void PlatformInputCapture::stop() {
    impl_->stop_requested.store(true);
    {
        std::lock_guard<std::mutex> lock(impl_->state_mutex);
        if (impl_->run_loop != nullptr) {
            CFRunLoopStop(impl_->run_loop);
        }
    }
    if (impl_->worker.joinable()) {
        impl_->worker.join();
    }
    impl_->running.store(false);
    std::lock_guard<std::mutex> lock(impl_->cb_mutex);
    impl_->callback = nullptr;
}

bool PlatformInputCapture::is_running() const {
    return impl_->running.load();
}

void PlatformInputCapture::set_swap_cmd_ctrl(bool enabled) {
    impl_->swap_cmd_ctrl.store(enabled);
}

}  // namespace hive::input
