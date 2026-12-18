#include "input_sink.hpp"
#include "hid_keymap.hpp"

#include <algorithm>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <CoreGraphics/CoreGraphics.h>
#endif

namespace hive::input {

std::string_view input_mode_name(InputMode mode) {
    switch (mode) {
        case InputMode::kCapture:
            return "capture";
        case InputMode::kSink:
            return "sink";
        case InputMode::kIdle:
        default:
            return "idle";
    }
}

bool parse_input_mode(std::string_view value, InputMode& out) {
    if (value == "idle") {
        out = InputMode::kIdle;
        return true;
    }
    if (value == "capture") {
        out = InputMode::kCapture;
        return true;
    }
    if (value == "sink") {
        out = InputMode::kSink;
        return true;
    }
    return false;
}

void InputSink::set_target(
    std::string target_node_id,
    std::string display_id,
    InputMode mode,
    bool dry_run
) {
    stats_.active_target = std::move(target_node_id);
    stats_.display_id = std::move(display_id);
    stats_.mode = mode;
    stats_.dry_run = dry_run;
}

void InputSink::set_game_guard(bool suspended, std::string reason) {
    stats_.game_guard_suspended = suspended;
    stats_.game_guard_reason = reason.empty() ? std::string("none") : std::move(reason);
}

bool InputSink::inject(const InputEvent& ev) {
    if (stats_.mode != InputMode::kSink) {
        ++stats_.events_dropped;
        return false;
    }
    if (stats_.game_guard_suspended) {
        ++stats_.events_dropped;
        return false;
    }
    if (stats_.dry_run) {
        stats_.last_event = ev;
        ++stats_.events_injected;
        return true;
    }
    if (!platform_inject(ev)) {
        ++stats_.events_dropped;
        return false;
    }
    stats_.last_event = ev;
    ++stats_.events_injected;
    return true;
}

InputStats InputSink::stats() const {
    return stats_;
}

bool InputSink::platform_inject(const InputEvent& ev) const {
#if defined(_WIN32)
    INPUT inp{};
    switch (ev.type) {
        case InputEventType::kMouseMoveAbs: {
            const int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
            const int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
            const int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            const int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if (vw <= 1 || vh <= 1) {
                return false;
            }
            const long long nx = ((static_cast<long long>(ev.x) - vx) * 65535LL) / (vw - 1);
            const long long ny = ((static_cast<long long>(ev.y) - vy) * 65535LL) / (vh - 1);
            inp.type = INPUT_MOUSE;
            inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
            inp.mi.dx = static_cast<LONG>(std::clamp(nx, 0LL, 65535LL));
            inp.mi.dy = static_cast<LONG>(std::clamp(ny, 0LL, 65535LL));
            return SendInput(1, &inp, sizeof(INPUT)) == 1;
        }
        case InputEventType::kMouseMoveRel:
            inp.type = INPUT_MOUSE;
            inp.mi.dwFlags = MOUSEEVENTF_MOVE;
            inp.mi.dx = static_cast<LONG>(ev.dx);
            inp.mi.dy = static_cast<LONG>(ev.dy);
            return SendInput(1, &inp, sizeof(INPUT)) == 1;
        case InputEventType::kMouseButtonDown:
        case InputEventType::kMouseButtonUp: {
            const bool down = ev.type == InputEventType::kMouseButtonDown;
            inp.type = INPUT_MOUSE;
            if (ev.code == 1U) {
                inp.mi.dwFlags = down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
            } else if (ev.code == 2U) {
                inp.mi.dwFlags = down ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
            } else if (ev.code == 3U) {
                inp.mi.dwFlags = down ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
            } else {
                return false;
            }
            return SendInput(1, &inp, sizeof(INPUT)) == 1;
        }
        case InputEventType::kMouseScroll:
            inp.type = INPUT_MOUSE;
            inp.mi.dwFlags = MOUSEEVENTF_WHEEL;
            inp.mi.mouseData = static_cast<DWORD>(ev.dy);
            return SendInput(1, &inp, sizeof(INPUT)) == 1;
        case InputEventType::kKeyDown:
        case InputEventType::kKeyUp: {
            const uint16_t vk = hid_usage_to_win_vk(ev.code);
            if (vk == 0U) {
                return false;
            }
            inp.type = INPUT_KEYBOARD;
            inp.ki.wVk = static_cast<WORD>(vk);
            inp.ki.dwFlags = ev.type == InputEventType::kKeyUp ? KEYEVENTF_KEYUP : 0;
            return SendInput(1, &inp, sizeof(INPUT)) == 1;
        }
        default:
            return false;
    }
#elif defined(__APPLE__)
    const CGPoint pt = CGPointMake(static_cast<CGFloat>(ev.x), static_cast<CGFloat>(ev.y));
    CGEventRef cg_ev = nullptr;
    switch (ev.type) {
        case InputEventType::kMouseMoveAbs:
            cg_ev = CGEventCreateMouseEvent(nullptr, kCGEventMouseMoved, pt, kCGMouseButtonLeft);
            break;
        case InputEventType::kMouseMoveRel: {
            CGEventRef cur = CGEventCreate(nullptr);
            if (cur == nullptr) {
                return false;
            }
            const CGPoint cur_pt = CGEventGetLocation(cur);
            CFRelease(cur);
            const CGPoint next_pt = CGPointMake(
                cur_pt.x + static_cast<CGFloat>(ev.dx),
                cur_pt.y + static_cast<CGFloat>(ev.dy)
            );
            cg_ev = CGEventCreateMouseEvent(nullptr, kCGEventMouseMoved, next_pt, kCGMouseButtonLeft);
            if (cg_ev != nullptr) {
                CGEventSetIntegerValueField(cg_ev, kCGMouseEventDeltaX, ev.dx);
                CGEventSetIntegerValueField(cg_ev, kCGMouseEventDeltaY, ev.dy);
            }
            break;
        }
        case InputEventType::kMouseButtonDown:
        case InputEventType::kMouseButtonUp: {
            const bool down = ev.type == InputEventType::kMouseButtonDown;
            CGEventType cg_type = kCGEventLeftMouseDown;
            CGMouseButton btn = kCGMouseButtonLeft;
            if (ev.code == 1U) {
                cg_type = down ? kCGEventLeftMouseDown : kCGEventLeftMouseUp;
                btn = kCGMouseButtonLeft;
            } else if (ev.code == 2U) {
                cg_type = down ? kCGEventRightMouseDown : kCGEventRightMouseUp;
                btn = kCGMouseButtonRight;
            } else if (ev.code == 3U) {
                cg_type = down ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
                btn = kCGMouseButtonCenter;
            } else {
                return false;
            }
            CGPoint btn_pt = pt;
            if (ev.x == 0 && ev.y == 0) {
                CGEventRef cur = CGEventCreate(nullptr);
                if (cur == nullptr) {
                    return false;
                }
                btn_pt = CGEventGetLocation(cur);
                CFRelease(cur);
            }
            cg_ev = CGEventCreateMouseEvent(nullptr, cg_type, btn_pt, btn);
            break;
        }
        case InputEventType::kMouseScroll:
            cg_ev = CGEventCreateScrollWheelEvent(
                nullptr,
                kCGScrollEventUnitPixel,
                2,
                static_cast<int32_t>(ev.dy),
                static_cast<int32_t>(ev.dx)
            );
            break;
        case InputEventType::kKeyDown:
        case InputEventType::kKeyUp: {
            const int32_t keycode = hid_usage_to_mac_keycode(ev.code);
            if (keycode < 0) {
                return false;
            }
            cg_ev = CGEventCreateKeyboardEvent(
                nullptr,
                static_cast<CGKeyCode>(keycode),
                ev.type == InputEventType::kKeyDown
            );
            break;
        }
        default:
            return false;
    }
    if (cg_ev == nullptr) {
        return false;
    }
    CGEventPost(kCGHIDEventTap, cg_ev);
    CFRelease(cg_ev);
    return true;
#else
    (void)ev;
    return false;
#endif
}

}  // namespace hive::input
