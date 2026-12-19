#include "input_sink.hpp"
#include "hid_keymap.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <CoreGraphics/CoreGraphics.h>
#endif

namespace hive::input {

namespace {

constexpr uint16_t kModLCtrl = 0x0001U;
constexpr uint16_t kModRCtrl = 0x0002U;
constexpr uint16_t kModLShift = 0x0004U;
constexpr uint16_t kModRShift = 0x0008U;
constexpr uint16_t kModLAlt = 0x0010U;
constexpr uint16_t kModRAlt = 0x0020U;
constexpr uint16_t kModLCmd = 0x0040U;
constexpr uint16_t kModRCmd = 0x0080U;

uint16_t hid_modifier_bit(uint32_t usage) {
    switch (usage) {
        case 0xE0U: return kModLCtrl;
        case 0xE4U: return kModRCtrl;
        case 0xE1U: return kModLShift;
        case 0xE5U: return kModRShift;
        case 0xE2U: return kModLAlt;
        case 0xE6U: return kModRAlt;
        case 0xE3U: return kModLCmd;
        case 0xE7U: return kModRCmd;
        default: return 0U;
    }
}

#if defined(__APPLE__)
CGEventFlags compute_cg_flags(uint16_t mask) {
    uint64_t flags = 0;
    if ((mask & (kModLCtrl | kModRCtrl)) != 0U) {
        flags |= static_cast<uint64_t>(kCGEventFlagMaskControl);
    }
    if ((mask & (kModLShift | kModRShift)) != 0U) {
        flags |= static_cast<uint64_t>(kCGEventFlagMaskShift);
    }
    if ((mask & (kModLAlt | kModRAlt)) != 0U) {
        flags |= static_cast<uint64_t>(kCGEventFlagMaskAlternate);
    }
    if ((mask & (kModLCmd | kModRCmd)) != 0U) {
        flags |= static_cast<uint64_t>(kCGEventFlagMaskCommand);
    }
    return static_cast<CGEventFlags>(flags);
}
#endif

}  // namespace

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
    if (mode != InputMode::kSink) {
        held_buttons_mask_ = 0;
        modifier_mask_ = 0;
        cursor_initialized_ = false;
        active_edge_.clear();
        edge_fired_ = false;
    }
}

void InputSink::set_game_guard(bool suspended, std::string reason) {
    stats_.game_guard_suspended = suspended;
    stats_.game_guard_reason = reason.empty() ? std::string("none") : std::move(reason);
}

void InputSink::set_edge_callback(EdgeCallback cb) {
    edge_callback_ = std::move(cb);
}

void InputSink::set_edge_dwell_ms(uint32_t dwell_ms) {
    edge_dwell_ms_ = dwell_ms;
}

void InputSink::set_virtual_bounds(int32_t x, int32_t y, int32_t width, int32_t height) {
    override_vx_ = x;
    override_vy_ = y;
    override_vw_ = width;
    override_vh_ = height;
    cursor_initialized_ = false;
    active_edge_.clear();
    edge_fired_ = false;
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
        update_input_state(ev);
        check_return_edge(ev);
        stats_.last_event = ev;
        ++stats_.events_injected;
        return true;
    }
    if (!platform_inject(ev)) {
        ++stats_.events_dropped;
        return false;
    }
    update_input_state(ev);
    check_return_edge(ev);
    stats_.last_event = ev;
    ++stats_.events_injected;
    return true;
}

void InputSink::check_return_edge(const InputEvent& ev) {
    if (ev.type != InputEventType::kMouseMoveAbs && ev.type != InputEventType::kMouseMoveRel) {
        return;
    }
    int32_t vx = override_vx_;
    int32_t vy = override_vy_;
    int32_t vw = override_vw_;
    int32_t vh = override_vh_;
    if (vw <= 0 || vh <= 0) {
#if defined(_WIN32)
        vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
#elif defined(__APPLE__)
        uint32_t display_count = 0;
        CGDirectDisplayID displays[16]{};
        CGRect bounds = CGDisplayBounds(CGMainDisplayID());
        if (CGGetOnlineDisplayList(16, displays, &display_count) == kCGErrorSuccess && display_count > 0) {
            bounds = CGDisplayBounds(displays[0]);
            for (uint32_t i = 1; i < display_count; ++i) {
                bounds = CGRectUnion(bounds, CGDisplayBounds(displays[i]));
            }
        }
        vx = static_cast<int32_t>(bounds.origin.x);
        vy = static_cast<int32_t>(bounds.origin.y);
        vw = static_cast<int32_t>(bounds.size.width);
        vh = static_cast<int32_t>(bounds.size.height);
#else
        vw = 1920;
        vh = 1080;
#endif
    }
    if (vw <= 2 || vh <= 2) {
        return;
    }
    if (!cursor_initialized_) {
        cursor_x_ = vx + vw / 2;
        cursor_y_ = vy + vh / 2;
        cursor_initialized_ = true;
    }
    if (ev.type == InputEventType::kMouseMoveAbs) {
        const int32_t cx = std::clamp(ev.x, 0, 65535);
        const int32_t cy = std::clamp(ev.y, 0, 65535);
        cursor_x_ = vx + static_cast<int32_t>((static_cast<int64_t>(cx) * (vw - 1)) / 65535LL);
        cursor_y_ = vy + static_cast<int32_t>((static_cast<int64_t>(cy) * (vh - 1)) / 65535LL);
    } else {
        cursor_x_ = std::clamp(cursor_x_ + ev.dx, vx, vx + vw - 1);
        cursor_y_ = std::clamp(cursor_y_ + ev.dy, vy, vy + vh - 1);
    }

    std::string hit;
    double norm = 0.5;
    if (cursor_x_ <= vx + 1) {
        hit = "left";
        norm = static_cast<double>(cursor_y_ - vy) / static_cast<double>(vh - 1);
    } else if (cursor_x_ >= vx + vw - 2) {
        hit = "right";
        norm = static_cast<double>(cursor_y_ - vy) / static_cast<double>(vh - 1);
    } else if (cursor_y_ <= vy + 1) {
        hit = "top";
        norm = static_cast<double>(cursor_x_ - vx) / static_cast<double>(vw - 1);
    } else if (cursor_y_ >= vy + vh - 2) {
        hit = "bottom";
        norm = static_cast<double>(cursor_x_ - vx) / static_cast<double>(vw - 1);
    }

    if (hit.empty()) {
        active_edge_.clear();
        edge_fired_ = false;
        return;
    }
    uint64_t ts = ev.timestamp_us;
    if (ts == 0ULL) {
        ts = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }
    if (hit != active_edge_) {
        active_edge_ = hit;
        edge_enter_us_ = ts;
        edge_fired_ = false;
        if (edge_dwell_ms_ == 0U) {
            edge_fired_ = true;
            if (edge_callback_) {
                edge_callback_(hit, norm);
            }
        }
        return;
    }
    const uint64_t dwell_us = static_cast<uint64_t>(edge_dwell_ms_) * 1000ULL;
    if (!edge_fired_ && (ts - edge_enter_us_) >= dwell_us) {
        edge_fired_ = true;
        if (edge_callback_) {
            edge_callback_(hit, norm);
        }
    }
}

void InputSink::update_input_state(const InputEvent& ev) {
    if (ev.type == InputEventType::kMouseButtonDown && ev.code >= 1U && ev.code <= 3U) {
        held_buttons_mask_ |= (1U << (ev.code - 1U));
    } else if (ev.type == InputEventType::kMouseButtonUp && ev.code >= 1U && ev.code <= 3U) {
        held_buttons_mask_ &= ~(1U << (ev.code - 1U));
    } else if (ev.type == InputEventType::kKeyDown) {
        modifier_mask_ |= hid_modifier_bit(ev.code);
    } else if (ev.type == InputEventType::kKeyUp) {
        modifier_mask_ &= static_cast<uint16_t>(~hid_modifier_bit(ev.code));
    }
}

InputStats InputSink::stats() const {
    return stats_;
}

bool InputSink::platform_inject(const InputEvent& ev) {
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
    auto active_move_type = [this](CGMouseButton& out_btn) -> CGEventType {
        if ((held_buttons_mask_ & 1U) != 0U) {
            out_btn = kCGMouseButtonLeft;
            return kCGEventLeftMouseDragged;
        }
        if ((held_buttons_mask_ & 2U) != 0U) {
            out_btn = kCGMouseButtonRight;
            return kCGEventRightMouseDragged;
        }
        if ((held_buttons_mask_ & 4U) != 0U) {
            out_btn = kCGMouseButtonCenter;
            return kCGEventOtherMouseDragged;
        }
        out_btn = kCGMouseButtonLeft;
        return kCGEventMouseMoved;
    };
    switch (ev.type) {
        case InputEventType::kMouseMoveAbs: {
            CGMouseButton move_btn = kCGMouseButtonLeft;
            const CGEventType move_type = active_move_type(move_btn);
            cg_ev = CGEventCreateMouseEvent(nullptr, move_type, pt, move_btn);
            break;
        }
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
            CGMouseButton move_btn = kCGMouseButtonLeft;
            const CGEventType move_type = active_move_type(move_btn);
            cg_ev = CGEventCreateMouseEvent(nullptr, move_type, next_pt, move_btn);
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
        case InputEventType::kMouseScroll: {
            const bool is_detent = (std::abs(ev.dy) >= 120 || std::abs(ev.dx) >= 120);
            if (is_detent) {
                const int32_t lines_y = (ev.dy == 0) ? 0 : (ev.dy > 0 ? std::max(1, ev.dy / 40) : std::min(-1, ev.dy / 40));
                const int32_t lines_x = (ev.dx == 0) ? 0 : (ev.dx > 0 ? std::max(1, ev.dx / 40) : std::min(-1, ev.dx / 40));
                cg_ev = CGEventCreateScrollWheelEvent(
                    nullptr,
                    kCGScrollEventUnitLine,
                    2,
                    lines_y,
                    lines_x
                );
            } else {
                cg_ev = CGEventCreateScrollWheelEvent(
                    nullptr,
                    kCGScrollEventUnitPixel,
                    2,
                    static_cast<int32_t>(ev.dy),
                    static_cast<int32_t>(ev.dx)
                );
            }
            break;
        }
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
    uint16_t eff_mask = modifier_mask_;
    const uint16_t mod_bit = (ev.type == InputEventType::kKeyDown || ev.type == InputEventType::kKeyUp)
        ? hid_modifier_bit(ev.code)
        : 0U;
    if (ev.type == InputEventType::kKeyDown) {
        eff_mask |= mod_bit;
    } else if (ev.type == InputEventType::kKeyUp) {
        eff_mask &= static_cast<uint16_t>(~mod_bit);
    }
    CGEventSetFlags(cg_ev, compute_cg_flags(eff_mask));
    CGEventPost(kCGHIDEventTap, cg_ev);
    CFRelease(cg_ev);
    return true;
#else
    (void)ev;
    return false;
#endif
}

}  // namespace hive::input
