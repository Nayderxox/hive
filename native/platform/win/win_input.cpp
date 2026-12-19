#include "input_capture.hpp"
#include "hid_keymap.hpp"

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace hive::input {

namespace {

std::string wide_to_utf8(const WCHAR* wide, int wide_len) {
    if (wide == nullptr || wide_len <= 0) {
        return {};
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, wide, wide_len, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, wide_len, out.data(), needed, nullptr, nullptr);
    return out;
}

std::string extract_basename(std::string_view path) {
    const size_t pos = path.find_last_of("\\/");
    if (pos == std::string_view::npos) {
        return std::string(path);
    }
    return std::string(path.substr(pos + 1U));
}

uint64_t current_timestamp_us() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

constexpr wchar_t kRawInputWndClass[] = L"HiveRawInputCaptureWindow";

}  // namespace

GameGuardStatus probe_platform_game_guard() {
    GameGuardStatus st;
    st.platform = "windows";
    st.accessibility_granted = true;
    st.game_guard_suspended = false;
    st.reason = "none";

    HWND fg = GetForegroundWindow();
    if (fg == nullptr) {
        return st;
    }

    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    if (pid != 0) {
        HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (proc != nullptr) {
            WCHAR buf[MAX_PATH]{};
            DWORD len = MAX_PATH;
            if (QueryFullProcessImageNameW(proc, 0, buf, &len) && len > 0) {
                const std::string full = wide_to_utf8(buf, static_cast<int>(len));
                st.foreground_process = extract_basename(full);
            }
            CloseHandle(proc);
        }
    }

    RECT wr{};
    HMONITOR mon = MonitorFromWindow(fg, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    bool covers_monitor = false;
    if (GetWindowRect(fg, &wr) && mon != nullptr && GetMonitorInfoW(mon, &mi)) {
        covers_monitor = (wr.left <= mi.rcMonitor.left
            && wr.top <= mi.rcMonitor.top
            && wr.right >= mi.rcMonitor.right
            && wr.bottom >= mi.rcMonitor.bottom);
    }
    (void)covers_monitor;

    if (is_protected_game_process(st.foreground_process)) {
        st.game_guard_suspended = true;
        st.reason = "protected_game";
    }
    return st;
}

struct PlatformInputCapture::Impl {
    std::atomic<bool> running{false};
    std::atomic<bool> swap_cmd_ctrl{false};
    std::atomic<bool> suppress_local{false};
    std::atomic<uint32_t> edge_dwell_ms{80};
    std::atomic<DWORD> thread_id{0};
    std::atomic<HWND> hwnd{nullptr};
    std::mutex cb_mutex;
    EventCallback callback;
    EdgeCallback edge_callback;
    EscapeCallback escape_callback;
    std::thread worker;
    HHOOK mouse_hook = nullptr;
    HHOOK kbd_hook = nullptr;

    std::mutex coalesce_mutex;
    int32_t pending_dx = 0;
    int32_t pending_dy = 0;
    uint64_t last_move_flush_us = 0;

    std::string active_edge;
    uint64_t edge_enter_us = 0;
    bool edge_fired = false;

    static Impl*& active_hook_instance() {
        static thread_local Impl* instance = nullptr;
        return instance;
    }

    void emit_raw(const InputEvent& ev) {
        std::lock_guard<std::mutex> lock(cb_mutex);
        if (callback) {
            callback(ev);
        }
    }

    void flush_pending_move(uint64_t ts) {
        int32_t dx = 0;
        int32_t dy = 0;
        {
            std::lock_guard<std::mutex> lock(coalesce_mutex);
            if (pending_dx == 0 && pending_dy == 0) {
                return;
            }
            dx = pending_dx;
            dy = pending_dy;
            pending_dx = 0;
            pending_dy = 0;
            last_move_flush_us = ts;
        }
        InputEvent ev;
        ev.type = InputEventType::kMouseMoveRel;
        ev.timestamp_us = ts;
        ev.dx = dx;
        ev.dy = dy;
        emit_raw(ev);
    }

    static constexpr UINT_PTR kEdgeDwellTimerId = 1;
    static constexpr UINT_PTR kCoalesceFlushTimerId = 2;

    void emit(const InputEvent& ev) {
        if (ev.type == InputEventType::kMouseMoveRel) {
            int32_t flush_dx = 0;
            int32_t flush_dy = 0;
            bool flushed_now = false;
            bool should_flush = false;
            {
                std::lock_guard<std::mutex> lock(coalesce_mutex);
                pending_dx += ev.dx;
                pending_dy += ev.dy;
                if (last_move_flush_us == 0 || (ev.timestamp_us - last_move_flush_us) >= 4000ULL) {
                    flush_dx = pending_dx;
                    flush_dy = pending_dy;
                    pending_dx = 0;
                    pending_dy = 0;
                    last_move_flush_us = ev.timestamp_us;
                    flushed_now = true;
                    should_flush = (flush_dx != 0 || flush_dy != 0);
                }
            }
            HWND w = hwnd.load();
            if (flushed_now) {
                if (w != nullptr) {
                    KillTimer(w, kCoalesceFlushTimerId);
                }
                if (should_flush) {
                    InputEvent out = ev;
                    out.dx = flush_dx;
                    out.dy = flush_dy;
                    emit_raw(out);
                }
            } else if (w != nullptr) {
                SetTimer(w, kCoalesceFlushTimerId, 4, nullptr);
            }
            return;
        }
        flush_pending_move(ev.timestamp_us);
        emit_raw(ev);
    }

    void check_screen_edge(uint64_t ts) {
        HWND w = hwnd.load();
        if (suppress_local.load()) {
            active_edge.clear();
            edge_fired = false;
            if (w != nullptr) {
                KillTimer(w, kEdgeDwellTimerId);
            }
            return;
        }
        POINT pt{};
        if (!GetCursorPos(&pt)) {
            return;
        }
        const int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        const int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        const int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        const int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if (vw <= 2 || vh <= 2) {
            return;
        }
        std::string hit;
        double norm = 0.5;
        if (pt.x <= vx + 1) {
            hit = "left";
            norm = static_cast<double>(pt.y - vy) / static_cast<double>(vh - 1);
        } else if (pt.x >= vx + vw - 2) {
            hit = "right";
            norm = static_cast<double>(pt.y - vy) / static_cast<double>(vh - 1);
        } else if (pt.y <= vy + 1) {
            hit = "top";
            norm = static_cast<double>(pt.x - vx) / static_cast<double>(vw - 1);
        } else if (pt.y >= vy + vh - 2) {
            hit = "bottom";
            norm = static_cast<double>(pt.x - vx) / static_cast<double>(vw - 1);
        }
        if (hit.empty()) {
            active_edge.clear();
            edge_fired = false;
            if (w != nullptr) {
                KillTimer(w, kEdgeDwellTimerId);
            }
            return;
        }
        if (hit != active_edge) {
            active_edge = hit;
            edge_enter_us = ts;
            edge_fired = false;
            if (w != nullptr) {
                SetTimer(w, kEdgeDwellTimerId, 20, nullptr);
            }
            return;
        }
        const uint64_t dwell_us = static_cast<uint64_t>(edge_dwell_ms.load()) * 1000ULL;
        if (!edge_fired && (ts - edge_enter_us) >= dwell_us) {
            edge_fired = true;
            if (w != nullptr) {
                KillTimer(w, kEdgeDwellTimerId);
            }
            EdgeCallback cb;
            {
                std::lock_guard<std::mutex> lock(cb_mutex);
                cb = edge_callback;
            }
            if (cb) {
                cb(hit, norm);
            }
        }
    }

    void trigger_escape() {
        suppress_local.store(false);
        EscapeCallback cb;
        {
            std::lock_guard<std::mutex> lock(cb_mutex);
            cb = escape_callback;
        }
        if (cb) {
            cb();
        }
    }

    static LRESULT CALLBACK low_level_mouse_proc(int nCode, WPARAM wp, LPARAM lp) {
        Impl* self = active_hook_instance();
        if (nCode >= 0 && self != nullptr && self->suppress_local.load()) {
            const auto* ms = reinterpret_cast<const MSLLHOOKSTRUCT*>(lp);
            if (ms != nullptr && (ms->flags & LLMHF_INJECTED) == 0) {
                (void)wp;
                return 1;
            }
        }
        return CallNextHookEx(nullptr, nCode, wp, lp);
    }

    static LRESULT CALLBACK low_level_kbd_proc(int nCode, WPARAM wp, LPARAM lp) {
        Impl* self = active_hook_instance();
        if (nCode >= 0 && self != nullptr && self->suppress_local.load()) {
            const auto* ks = reinterpret_cast<const KBDLLHOOKSTRUCT*>(lp);
            if (ks != nullptr && (ks->flags & LLKHF_INJECTED) == 0) {
                const bool is_down = (wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN);
                if (is_down && ks->vkCode == VK_ESCAPE) {
                    const bool ctrl = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
                    const bool alt = (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;
                    const bool shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
                    if (ctrl && alt && shift) {
                        self->trigger_escape();
                        return 1;
                    }
                }
                return 1;
            }
        }
        return CallNextHookEx(nullptr, nCode, wp, lp);
    }

    void handle_raw_input(HRAWINPUT raw_handle) {
        UINT size = 0;
        if (GetRawInputData(raw_handle, RID_INPUT, nullptr, &size, sizeof(RAWINPUTHEADER)) != 0 || size == 0) {
            return;
        }
        std::vector<BYTE> buffer(size);
        if (GetRawInputData(raw_handle, RID_INPUT, buffer.data(), &size, sizeof(RAWINPUTHEADER)) != size) {
            return;
        }
        const auto* raw = reinterpret_cast<const RAWINPUT*>(buffer.data());
        const uint64_t ts = current_timestamp_us();

        if (raw->header.dwType == RIM_TYPEMOUSE) {
            const RAWMOUSE& m = raw->data.mouse;
            if ((m.usFlags & MOUSE_MOVE_ABSOLUTE) == 0 && (m.lLastX != 0 || m.lLastY != 0)) {
                InputEvent ev;
                ev.type = InputEventType::kMouseMoveRel;
                ev.timestamp_us = ts;
                ev.dx = static_cast<int32_t>(m.lLastX);
                ev.dy = static_cast<int32_t>(m.lLastY);
                emit(ev);
                check_screen_edge(ts);
            }
            struct BtnPair {
                USHORT down_flag;
                USHORT up_flag;
                uint32_t code;
            };
            static constexpr BtnPair kButtons[] = {
                {RI_MOUSE_LEFT_BUTTON_DOWN, RI_MOUSE_LEFT_BUTTON_UP, 1U},
                {RI_MOUSE_RIGHT_BUTTON_DOWN, RI_MOUSE_RIGHT_BUTTON_UP, 2U},
                {RI_MOUSE_MIDDLE_BUTTON_DOWN, RI_MOUSE_MIDDLE_BUTTON_UP, 3U},
            };
            for (const auto& b : kButtons) {
                if ((m.usButtonFlags & b.down_flag) != 0) {
                    InputEvent ev;
                    ev.type = InputEventType::kMouseButtonDown;
                    ev.timestamp_us = ts;
                    ev.code = b.code;
                    emit(ev);
                }
                if ((m.usButtonFlags & b.up_flag) != 0) {
                    InputEvent ev;
                    ev.type = InputEventType::kMouseButtonUp;
                    ev.timestamp_us = ts;
                    ev.code = b.code;
                    emit(ev);
                }
            }
            if ((m.usButtonFlags & RI_MOUSE_WHEEL) != 0) {
                InputEvent ev;
                ev.type = InputEventType::kMouseScroll;
                ev.timestamp_us = ts;
                ev.dy = static_cast<int32_t>(static_cast<SHORT>(m.usButtonData));
                emit(ev);
            }
        } else if (raw->header.dwType == RIM_TYPEKEYBOARD) {
            const RAWKEYBOARD& k = raw->data.keyboard;
            uint16_t vk = static_cast<uint16_t>(k.VKey);
            const bool is_e0 = (k.Flags & RI_KEY_E0) != 0;
            if (vk == VK_CONTROL) {
                vk = is_e0 ? static_cast<uint16_t>(VK_RCONTROL) : static_cast<uint16_t>(VK_LCONTROL);
            } else if (vk == VK_MENU) {
                vk = is_e0 ? static_cast<uint16_t>(VK_RMENU) : static_cast<uint16_t>(VK_LMENU);
            } else if (vk == VK_SHIFT) {
                vk = (k.MakeCode == 0x36U) ? static_cast<uint16_t>(VK_RSHIFT) : static_cast<uint16_t>(VK_LSHIFT);
            }
            const uint32_t mapped = win_vk_to_hid_usage(vk);
            if (mapped == 0U) {
                return;
            }
            const uint32_t usage = maybe_swap_cmd_ctrl(mapped, swap_cmd_ctrl.load());
            const bool is_up = (k.Flags & RI_KEY_BREAK) != 0;
            InputEvent ev;
            ev.type = is_up ? InputEventType::kKeyUp : InputEventType::kKeyDown;
            ev.timestamp_us = ts;
            ev.code = usage;
            emit(ev);
        }
    }

    static LRESULT CALLBACK wnd_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_CREATE) {
            const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lp);
            SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return 0;
        }
        auto* self = reinterpret_cast<Impl*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
        if (msg == WM_INPUT && self != nullptr) {
            self->handle_raw_input(reinterpret_cast<HRAWINPUT>(lp));
            return 0;
        }
        if (msg == WM_TIMER && self != nullptr) {
            const uint64_t ts = current_timestamp_us();
            if (wp == kEdgeDwellTimerId) {
                self->check_screen_edge(ts);
                return 0;
            }
            if (wp == kCoalesceFlushTimerId) {
                self->flush_pending_move(ts);
                KillTimer(wnd, kCoalesceFlushTimerId);
                return 0;
            }
        }
        if (msg == WM_CLOSE) {
            DestroyWindow(wnd);
            return 0;
        }
        if (msg == WM_DESTROY) {
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(wnd, msg, wp, lp);
    }
};

PlatformInputCapture::PlatformInputCapture() : impl_(std::make_unique<Impl>()) {}

PlatformInputCapture::~PlatformInputCapture() {
    stop();
}

bool PlatformInputCapture::start(bool swap_cmd_ctrl, EventCallback cb) {
    stop();
    impl_->swap_cmd_ctrl.store(swap_cmd_ctrl);
    {
        std::lock_guard<std::mutex> lock(impl_->cb_mutex);
        impl_->callback = std::move(cb);
    }

    std::atomic<bool> init_done{false};
    std::atomic<bool> init_ok{false};

    impl_->worker = std::thread([this, &init_done, &init_ok]() {
        HINSTANCE hinst = GetModuleHandleW(nullptr);
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &Impl::wnd_proc;
        wc.hInstance = hinst;
        wc.lpszClassName = kRawInputWndClass;
        RegisterClassExW(&wc);

        HWND wnd = CreateWindowExW(
            0,
            kRawInputWndClass,
            L"",
            0,
            0, 0, 0, 0,
            HWND_MESSAGE,
            nullptr,
            hinst,
            impl_.get()
        );
        if (wnd == nullptr) {
            init_ok.store(false);
            init_done.store(true);
            return;
        }

        RAWINPUTDEVICE devices[2]{};
        devices[0].usUsagePage = 0x01;
        devices[0].usUsage = 0x02;  // Mouse
        devices[0].dwFlags = RIDEV_INPUTSINK;
        devices[0].hwndTarget = wnd;

        devices[1].usUsagePage = 0x01;
        devices[1].usUsage = 0x06;  // Keyboard
        devices[1].dwFlags = RIDEV_INPUTSINK;
        devices[1].hwndTarget = wnd;

        if (!RegisterRawInputDevices(devices, 2, sizeof(RAWINPUTDEVICE))) {
            DestroyWindow(wnd);
            init_ok.store(false);
            init_done.store(true);
            return;
        }

        impl_->hwnd.store(wnd);
        impl_->thread_id.store(GetCurrentThreadId());
        Impl::active_hook_instance() = impl_.get();
        impl_->mouse_hook = SetWindowsHookExW(WH_MOUSE_LL, &Impl::low_level_mouse_proc, hinst, 0);
        impl_->kbd_hook = SetWindowsHookExW(WH_KEYBOARD_LL, &Impl::low_level_kbd_proc, hinst, 0);
        impl_->running.store(true);
        init_ok.store(true);
        init_done.store(true);

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if (impl_->mouse_hook != nullptr) {
            UnhookWindowsHookEx(impl_->mouse_hook);
            impl_->mouse_hook = nullptr;
        }
        if (impl_->kbd_hook != nullptr) {
            UnhookWindowsHookEx(impl_->kbd_hook);
            impl_->kbd_hook = nullptr;
        }
        Impl::active_hook_instance() = nullptr;

        RAWINPUTDEVICE remove_devices[2]{};
        remove_devices[0].usUsagePage = 0x01;
        remove_devices[0].usUsage = 0x02;
        remove_devices[0].dwFlags = RIDEV_REMOVE;
        remove_devices[1].usUsagePage = 0x01;
        remove_devices[1].usUsage = 0x06;
        remove_devices[1].dwFlags = RIDEV_REMOVE;
        RegisterRawInputDevices(remove_devices, 2, sizeof(RAWINPUTDEVICE));

        impl_->hwnd.store(nullptr);
        impl_->thread_id.store(0);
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
    if (impl_->running.load()) {
        HWND wnd = impl_->hwnd.load();
        if (wnd != nullptr) {
            PostMessageW(wnd, WM_CLOSE, 0, 0);
        } else {
            const DWORD tid = impl_->thread_id.load();
            if (tid != 0) {
                PostThreadMessageW(tid, WM_QUIT, 0, 0);
            }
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

void PlatformInputCapture::set_suppress_local(bool suppress) {
    impl_->suppress_local.store(suppress);
}

void PlatformInputCapture::set_edge_dwell_ms(uint32_t dwell_ms) {
    impl_->edge_dwell_ms.store(dwell_ms > 0 ? dwell_ms : 80U);
}

void PlatformInputCapture::set_edge_callback(EdgeCallback cb) {
    std::lock_guard<std::mutex> lock(impl_->cb_mutex);
    impl_->edge_callback = std::move(cb);
}

void PlatformInputCapture::set_escape_callback(EscapeCallback cb) {
    std::lock_guard<std::mutex> lock(impl_->cb_mutex);
    impl_->escape_callback = std::move(cb);
}

}  // namespace hive::input
