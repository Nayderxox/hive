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
    std::atomic<DWORD> thread_id{0};
    std::atomic<HWND> hwnd{nullptr};
    std::mutex cb_mutex;
    EventCallback callback;
    std::thread worker;

    void emit(const InputEvent& ev) {
        std::lock_guard<std::mutex> lock(cb_mutex);
        if (callback) {
            callback(ev);
        }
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
        impl_->running.store(true);
        init_ok.store(true);
        init_done.store(true);

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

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

}  // namespace hive::input
