#include "platform_tiler.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dwmapi.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace hive::layout::detail {

namespace {

constexpr wchar_t kBorderWndClass[] = L"HiveActiveBorderOverlay";

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

bool is_trackable_win_window(HWND hwnd) {
    if (hwnd == nullptr || !IsWindow(hwnd) || !IsWindowVisible(hwnd) || IsIconic(hwnd)) {
        return false;
    }
    const LONG_PTR ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if ((ex & WS_EX_TOOLWINDOW) != 0) {
        return false;
    }
    if (GetWindowTextLengthW(hwnd) <= 0) {
        return false;
    }
    DWORD cloaked = 0;
    if (SUCCEEDED(DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked != 0) {
        return false;
    }
    return true;
}

TilerWindowEvent build_win_event(HWND hwnd, const char* op) {
    TilerWindowEvent ev;
    ev.op = op;
    const uint64_t handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hwnd));
    ev.native_handle = handle;
    ev.window_id = "win-" + std::to_string(handle);
    if (IsWindow(hwnd)) {
        wchar_t title_buf[256]{};
        const int tlen = GetWindowTextW(hwnd, title_buf, 256);
        if (tlen > 0) {
            ev.title = wide_to_utf8(std::wstring(title_buf, static_cast<size_t>(tlen)));
        }
        wchar_t cls_buf[128]{};
        const int clen = GetClassNameW(hwnd, cls_buf, 128);
        if (clen > 0) {
            ev.app_class = wide_to_utf8(std::wstring(cls_buf, static_cast<size_t>(clen)));
        }
        RECT rc{};
        if (GetWindowRect(hwnd, &rc)) {
            ev.x = rc.left;
            ev.y = rc.top;
            ev.width = rc.right - rc.left;
            ev.height = rc.bottom - rc.top;
        }
    }
    return ev;
}

bool parse_win_hotkey(const KeyBind& bind, UINT& out_mods, UINT& out_vk) {
    out_mods = MOD_NOREPEAT;
    std::string mods_lower;
    for (char ch : bind.mods) {
        mods_lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    if (mods_lower.find("super") != std::string::npos || mods_lower.find("win") != std::string::npos) {
        out_mods |= MOD_WIN;
    }
    if (mods_lower.find("alt") != std::string::npos) {
        out_mods |= MOD_ALT;
    }
    if (mods_lower.find("ctrl") != std::string::npos || mods_lower.find("control") != std::string::npos) {
        out_mods |= MOD_CONTROL;
    }
    if (mods_lower.find("shift") != std::string::npos) {
        out_mods |= MOD_SHIFT;
    }
    std::string key_lower;
    for (char ch : bind.key) {
        key_lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    if (key_lower.size() == 1U) {
        const char c = key_lower[0];
        if (c >= 'a' && c <= 'z') {
            out_vk = static_cast<UINT>('A' + (c - 'a'));
            return true;
        }
        if (c >= '0' && c <= '9') {
            out_vk = static_cast<UINT>('0' + (c - '0'));
            return true;
        }
    }
    if (key_lower == "return" || key_lower == "enter") { out_vk = VK_RETURN; return true; }
    if (key_lower == "space") { out_vk = VK_SPACE; return true; }
    if (key_lower == "tab") { out_vk = VK_TAB; return true; }
    if (key_lower == "escape" || key_lower == "esc") { out_vk = VK_ESCAPE; return true; }
    if (key_lower == "left") { out_vk = VK_LEFT; return true; }
    if (key_lower == "right") { out_vk = VK_RIGHT; return true; }
    if (key_lower == "up") { out_vk = VK_UP; return true; }
    if (key_lower == "down") { out_vk = VK_DOWN; return true; }
    return false;
}

Rect compute_dwm_compensated_rect(HWND hwnd, const Rect& target) {
    RECT wr{};
    RECT ext{};
    if (!GetWindowRect(hwnd, &wr)) {
        return target;
    }
    if (FAILED(DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &ext, sizeof(ext)))) {
        return target;
    }
    const int32_t left_pad = ext.left - wr.left;
    const int32_t top_pad = ext.top - wr.top;
    const int32_t right_pad = wr.right - ext.right;
    const int32_t bottom_pad = wr.bottom - ext.bottom;
    Rect out = target;
    out.x -= left_pad;
    out.y -= top_pad;
    out.width += (left_pad + right_pad);
    out.height += (top_pad + bottom_pad);
    return out;
}

class WinPlatformTiler final : public PlatformTilerBackend {
public:
    ~WinPlatformTiler() override {
        unhide_all_windows();
        stop_overlay_and_hooks();
    }

    TilerCapabilities probe_capabilities() const override {
        TilerCapabilities caps{};
        caps.platform = "windows";
        caps.backend = "windows-deferwindowpos-dwm";
        caps.sip_safe = true;
        caps.snap_native_windows = true;
        caps.instant_virtual_workspaces = true;
        caps.supports_active_border_overlay = true;
        caps.accessibility_trusted = true;
        caps.notes = "Batched BeginDeferWindowPos + DWM shadow compensation + SW_RESTORE + WS_EX_LAYERED border overlay";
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

        if (plan.placements.empty()) {
            hide_border_overlay();
            return true;
        }

        ensure_overlay_thread_started();

        // Restore maximized windows before tiling; skip minimized windows.
        for (const auto& p : plan.placements) {
            if (p.is_proxy || p.native_handle == 0ULL) {
                continue;
            }
            HWND hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(p.native_handle));
            if (!IsWindow(hwnd) || IsIconic(hwnd)) {
                continue;
            }
            if (p.visible && !p.floating && IsZoomed(hwnd)) {
                ShowWindow(hwnd, SW_RESTORE);
            }
        }

        HDWP hdwp = BeginDeferWindowPos(static_cast<int>(plan.placements.size()));
        if (hdwp == nullptr) {
            out_err = "BeginDeferWindowPos failed";
            return false;
        }

        bool has_focused = false;
        Rect focused_rect{};
        HWND focused_hwnd = nullptr;

        for (const auto& p : plan.placements) {
            if (p.is_proxy || p.native_handle == 0ULL) {
                ++out_applied_count;
                continue;
            }
            HWND hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(p.native_handle));
            if (!IsWindow(hwnd) || IsIconic(hwnd)) {
                continue;
            }
            const Rect snapped = compute_dwm_compensated_rect(hwnd, p.target_rect);
            const UINT flags = SWP_NOZORDER | SWP_NOACTIVATE | (p.visible ? SWP_SHOWWINDOW : SWP_HIDEWINDOW);
            HDWP next = DeferWindowPos(
                hdwp,
                hwnd,
                nullptr,
                static_cast<int>(snapped.x),
                static_cast<int>(snapped.y),
                static_cast<int>(std::max<int32_t>(1, snapped.width)),
                static_cast<int>(std::max<int32_t>(1, snapped.height)),
                flags
            );
            if (next == nullptr) {
                out_err = "DeferWindowPos failed";
                return false;
            }
            hdwp = next;
            track_visibility(hwnd, p.visible);
            if (p.visible && p.focused) {
                has_focused = true;
                focused_rect = p.target_rect;
                focused_hwnd = hwnd;
            }
            ++out_applied_count;
        }

        if (!EndDeferWindowPos(hdwp)) {
            out_err = "EndDeferWindowPos failed";
            return false;
        }

        if (has_focused && focused_hwnd != nullptr && IsWindow(focused_hwnd)) {
            SetForegroundWindow(focused_hwnd);
            update_border_overlay(focused_rect, plan.active_border);
        } else {
            hide_border_overlay();
        }
        return true;
    }

    void start_observer(const std::vector<KeyBind>& binds, bool dry_run) override {
        if (dry_run) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            configured_binds_ = binds;
        }
        ensure_overlay_thread_started();
        EnumWindows([](HWND hwnd, LPARAM /*lp*/) -> BOOL {
            if (is_trackable_win_window(hwnd)) {
                emit_tiler_window_event(build_win_event(hwnd, "show"));
            }
            return TRUE;
        }, 0);
        const DWORD tid = overlay_thread_id_.load();
        if (tid != 0) {
            PostThreadMessageW(tid, WM_APP + 2, 0, 0);
        }
    }

    void stop_observer() override {
        stop_overlay_and_hooks();
    }

private:
    std::mutex state_mutex_;
    std::vector<HWND> hidden_windows_;
    std::vector<KeyBind> configured_binds_;
    std::unordered_map<int, KeyBind> registered_hotkeys_;
    std::atomic<uint32_t> border_color_rgba_{0x3B82F6E6U};
    std::atomic<int32_t> border_size_{2};
    std::atomic<bool> overlay_running_{false};
    std::atomic<DWORD> overlay_thread_id_{0};
    std::atomic<HWND> overlay_hwnd_{nullptr};
    std::thread overlay_thread_;

    static WinPlatformTiler*& active_tiler_instance() {
        static WinPlatformTiler* inst = nullptr;
        return inst;
    }

    static void CALLBACK win_event_proc(
        HWINEVENTHOOK /*hook*/,
        DWORD event,
        HWND hwnd,
        LONG id_object,
        LONG id_child,
        DWORD /*ev_thread*/,
        DWORD /*ev_time*/
    ) {
        if (id_object != OBJID_WINDOW || id_child != CHILDID_SELF || hwnd == nullptr) {
            return;
        }
        if (event == EVENT_OBJECT_SHOW) {
            if (is_trackable_win_window(hwnd)) {
                emit_tiler_window_event(build_win_event(hwnd, "show"));
            }
        } else if (event == EVENT_OBJECT_DESTROY) {
            TilerWindowEvent ev;
            ev.op = "destroy";
            ev.native_handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hwnd));
            ev.window_id = "win-" + std::to_string(ev.native_handle);
            emit_tiler_window_event(ev);
        } else if (event == EVENT_SYSTEM_FOREGROUND) {
            if (is_trackable_win_window(hwnd)) {
                emit_tiler_window_event(build_win_event(hwnd, "focus"));
            }
        } else if (event == EVENT_SYSTEM_MOVESIZESTART) {
            if (is_trackable_win_window(hwnd)) {
                emit_tiler_window_event(build_win_event(hwnd, "movesize_start"));
            }
        } else if (event == EVENT_SYSTEM_MOVESIZEEND) {
            if (is_trackable_win_window(hwnd)) {
                emit_tiler_window_event(build_win_event(hwnd, "movesize_end"));
                POINT pt{};
                if (GetCursorPos(&pt)) {
                    const int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
                    const int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
                    const int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
                    const int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
                    if (vw > 2 && vh > 2) {
                        std::string edge;
                        double norm = 0.5;
                        if (pt.x <= vx + 2) {
                            edge = "left";
                            norm = static_cast<double>(pt.y - vy) / static_cast<double>(vh - 1);
                        } else if (pt.x >= vx + vw - 3) {
                            edge = "right";
                            norm = static_cast<double>(pt.y - vy) / static_cast<double>(vh - 1);
                        } else if (pt.y <= vy + 2) {
                            edge = "top";
                            norm = static_cast<double>(pt.x - vx) / static_cast<double>(vw - 1);
                        } else if (pt.y >= vy + vh - 3) {
                            edge = "bottom";
                            norm = static_cast<double>(pt.x - vx) / static_cast<double>(vw - 1);
                        }
                        if (!edge.empty()) {
                            TilerDragEdgeEvent dev;
                            dev.native_handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hwnd));
                            dev.window_id = "win-" + std::to_string(dev.native_handle);
                            dev.edge = edge;
                            dev.normalized_pos = norm;
                            emit_tiler_drag_edge_event(dev);
                        }
                    }
                }
            }
        }
    }

    void track_visibility(HWND hwnd, bool visible) {
        std::lock_guard<std::mutex> lock(state_mutex_);
        auto it = std::find(hidden_windows_.begin(), hidden_windows_.end(), hwnd);
        if (!visible) {
            if (it == hidden_windows_.end()) {
                hidden_windows_.push_back(hwnd);
            }
        } else if (it != hidden_windows_.end()) {
            hidden_windows_.erase(it);
        }
    }

    void unhide_all_windows() {
        std::vector<HWND> to_restore;
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            to_restore.swap(hidden_windows_);
        }
        for (HWND hwnd : to_restore) {
            if (IsWindow(hwnd)) {
                ShowWindow(hwnd, SW_SHOWNA);
            }
        }
    }

    static LRESULT CALLBACK border_wnd_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_PAINT) {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(wnd, &ps);
            RECT rc{};
            GetClientRect(wnd, &rc);
            uint32_t rgba = 0x3B82F6E6U;
            if (auto* self = active_tiler_instance()) {
                rgba = self->border_color_rgba_.load();
            }
            const BYTE r = static_cast<BYTE>((rgba >> 24U) & 0xFFU);
            const BYTE g = static_cast<BYTE>((rgba >> 16U) & 0xFFU);
            const BYTE b = static_cast<BYTE>((rgba >> 8U) & 0xFFU);
            HBRUSH brush = CreateSolidBrush(RGB(r, g, b));
            FillRect(hdc, &rc, brush);
            DeleteObject(brush);
            EndPaint(wnd, &ps);
            return 0;
        }
        if (msg == WM_HOTKEY) {
            if (auto* self = active_tiler_instance()) {
                std::lock_guard<std::mutex> lock(self->state_mutex_);
                auto it = self->registered_hotkeys_.find(static_cast<int>(wp));
                if (it != self->registered_hotkeys_.end()) {
                    emit_tiler_hotkey_event({it->second.dispatcher, it->second.arg});
                }
            }
            return 0;
        }
        if (msg == WM_DESTROY) {
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(wnd, msg, wp, lp);
    }

    void register_configured_hotkeys(HWND wnd) {
        std::lock_guard<std::mutex> lock(state_mutex_);
        for (const auto& kv : registered_hotkeys_) {
            UnregisterHotKey(wnd, kv.first);
        }
        registered_hotkeys_.clear();
        int next_id = 1;
        for (const auto& bind : configured_binds_) {
            UINT mods = 0;
            UINT vk = 0;
            if (parse_win_hotkey(bind, mods, vk)) {
                if (RegisterHotKey(wnd, next_id, mods, vk)) {
                    registered_hotkeys_[next_id] = bind;
                    ++next_id;
                }
            }
        }
    }

    void ensure_overlay_thread_started() {
        if (overlay_running_.load()) {
            return;
        }
        std::atomic<bool> ready{false};
        overlay_thread_ = std::thread([this, &ready]() {
            active_tiler_instance() = this;
            HINSTANCE hinst = GetModuleHandleW(nullptr);
            WNDCLASSEXW wc{};
            wc.cbSize = sizeof(wc);
            wc.lpfnWndProc = &WinPlatformTiler::border_wnd_proc;
            wc.hInstance = hinst;
            wc.lpszClassName = kBorderWndClass;
            RegisterClassExW(&wc);

            const DWORD ex_style = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST
                | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
            HWND wnd = CreateWindowExW(
                ex_style,
                kBorderWndClass,
                L"",
                WS_POPUP,
                0, 0, 100, 100,
                nullptr,
                nullptr,
                hinst,
                nullptr
            );
            if (wnd != nullptr) {
                SetLayeredWindowAttributes(wnd, 0, 220, LWA_ALPHA);
                register_configured_hotkeys(wnd);
            }
            overlay_hwnd_.store(wnd);
            overlay_thread_id_.store(GetCurrentThreadId());
            overlay_running_.store(wnd != nullptr);
            ready.store(true);

            if (wnd == nullptr) {
                return;
            }
            HWINEVENTHOOK hook_sys = SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND,
                EVENT_SYSTEM_MOVESIZEEND,
                nullptr,
                &WinPlatformTiler::win_event_proc,
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
            );
            HWINEVENTHOOK hook_obj = SetWinEventHook(
                EVENT_OBJECT_DESTROY,
                EVENT_OBJECT_SHOW,
                nullptr,
                &WinPlatformTiler::win_event_proc,
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
            );
            MSG msg{};
            while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
                if (msg.message == WM_APP + 2) {
                    register_configured_hotkeys(wnd);
                    continue;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            {
                std::lock_guard<std::mutex> lock(state_mutex_);
                for (const auto& kv : registered_hotkeys_) {
                    UnregisterHotKey(wnd, kv.first);
                }
                registered_hotkeys_.clear();
            }
            if (hook_sys != nullptr) {
                UnhookWinEvent(hook_sys);
            }
            if (hook_obj != nullptr) {
                UnhookWinEvent(hook_obj);
            }
            overlay_hwnd_.store(nullptr);
            overlay_thread_id_.store(0);
            overlay_running_.store(false);
        });
        while (!ready.load()) {
            std::this_thread::yield();
        }
    }

    void update_border_overlay(const Rect& r, const ActiveBorderSpec& border) {
        HWND wnd = overlay_hwnd_.load();
        if (wnd == nullptr || !IsWindow(wnd) || r.width <= 4 || r.height <= 4) {
            return;
        }
        border_color_rgba_.store(border.color_rgba);
        const int thickness = std::max(1, static_cast<int>(border.border_size > 0 ? border.border_size : 2));
        border_size_.store(thickness);
        const BYTE alpha = static_cast<BYTE>(border.color_rgba & 0xFFU);
        SetLayeredWindowAttributes(wnd, 0, alpha > 0 ? alpha : 220, LWA_ALPHA);
        const int w = static_cast<int>(r.width);
        const int h = static_cast<int>(r.height);
        HRGN outer = CreateRectRgn(0, 0, w, h);
        HRGN inner = CreateRectRgn(thickness, thickness, w - thickness, h - thickness);
        CombineRgn(outer, outer, inner, RGN_DIFF);
        DeleteObject(inner);
        SetWindowRgn(wnd, outer, TRUE);
        SetWindowPos(
            wnd,
            HWND_TOPMOST,
            static_cast<int>(r.x),
            static_cast<int>(r.y),
            w,
            h,
            SWP_NOACTIVATE | SWP_SHOWWINDOW
        );
        InvalidateRect(wnd, nullptr, TRUE);
    }

    void hide_border_overlay() {
        HWND wnd = overlay_hwnd_.load();
        if (wnd != nullptr && IsWindow(wnd)) {
            ShowWindow(wnd, SW_HIDE);
        }
    }

    void stop_overlay_and_hooks() {
        HWND wnd = overlay_hwnd_.load();
        if (wnd != nullptr) {
            PostMessageW(wnd, WM_CLOSE, 0, 0);
        } else {
            const DWORD tid = overlay_thread_id_.load();
            if (tid != 0) {
                PostThreadMessageW(tid, WM_QUIT, 0, 0);
            }
        }
        if (overlay_thread_.joinable()) {
            overlay_thread_.join();
        }
    }
};

}  // namespace

std::unique_ptr<PlatformTilerBackend> create_platform_tiler_backend() {
    return std::make_unique<WinPlatformTiler>();
}

}  // namespace hive::layout::detail
