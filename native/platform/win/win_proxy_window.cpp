#include "proxy_window.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dcomp.h>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

namespace hive::proxy::detail {

namespace {

constexpr uint64_t kWinDryRunBaseHandle = 0x57500001ULL;
constexpr uint64_t kWinLiveBaseHandle = 0x57508001ULL;
constexpr wchar_t kProxyWindowClassName[] = L"HiveBorderlessProxyWindow";

using DCompositionCreateDeviceFn = HRESULT(WINAPI*)(IDXGIDevice*, REFIID, void**);

struct LiveWinProxy {
    HWND hwnd = nullptr;
    HMODULE dcomp_module = nullptr;
    IDCompositionDevice* dcomp_device = nullptr;
    IDCompositionTarget* dcomp_target = nullptr;
    IDCompositionVisual* dcomp_visual = nullptr;
};

std::wstring utf8_to_wide(std::string_view utf8) {
    if (utf8.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), needed);
    return wide;
}

void release_live_proxy(LiveWinProxy& proxy) {
    if (proxy.dcomp_visual != nullptr) {
        proxy.dcomp_visual->Release();
        proxy.dcomp_visual = nullptr;
    }
    if (proxy.dcomp_target != nullptr) {
        proxy.dcomp_target->Release();
        proxy.dcomp_target = nullptr;
    }
    if (proxy.dcomp_device != nullptr) {
        proxy.dcomp_device->Release();
        proxy.dcomp_device = nullptr;
    }
    if (proxy.hwnd != nullptr) {
        DestroyWindow(proxy.hwnd);
        proxy.hwnd = nullptr;
    }
    if (proxy.dcomp_module != nullptr) {
        FreeLibrary(proxy.dcomp_module);
        proxy.dcomp_module = nullptr;
    }
}

void ensure_window_class_registered() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kProxyWindowClassName;
    RegisterClassExW(&wc);
}

class WinProxyWindowBackend final : public ProxyWindowBackend {
public:
    ~WinProxyWindowBackend() override {
        for (auto& kv : active_windows_) {
            release_live_proxy(kv.second);
        }
        active_windows_.clear();
    }

    ProxyWindowCapabilities probe_capabilities() const override {
        ProxyWindowCapabilities caps;
        caps.platform = "Windows";
        caps.chroma444_shader_ready = true;
        caps.sip_safe = true;
        caps.max_proxy_windows = kMaxProxyWindows;

        HMODULE dcomp = LoadLibraryW(L"dcomp.dll");
        if (dcomp != nullptr) {
            caps.backend = "directcomposition";
            caps.gpu_compositor_available = true;
            caps.notes = "dcomp.dll available for WS_POPUP + WS_EX_NOREDIRECTIONBITMAP DirectComposition";
            FreeLibrary(dcomp);
        } else {
            caps.backend = "win32-popup";
            caps.gpu_compositor_available = false;
            caps.notes = "dcomp.dll unavailable; borderless WS_POPUP fallback";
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
            out_handle_id = kWinDryRunBaseHandle + dry_run_seq_++;
            out_backend = "directcomposition-dryrun";
            return true;
        }

        ensure_window_class_registered();
        const std::wstring title_w = utf8_to_wide(spec.title);
        const DWORD ex_style = WS_EX_NOREDIRECTIONBITMAP | WS_EX_TOOLWINDOW;
        const DWORD style = WS_POPUP;

        HWND hwnd = CreateWindowExW(
            ex_style,
            kProxyWindowClassName,
            title_w.c_str(),
            style,
            spec.x,
            spec.y,
            static_cast<int>(spec.width),
            static_cast<int>(spec.height),
            nullptr,
            nullptr,
            GetModuleHandleW(nullptr),
            nullptr
        );
        if (hwnd == nullptr) {
            out_err = "CreateWindowExW failed for borderless proxy window";
            return false;
        }

        LiveWinProxy proxy;
        proxy.hwnd = hwnd;

        std::string backend_name = "win32-popup";
        HMODULE dcomp = LoadLibraryW(L"dcomp.dll");
        if (dcomp != nullptr) {
            proxy.dcomp_module = dcomp;
            FARPROC raw_proc = GetProcAddress(dcomp, "DCompositionCreateDevice");
            DCompositionCreateDeviceFn create_fn = nullptr;
            if (raw_proc != nullptr) {
                create_fn = reinterpret_cast<DCompositionCreateDeviceFn>(
                    reinterpret_cast<void*>(raw_proc));
            }
            if (create_fn != nullptr) {
                IDCompositionDevice* dev = nullptr;
                if (SUCCEEDED(create_fn(nullptr, __uuidof(IDCompositionDevice), reinterpret_cast<void**>(&dev)))
                    && dev != nullptr) {
                    proxy.dcomp_device = dev;
                    if (SUCCEEDED(dev->CreateTargetForHwnd(hwnd, TRUE, &proxy.dcomp_target))
                        && proxy.dcomp_target != nullptr
                        && SUCCEEDED(dev->CreateVisual(&proxy.dcomp_visual))
                        && proxy.dcomp_visual != nullptr) {
                        proxy.dcomp_target->SetRoot(proxy.dcomp_visual);
                        dev->Commit();
                        backend_name = "directcomposition";
                    }
                }
            }
        }

        if (spec.visible) {
            ShowWindow(hwnd, spec.focused ? SW_SHOW : SW_SHOWNA);
        } else {
            ShowWindow(hwnd, SW_HIDE);
        }

        const uint64_t handle = kWinLiveBaseHandle + live_seq_++;
        active_windows_[handle] = proxy;
        out_handle_id = handle;
        out_backend = backend_name;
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
        HWND hwnd = it->second.hwnd;
        if (hwnd == nullptr) {
            out_err = "Invalid Win32 HWND handle";
            return false;
        }

        const UINT flags = SWP_NOZORDER | (upd.focused ? 0U : SWP_NOACTIVATE);
        SetWindowPos(
            hwnd,
            nullptr,
            upd.x,
            upd.y,
            static_cast<int>(upd.width),
            static_cast<int>(upd.height),
            flags
        );
        if (upd.visible) {
            ShowWindow(hwnd, upd.focused ? SW_SHOW : SW_SHOWNA);
        } else {
            ShowWindow(hwnd, SW_HIDE);
        }
        if (it->second.dcomp_device != nullptr) {
            it->second.dcomp_device->Commit();
        }
        return true;
    }

    void destroy_window(std::string_view window_id, uint64_t native_handle_id) override {
        (void)window_id;
        auto it = active_windows_.find(native_handle_id);
        if (it == active_windows_.end()) {
            return;
        }
        release_live_proxy(it->second);
        active_windows_.erase(it);
    }

private:
    uint64_t dry_run_seq_ = 0;
    uint64_t live_seq_ = 0;
    std::unordered_map<uint64_t, LiveWinProxy> active_windows_;
};

}  // namespace

std::unique_ptr<ProxyWindowBackend> create_platform_proxy_window_backend() {
    return std::make_unique<WinProxyWindowBackend>();
}

}  // namespace hive::proxy::detail
